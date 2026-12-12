/* RetroTLS PC test harness: POSIX socket glue for the core + a CLI.
 *   rtls_get [-t YYYY-MM-DD] [-c CONNECT_HOST] [-K] [-S SECS] URL OUT [URL OUT]...
 * More than one URL OUT pair: sequential requests on the same ctx (keep-alive
 * test). -K shuts the socket down after each request (simulates the server
 * closing the idle connection); -S sleeps SECS between requests.
 * -t  pretend the clock is at that date (UTC midnight)
 * -c  open the TCP connection to CONNECT_HOST instead (SNI and the
 *     certificate name check still use the URL's host)
 * Exit status 0 = downloaded, 1 = failed, 2 = usage.
 * MIT licence, see ../LICENSE. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "rtls.h"

typedef struct {
	int fd;
	FILE *out;
	struct timespec t0;
	long last_report;
	int connects;
} pc_glue;

static double elapsed(pc_glue *g)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (t.tv_sec - g->t0.tv_sec) + (t.tv_nsec - g->t0.tv_nsec) / 1e9;
}

static int pc_connect(void *ctx, const char *host, int port, int *oserr)
{
	pc_glue *g = ctx;
	struct addrinfo hints = {0}, *ai, *p;
	char ps[8];
	struct timeval tv = { 30, 0 };
	int r;
	snprintf(ps, sizeof ps, "%d", port);
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	r = getaddrinfo(host, ps, &hints, &ai);
	if (r != 0) { *oserr = r; return RTLS_E_DNS; }
	for (p = ai; p; p = p->ai_next) {
		g->fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
		if (g->fd < 0) continue;
		setsockopt(g->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
		setsockopt(g->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
		if (connect(g->fd, p->ai_addr, p->ai_addrlen) == 0) break;
		*oserr = errno;
		close(g->fd);
		g->fd = -1;
	}
	freeaddrinfo(ai);
	if (g->fd < 0) return RTLS_E_CONNECT;
	g->connects++;
	fprintf(stderr, "[%6.3f] tcp connected to %s:%d\n", elapsed(g), host, port);
	return 0;
}

static int pc_send(void *ctx, const unsigned char *buf, size_t len, int *oserr)
{
	pc_glue *g = ctx;
	ssize_t r = send(g->fd, buf, len, MSG_NOSIGNAL);
	if (r > 0) return (int)r;
	*oserr = errno;
	return (errno == EAGAIN || errno == EWOULDBLOCK) ? RTLS_IO_TIMEOUT : RTLS_IO_ERR;
}

static int pc_recv(void *ctx, unsigned char *buf, size_t len, int *oserr)
{
	pc_glue *g = ctx;
	ssize_t r = recv(g->fd, buf, len, 0);
	if (r > 0) return (int)r;
	if (r == 0) return RTLS_IO_EOF;
	*oserr = errno;
	return (errno == EAGAIN || errno == EWOULDBLOCK) ? RTLS_IO_TIMEOUT : RTLS_IO_ERR;
}

static void pc_close(void *ctx)
{
	pc_glue *g = ctx;
	if (g->fd >= 0) close(g->fd);
	g->fd = -1;
}

static void pc_entropy(void *ctx, unsigned char *buf, size_t len)
{
	int fd = open("/dev/urandom", O_RDONLY);
	struct timespec t;
	(void)ctx;
	if (fd >= 0) { if (read(fd, buf, len) < 0) { /* pool still has the seed */ } close(fd); }
	clock_gettime(CLOCK_MONOTONIC, &t);
	if (len >= sizeof t) memcpy(buf, &t, sizeof t);  /* plus timing */
}

static int pc_sink(void *ctx, const unsigned char *data, size_t len)
{
	pc_glue *g = ctx;
	if (fwrite(data, 1, len, g->out) != len) return errno ? errno : 5;
	return 0;
}

static int pc_progress(void *ctx, int phase, long done, long total)
{
	pc_glue *g = ctx;
	if (phase == RTLS_PH_BODY && done - g->last_report >= 65536) {
		g->last_report = done;
		fprintf(stderr, "[%6.3f] %ld / %ld bytes\n", elapsed(g), done, total);
	}
	return 0;
}

static void pc_log(void *ctx, const char *line)
{
	fprintf(stderr, "[%6.3f] %s\n", elapsed((pc_glue *)ctx), line);
}

int main(int argc, char **argv)
{
	pc_glue g = { -1, NULL, {0, 0}, 0, 0 };
	int killidle = 0, sleepsecs = 0, k;
	rtls_io io = { 0 };
	rtls_result res;
	rtls_ctx *c;
	const char *date = NULL, *chost = NULL, *method = NULL, *dfile = NULL;
	char hdrs[4096] = "";
	unsigned char *body = NULL;
	long blen = 0;
	rtls_req req;
	unsigned long days, secs;
	int i = 1;
	struct timespec now;
	while (i < argc && argv[i][0] == '-') {
		if (!argv[i][1] || i + 1 >= argc) break;
		if (argv[i][1] == 't') date = argv[i + 1];
		else if (argv[i][1] == 'c') chost = argv[i + 1];
		else if (argv[i][1] == 'X') method = argv[i + 1];
		else if (argv[i][1] == 'D') dfile = argv[i + 1];
		else if (argv[i][1] == 'S') sleepsecs = atoi(argv[i + 1]);
		else if (argv[i][1] == 'K') { killidle = 1; i--; }
		else if (argv[i][1] == 'H') {
			if (hdrs[0]) strncat(hdrs, "\r\n", sizeof hdrs - strlen(hdrs) - 1);
			strncat(hdrs, argv[i + 1], sizeof hdrs - strlen(hdrs) - 1);
		}
		else break;
		i += 2;
	}
	if (argc - i < 2 || (argc - i) % 2) {
		fprintf(stderr, "usage: rtls_get [-t YYYY-MM-DD] [-c CONNECT_HOST] [-X METHOD] "
			"[-H 'Name: value']... [-D BODYFILE] [-K] [-S SECS] URL OUT [URL OUT]...\n");
		return 2;
	}
	clock_gettime(CLOCK_MONOTONIC, &g.t0);
	c = malloc(rtls_ctx_size());
	if (!c) return 1;
	rtls_init(c);
	clock_gettime(CLOCK_REALTIME, &now);
	rtls_entropy_add(c, &now, sizeof now);
	if (date) {
		int y, m, d;
		if (sscanf(date, "%d-%d-%d", &y, &m, &d) != 3) return 2;
		days = rtls_days_from_civil(y, m, d);
		secs = 0;
	} else {
		days = (unsigned long)(now.tv_sec / 86400) + 719528UL;
		secs = (unsigned long)(now.tv_sec % 86400);
	}
	if (dfile) {
		FILE *f = fopen(dfile, "rb");
		if (!f) { perror(dfile); return 1; }
		fseek(f, 0, SEEK_END);
		blen = ftell(f);
		fseek(f, 0, SEEK_SET);
		body = malloc(blen + 1);
		if (!body || fread(body, 1, blen, f) != (size_t)blen) return 1;
		fclose(f);
		if (!method) method = "POST";
	}
	req.method = method;
	req.headers = hdrs[0] ? hdrs : NULL;
	req.body = body;
	req.body_len = (size_t)blen;
	io.ctx = &g;
	io.connect = pc_connect;
	io.send = pc_send;
	io.recv = pc_recv;
	io.close = pc_close;
	io.entropy = pc_entropy;
	io.sink = pc_sink;
	io.progress = pc_progress;
	io.log = pc_log;
	io.connect_host = chost;
	fprintf(stderr, "[%6.3f] RetroTLS %s, %u trust anchors, built %s, ctx %u bytes\n",
		elapsed(&g), RTLS_VERSION, (unsigned)rtls_tas_num, rtls_build_date,
		(unsigned)rtls_ctx_size());
	for (k = i; k < argc; k += 2) {
		g.out = fopen(argv[k + 1], "wb");
		if (!g.out) { perror(argv[k + 1]); return 1; }
		if (k > i && sleepsecs) sleep(sleepsecs);
		if (method || hdrs[0] || body)
			rtls_request(c, argv[k], &req, &io, days, secs, &res);
		else
			rtls_get(c, argv[k], &io, days, secs, &res);
		fclose(g.out);
		if (res.code != RTLS_OK) remove(argv[k + 1]);
		printf("code=%d detail=%d http=%d redirects=%d bytes=%ld total=%ld cipher=0x%04x time=%.2fs connects=%d\n%s\n",
			res.code, res.detail, res.http_status, res.redirects, res.bytes, res.total,
			res.cipher, elapsed(&g), g.connects, res.message);
		if (res.code != RTLS_OK) break;
		if (killidle && g.fd >= 0) shutdown(g.fd, SHUT_RDWR);
	}
	free(body);
	rtls_drop(c, &io);
	free(c);
	return res.code == RTLS_OK ? 0 : 1;
}
