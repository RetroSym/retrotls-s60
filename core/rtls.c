/* RetroTLS core: HTTPS GET over BearSSL, see rtls.h. No OS calls, no libc
 * beyond memcpy/memset/memcmp/strlen (libc/string.h on Symbian).
 * MIT licence, see ../LICENSE. */
#include <string.h>
#include "bearssl.h"
#include "rtls.h"
#include "rtls_ta.h"

struct rtls_ctx_s {
	br_ssl_client_context sc;
	br_x509_minimal_context xc;
	br_sslio_context ioc;
	br_sha256_context pool;
	unsigned long entropy_n;
	const rtls_io *io;
	int io_err, io_os, eof, connected;
	unsigned long days, secs;
	char host[RTLS_HOST_MAX];
	int port;
	char path[RTLS_URL_MAX];
	char loc[RTLS_URL_MAX];
	char line[RTLS_LINE_MAX];
	char logbuf[400];
	unsigned char rbuf[4096];
	size_t rpos, rlen;
	unsigned char iobuf[BR_SSL_BUFSIZE_MONO];
	/* keep-alive (0.4.0): one idle connection, kept after a fully read response */
	int keep;                    /* connection idle and reusable */
	int can_keep;                /* the current response allows keeping it */
	char keep_host[RTLS_HOST_MAX];
	int keep_port;
	unsigned long keep_days, keep_secs;
	/* resumption cache: small, keyed by a hash of host:port */
	struct {
		unsigned long key;
		unsigned long days, secs;
		br_ssl_session_parameters sp;
	} sess[RTLS_SESS_N];
	int sess_next;
};

#define RTLS_KEEP_IDLE_SECS 25
#define RTLS_SESS_MAX_AGE   (30 * 60)

size_t rtls_ctx_size(void) { return sizeof(rtls_ctx); }

/* ------------------------------------------------------------ strings */

typedef struct { char *b; size_t n, cap; } sb;

static void sb_init(sb *s, char *buf, size_t cap) { s->b = buf; s->n = 0; s->cap = cap; buf[0] = 0; }
static void sb_c(sb *s, char ch) { if (s->n + 1 < s->cap) { s->b[s->n++] = ch; s->b[s->n] = 0; } }
static void sb_s(sb *s, const char *t) { while (t && *t) sb_c(s, *t++); }
static void sb_l(sb *s, long v)
{
	char tmp[24];
	int i = 0;
	unsigned long u;
	if (v < 0) { sb_c(s, '-'); u = (unsigned long)(-v); } else u = (unsigned long)v;
	do { tmp[i++] = (char)('0' + u % 10); u /= 10; } while (u);
	while (i) sb_c(s, tmp[--i]);
}
static void sb_hex(sb *s, unsigned long v, int digits)
{
	static const char hx[] = "0123456789abcdef";
	int i;
	for (i = digits - 1; i >= 0; i--) sb_c(s, hx[(v >> (4 * i)) & 15]);
}

static int lc(int ch) { return (ch >= 'A' && ch <= 'Z') ? ch + 32 : ch; }

static int prefix_ci(const char *s, const char *p)
{
	while (*p) { if (lc((unsigned char)*s) != lc((unsigned char)*p)) return 0; s++; p++; }
	return 1;
}

static int same_str(const char *a, const char *b)
{
	while (*a && *a == *b) { a++; b++; }
	return *a == *b;
}

static void scopy(char *d, const char *s, size_t cap)
{
	size_t i = 0;
	while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
	d[i] = 0;
}

static void logf_(rtls_ctx *c)
{
	if (c->io && c->io->log) c->io->log(c->io->ctx, c->logbuf);
}
#define LOG_BEGIN(c, s) sb s; sb_init(&s, (c)->logbuf, sizeof (c)->logbuf)

/* ------------------------------------------------------------ names */

const char *rtls_code_name(int code)
{
	switch (code) {
	case RTLS_OK: return "ok";
	case RTLS_E_URL: return "bad URL";
	case RTLS_E_DNS: return "host not found";
	case RTLS_E_CONNECT: return "cannot connect";
	case RTLS_E_TLS: return "TLS error";
	case RTLS_E_HTTP: return "HTTP error";
	case RTLS_E_PROTO: return "bad HTTP response";
	case RTLS_E_REDIRECTS: return "too many redirects";
	case RTLS_E_IO: return "network error";
	case RTLS_E_WRITE: return "cannot write file";
	case RTLS_E_CANCEL: return "cancelled";
	case RTLS_E_NOMEM: return "out of memory";
	case RTLS_E_TIMEOUT: return "timed out";
	case RTLS_E_SHORT: return "connection closed early";
	case RTLS_E_NET: return "no network connection";
	}
	return "unknown error";
}

const char *rtls_br_err_name(int err)
{
	switch (err) {
	case BR_ERR_OK: return "OK";
	case BR_ERR_BAD_PARAM: return "BAD_PARAM";
	case BR_ERR_BAD_STATE: return "BAD_STATE";
	case BR_ERR_UNSUPPORTED_VERSION: return "UNSUPPORTED_VERSION";
	case BR_ERR_BAD_VERSION: return "BAD_VERSION";
	case BR_ERR_BAD_LENGTH: return "BAD_LENGTH";
	case BR_ERR_TOO_LARGE: return "TOO_LARGE";
	case BR_ERR_BAD_MAC: return "BAD_MAC";
	case BR_ERR_NO_RANDOM: return "NO_RANDOM";
	case BR_ERR_UNKNOWN_TYPE: return "UNKNOWN_TYPE";
	case BR_ERR_UNEXPECTED: return "UNEXPECTED";
	case BR_ERR_BAD_CCS: return "BAD_CCS";
	case BR_ERR_BAD_ALERT: return "BAD_ALERT";
	case BR_ERR_BAD_HANDSHAKE: return "BAD_HANDSHAKE";
	case BR_ERR_OVERSIZED_ID: return "OVERSIZED_ID";
	case BR_ERR_BAD_CIPHER_SUITE: return "BAD_CIPHER_SUITE";
	case BR_ERR_BAD_COMPRESSION: return "BAD_COMPRESSION";
	case BR_ERR_BAD_FRAGLEN: return "BAD_FRAGLEN";
	case BR_ERR_BAD_SECRENEG: return "BAD_SECRENEG";
	case BR_ERR_EXTRA_EXTENSION: return "EXTRA_EXTENSION";
	case BR_ERR_BAD_SNI: return "BAD_SNI";
	case BR_ERR_BAD_HELLO_DONE: return "BAD_HELLO_DONE";
	case BR_ERR_LIMIT_EXCEEDED: return "LIMIT_EXCEEDED";
	case BR_ERR_BAD_FINISHED: return "BAD_FINISHED";
	case BR_ERR_RESUME_MISMATCH: return "RESUME_MISMATCH";
	case BR_ERR_INVALID_ALGORITHM: return "INVALID_ALGORITHM";
	case BR_ERR_BAD_SIGNATURE: return "BAD_SIGNATURE";
	case BR_ERR_WRONG_KEY_USAGE: return "WRONG_KEY_USAGE";
	case BR_ERR_NO_CLIENT_AUTH: return "NO_CLIENT_AUTH";
	case BR_ERR_IO: return "IO";
	case BR_ERR_X509_INVALID_VALUE: return "X509_INVALID_VALUE";
	case BR_ERR_X509_TRUNCATED: return "X509_TRUNCATED";
	case BR_ERR_X509_EMPTY_CHAIN: return "X509_EMPTY_CHAIN";
	case BR_ERR_X509_INNER_TRUNC: return "X509_INNER_TRUNC";
	case BR_ERR_X509_BAD_TAG_CLASS: return "X509_BAD_TAG_CLASS";
	case BR_ERR_X509_BAD_TAG_VALUE: return "X509_BAD_TAG_VALUE";
	case BR_ERR_X509_INDEFINITE_LENGTH: return "X509_INDEFINITE_LENGTH";
	case BR_ERR_X509_EXTRA_ELEMENT: return "X509_EXTRA_ELEMENT";
	case BR_ERR_X509_UNEXPECTED: return "X509_UNEXPECTED";
	case BR_ERR_X509_NOT_CONSTRUCTED: return "X509_NOT_CONSTRUCTED";
	case BR_ERR_X509_NOT_PRIMITIVE: return "X509_NOT_PRIMITIVE";
	case BR_ERR_X509_PARTIAL_BYTE: return "X509_PARTIAL_BYTE";
	case BR_ERR_X509_BAD_BOOLEAN: return "X509_BAD_BOOLEAN";
	case BR_ERR_X509_OVERFLOW: return "X509_OVERFLOW";
	case BR_ERR_X509_BAD_DN: return "X509_BAD_DN";
	case BR_ERR_X509_BAD_TIME: return "X509_BAD_TIME";
	case BR_ERR_X509_UNSUPPORTED: return "X509_UNSUPPORTED";
	case BR_ERR_X509_LIMIT_EXCEEDED: return "X509_LIMIT_EXCEEDED";
	case BR_ERR_X509_WRONG_KEY_TYPE: return "X509_WRONG_KEY_TYPE";
	case BR_ERR_X509_BAD_SIGNATURE: return "X509_BAD_SIGNATURE";
	case BR_ERR_X509_TIME_UNKNOWN: return "X509_TIME_UNKNOWN";
	case BR_ERR_X509_EXPIRED: return "X509_EXPIRED (certificate expired or not yet valid; check the phone clock)";
	case BR_ERR_X509_DN_MISMATCH: return "X509_DN_MISMATCH";
	case BR_ERR_X509_BAD_SERVER_NAME: return "X509_BAD_SERVER_NAME (certificate is for another host)";
	case BR_ERR_X509_CRITICAL_EXTENSION: return "X509_CRITICAL_EXTENSION";
	case BR_ERR_X509_NOT_CA: return "X509_NOT_CA";
	case BR_ERR_X509_FORBIDDEN_KEY_USAGE: return "X509_FORBIDDEN_KEY_USAGE";
	case BR_ERR_X509_WEAK_PUBLIC_KEY: return "X509_WEAK_PUBLIC_KEY";
	case BR_ERR_X509_NOT_TRUSTED: return "X509_NOT_TRUSTED (unknown root certificate)";
	}
	if (err >= BR_ERR_SEND_FATAL_ALERT) return "SENT_FATAL_ALERT";
	if (err >= BR_ERR_RECV_FATAL_ALERT) return "SERVER_SENT_FATAL_ALERT";
	return "?";
}

static const char *suite_name(unsigned s)
{
	switch (s) {
	case BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: return "ECDHE-ECDSA-CHACHA20-POLY1305";
	case BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: return "ECDHE-RSA-CHACHA20-POLY1305";
	case BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: return "ECDHE-ECDSA-AES128-GCM-SHA256";
	case BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: return "ECDHE-RSA-AES128-GCM-SHA256";
	case BR_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: return "ECDHE-ECDSA-AES128-SHA256";
	case BR_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256: return "ECDHE-RSA-AES128-SHA256";
	case BR_TLS_RSA_WITH_AES_128_GCM_SHA256: return "AES128-GCM-SHA256";
	case BR_TLS_RSA_WITH_AES_128_CBC_SHA256: return "AES128-SHA256";
	}
	return "?";
}

unsigned long rtls_days_from_civil(int y, int m, int d)
{
	/* days since 1 Jan 0 AD, proleptic Gregorian */
	static const int cum[12] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
	unsigned long yy = (unsigned long)y;
	unsigned long days = yy * 365 + (yy + 3) / 4 - (yy + 99) / 100 + (yy + 399) / 400;
	int leap = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
	days += cum[m - 1] + (unsigned long)(d - 1);
	if (leap && m > 2) days++;
	return days;
}

/* ------------------------------------------------------------ entropy */

void rtls_init(rtls_ctx *c)
{
	memset(c, 0, sizeof *c);
	br_sha256_init(&c->pool);
}

void rtls_entropy_add(rtls_ctx *c, const void *data, size_t len)
{
	br_sha256_update(&c->pool, data, len);
	c->entropy_n += len;
}

/* ------------------------------------------------------------ TLS setup */

static const uint16_t SUITES[] = {
	BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	BR_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
	BR_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
	BR_TLS_RSA_WITH_AES_128_GCM_SHA256,
	BR_TLS_RSA_WITH_AES_128_CBC_SHA256
};

static void client_setup(rtls_ctx *c)
{
	br_ssl_client_context *cc = &c->sc;
	br_x509_minimal_context *xc = &c->xc;

	br_ssl_client_zero(cc);
	br_ssl_engine_set_versions(&cc->eng, BR_TLS12, BR_TLS12);
	br_x509_minimal_init(xc, &br_sha256_vtable, rtls_tas, rtls_tas_num);
	br_ssl_engine_set_suites(&cc->eng, SUITES, sizeof SUITES / sizeof SUITES[0]);
	br_ssl_client_set_default_rsapub(cc);
	br_ssl_engine_set_default_rsavrfy(&cc->eng);
	br_ssl_engine_set_default_ecdsa(&cc->eng);
	br_x509_minimal_set_rsa(xc, br_ssl_engine_get_rsavrfy(&cc->eng));
	br_x509_minimal_set_ecdsa(xc, br_ssl_engine_get_ec(&cc->eng),
		br_ssl_engine_get_ecdsa(&cc->eng));
	br_ssl_engine_set_hash(&cc->eng, br_sha1_ID, &br_sha1_vtable);
	br_ssl_engine_set_hash(&cc->eng, br_sha224_ID, &br_sha224_vtable);
	br_ssl_engine_set_hash(&cc->eng, br_sha256_ID, &br_sha256_vtable);
	br_ssl_engine_set_hash(&cc->eng, br_sha384_ID, &br_sha384_vtable);
	br_ssl_engine_set_hash(&cc->eng, br_sha512_ID, &br_sha512_vtable);
	br_x509_minimal_set_hash(xc, br_sha1_ID, &br_sha1_vtable);
	br_x509_minimal_set_hash(xc, br_sha224_ID, &br_sha224_vtable);
	br_x509_minimal_set_hash(xc, br_sha256_ID, &br_sha256_vtable);
	br_x509_minimal_set_hash(xc, br_sha384_ID, &br_sha384_vtable);
	br_x509_minimal_set_hash(xc, br_sha512_ID, &br_sha512_vtable);
	br_ssl_engine_set_x509(&cc->eng, &xc->vtable);
	br_ssl_engine_set_prf_sha256(&cc->eng, &br_tls12_sha256_prf);
	br_ssl_engine_set_prf_sha384(&cc->eng, &br_tls12_sha384_prf);
	br_ssl_engine_set_default_aes_cbc(&cc->eng);
	br_ssl_engine_set_default_aes_gcm(&cc->eng);
	br_ssl_engine_set_default_chapol(&cc->eng);
	br_x509_minimal_set_time(xc, (uint32_t)c->days, (uint32_t)c->secs);
}

static int low_read(void *ctx, unsigned char *buf, size_t len)
{
	rtls_ctx *c = (rtls_ctx *)ctx;
	int r = c->io->recv(c->io->ctx, buf, len, &c->io_os);
	if (r > 0) return r;
	if (r == RTLS_IO_EOF) c->eof = 1; else c->io_err = r;
	return -1;
}

static int low_write(void *ctx, const unsigned char *buf, size_t len)
{
	rtls_ctx *c = (rtls_ctx *)ctx;
	int r = c->io->send(c->io->ctx, buf, len, &c->io_os);
	if (r > 0) return r;
	c->io_err = (r == RTLS_IO_EOF) ? RTLS_IO_ERR : r;
	return -1;
}

static void close_conn(rtls_ctx *c)
{
	if (c->connected) {
		c->io->close(c->io->ctx);
		c->connected = 0;
	}
	c->keep = 0;
}

void rtls_drop(rtls_ctx *c, const rtls_io *io)
{
	if (c->connected && io) io->close(io->ctx);
	c->connected = 0;
	c->keep = 0;
}

int rtls_idle(const rtls_ctx *c) { return c->keep; }

static unsigned long hash_key(const char *host, int port)
{
	unsigned long h = 5381;
	while (*host) h = h * 33 + (unsigned char)*host++;
	return h * 33 + (unsigned long)port;
}

/* seconds from (d0,s0) to (d1,s1), capped (a day or more = 100000) */
static long secs_between(unsigned long d0, unsigned long s0, unsigned long d1, unsigned long s1)
{
	if (d1 < d0 || d1 - d0 > 1) return 100000L;
	return (long)((d1 - d0) * 86400UL + s1) - (long)s0;
}

/* ------------------------------------------------------------ results */

static int finish(rtls_ctx *c, rtls_result *res, int code, int detail)
{
	sb s;
	res->code = code;
	res->detail = detail;
	sb_init(&s, res->message, sizeof res->message);
	if (code == RTLS_OK) {
		sb_s(&s, "OK, ");
		sb_l(&s, res->bytes);
		sb_s(&s, " bytes from ");
		sb_s(&s, c->host);
	} else {
		sb_s(&s, rtls_code_name(code));
		switch (code) {
		case RTLS_E_TLS:
			sb_s(&s, " ");
			sb_l(&s, detail);
			sb_s(&s, " ");
			sb_s(&s, rtls_br_err_name(detail));
			if (detail >= BR_ERR_RECV_FATAL_ALERT) {
				sb_s(&s, " alert ");
				sb_l(&s, detail & 255);
			}
			break;
		case RTLS_E_HTTP:
			sb_s(&s, " ");
			sb_l(&s, detail);
			break;
		case RTLS_E_DNS: case RTLS_E_CONNECT: case RTLS_E_IO:
		case RTLS_E_WRITE: case RTLS_E_NET:
			sb_s(&s, " (");
			sb_l(&s, detail);
			sb_s(&s, ")");
			break;
		case RTLS_E_SHORT:
			sb_s(&s, ": ");
			sb_l(&s, res->bytes);
			sb_s(&s, " of ");
			sb_l(&s, res->total);
			break;
		}
		if (c->host[0]) {
			sb_s(&s, " [");
			sb_s(&s, c->host);
			sb_s(&s, "]");
		}
	}
	scopy(res->host, c->host, sizeof res->host);
	{
		LOG_BEGIN(c, l);
		sb_s(&l, "result: ");
		sb_s(&l, res->message);
		logf_(c);
	}
	if (code == RTLS_OK && c->can_keep && c->connected && c->rpos == c->rlen) {
		c->keep = 1;
		scopy(c->keep_host, c->host, sizeof c->keep_host);
		c->keep_port = c->port;
		c->keep_days = c->days;
		c->keep_secs = c->secs;
	} else {
		close_conn(c);
	}
	c->can_keep = 0;
	return code;
}

/* Maps a failed br_sslio call to a result code. */
static int tls_fail(rtls_ctx *c, rtls_result *res, int during_body)
{
	int err = br_ssl_engine_last_error(&c->sc.eng);
	if (c->io_err == RTLS_IO_CANCEL) return finish(c, res, RTLS_E_CANCEL, 0);
	if (c->io_err == RTLS_IO_TIMEOUT) return finish(c, res, RTLS_E_TIMEOUT, 0);
	if (c->io_err) return finish(c, res, RTLS_E_IO, c->io_os);
	if (c->eof && (err == BR_ERR_IO || err == BR_ERR_OK)) {
		if (during_body) return finish(c, res, RTLS_E_SHORT, 0);
		return finish(c, res, RTLS_E_TLS, BR_ERR_IO);
	}
	if (err == BR_ERR_OK) return finish(c, res, during_body ? RTLS_E_SHORT : RTLS_E_PROTO, 0);
	return finish(c, res, RTLS_E_TLS, err);
}

/* ------------------------------------------------------------ reading */

/* > 0 bytes, 0 = clean end (close_notify or EOF), -1 = error */
static int rd(rtls_ctx *c, unsigned char *buf, size_t len)
{
	int r;
	if (c->rpos < c->rlen) {
		size_t n = c->rlen - c->rpos;
		if (n > len) n = len;
		memcpy(buf, c->rbuf + c->rpos, n);
		c->rpos += n;
		return (int)n;
	}
	r = br_sslio_read(&c->ioc, buf, len);
	if (r > 0) return r;
	if (!c->io_err) {
		int err = br_ssl_engine_last_error(&c->sc.eng);
		if (err == BR_ERR_OK || (c->eof && err == BR_ERR_IO)) return 0;
	}
	return -1;
}

static int fill(rtls_ctx *c)
{
	int r;
	c->rpos = c->rlen = 0;
	r = rd(c, c->rbuf, sizeof c->rbuf);
	if (r > 0) c->rlen = (size_t)r;
	return r;
}

/* One line without CR LF into c->line. 1 ok, 0 end of stream, -1 error,
 * -2 line too long. */
static int getline_(rtls_ctx *c)
{
	size_t n = 0;
	for (;;) {
		char ch;
		if (c->rpos >= c->rlen) {
			int r = fill(c);
			if (r <= 0) return (r == 0 && n == 0) ? 0 : (r == 0 ? -1 : r);
		}
		ch = (char)c->rbuf[c->rpos++];
		if (ch == '\n') break;
		if (n + 1 >= sizeof c->line) return -2;
		c->line[n++] = ch;
	}
	if (n && c->line[n - 1] == '\r') n--;
	c->line[n] = 0;
	return 1;
}

/* ------------------------------------------------------------ URLs */

/* https://host[:port][/path][?query] -> c->host, c->port, c->path */
static int parse_url(rtls_ctx *c, const char *url)
{
	const char *p = url, *h;
	size_t hn = 0, pn = 0;
	if (!prefix_ci(p, "https://")) return 0;
	p += 8;
	h = p;
	while (*p && *p != '/' && *p != ':' && *p != '?' && *p != '#') p++;
	hn = (size_t)(p - h);
	if (hn == 0 || hn >= sizeof c->host) return 0;
	for (pn = 0; pn < hn; pn++) c->host[pn] = (char)lc((unsigned char)h[pn]);
	c->host[hn] = 0;
	c->port = 443;
	if (*p == ':') {
		int v = 0;
		p++;
		if (*p < '0' || *p > '9') return 0;
		while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); if (v > 65535) return 0; p++; }
		if (v == 0) return 0;
		c->port = v;
	}
	pn = 0;
	if (*p != '/') c->path[pn++] = '/';
	while (*p && *p != '#') {
		if (pn + 1 >= sizeof c->path) return 0;
		/* keep the request line valid: no spaces or control bytes */
		if ((unsigned char)*p <= ' ') {
			if (pn + 3 >= sizeof c->path) return 0;
			c->path[pn++] = '%';
			c->path[pn++] = "0123456789ABCDEF"[((unsigned char)*p) >> 4];
			c->path[pn++] = "0123456789ABCDEF"[((unsigned char)*p) & 15];
			p++;
			continue;
		}
		c->path[pn++] = *p++;
	}
	c->path[pn] = 0;
	return 1;
}

/* Resolves c->loc (a Location header) against the current URL into dst. */
static int resolve_loc(rtls_ctx *c, char *dst, size_t cap)
{
	sb s;
	const char *l = c->loc;
	sb_init(&s, dst, cap);
	if (prefix_ci(l, "https://")) {
		sb_s(&s, l);
	} else if (prefix_ci(l, "http://")) {
		return 0;   /* no downgrade to plain HTTP */
	} else if (l[0] == '/' && l[1] == '/') {
		sb_s(&s, "https:");
		sb_s(&s, l);
	} else {
		sb_s(&s, "https://");
		sb_s(&s, c->host);
		if (c->port != 443) { sb_c(&s, ':'); sb_l(&s, c->port); }
		if (l[0] == '/') {
			sb_s(&s, l);
		} else {
			/* relative to the current directory */
			size_t i, last = 0;
			for (i = 0; c->path[i] && c->path[i] != '?'; i++)
				if (c->path[i] == '/') last = i;
			for (i = 0; i <= last; i++) sb_c(&s, c->path[i]);
			sb_s(&s, l);
		}
	}
	return s.n + 1 < cap;
}

/* ------------------------------------------------------------ HTTP */

static int parse_long(const char *p, long *out, int base)
{
	long v = 0;
	int any = 0;
	while (*p == ' ' || *p == '\t') p++;
	for (;; p++) {
		int d;
		if (*p >= '0' && *p <= '9') d = *p - '0';
		else if (base == 16 && lc((unsigned char)*p) >= 'a' && lc((unsigned char)*p) <= 'f') d = lc((unsigned char)*p) - 'a' + 10;
		else break;
		if (v > (0x7FFFFFFFL - d) / base) return 0;
		v = v * base + d;
		any = 1;
	}
	*out = v;
	return any;
}

static const char *hval(const char *line, const char *name)
{
	size_t n = strlen(name);
	if (!prefix_ci(line, name) || line[n] != ':') return 0;
	line += n + 1;
	while (*line == ' ' || *line == '\t') line++;
	return line;
}

static int contains_ci(const char *s, const char *w)
{
	for (; *s; s++) if (prefix_ci(s, w)) return 1;
	return 0;
}

static int wr(rtls_ctx *c, const char *s)
{
	return br_sslio_write_all(&c->ioc, s, strlen(s));
}

static int cancelled(rtls_ctx *c, int phase, long done, long total)
{
	return c->io->progress && c->io->progress(c->io->ctx, phase, done, total);
}

/* Reads the body of the final response into io->sink. */
static int read_body(rtls_ctx *c, rtls_result *res, int chunked, long clen)
{
	const rtls_io *io = c->io;
	long left = clen;
	res->total = chunked ? -1 : clen;
	if (cancelled(c, RTLS_PH_BODY, 0, res->total)) return finish(c, res, RTLS_E_CANCEL, 0);
	for (;;) {
		long want;
		int r, e;
		if (chunked) {
			int g;
			if (left <= 0) {
				g = getline_(c);
				if (g != 1) return g == 0 ? finish(c, res, RTLS_E_SHORT, 0) :
					g == -2 ? finish(c, res, RTLS_E_PROTO, 0) : tls_fail(c, res, 1);
				if (!parse_long(c->line, &left, 16)) return finish(c, res, RTLS_E_PROTO, 0);
				if (left == 0) {
					/* trailer lines up to the empty one */
					do { g = getline_(c); } while (g == 1 && c->line[0]);
					break;
				}
			}
		} else if (clen >= 0 && left <= 0) {
			break;
		}
		want = sizeof c->rbuf;
		if ((chunked || clen >= 0) && left < want) want = left;
		if (c->rpos < c->rlen) {
			r = (int)(c->rlen - c->rpos);
			if (r > want) r = (int)want;
			e = io->sink(io->ctx, c->rbuf + c->rpos, (size_t)r);
			c->rpos += (size_t)r;
		} else {
			c->rpos = c->rlen = 0;
			r = rd(c, c->rbuf, (size_t)want);
			if (r == 0) {
				if (!chunked && clen < 0) break;   /* body ends at close */
				return finish(c, res, RTLS_E_SHORT, 0);
			}
			if (r < 0) return tls_fail(c, res, 1);
			e = io->sink(io->ctx, c->rbuf, (size_t)r);
		}
		if (e) return finish(c, res, RTLS_E_WRITE, e);
		res->bytes += r;
		left -= r;
		if (chunked && left == 0) {
			int g = getline_(c);   /* CRLF after the chunk */
			if (g != 1 || c->line[0]) return finish(c, res, RTLS_E_PROTO, 0);
		}
		if (cancelled(c, RTLS_PH_BODY, res->bytes, res->total))
			return finish(c, res, RTLS_E_CANCEL, 0);
	}
	{
		LOG_BEGIN(c, l);
		sb_s(&l, "body done: ");
		sb_l(&l, res->bytes);
		sb_s(&l, " bytes");
		sb_s(&l, chunked ? " (chunked)" : clen >= 0 ? " (content-length)" : " (until close)");
		logf_(c);
	}
	return finish(c, res, RTLS_OK, 0);
}

static void inject_entropy(rtls_ctx *c)
{
	unsigned char fresh[64], out[32];
	br_sha256_context tmp;
	memset(fresh, 0, sizeof fresh);
	if (c->io->entropy) c->io->entropy(c->io->ctx, fresh, sizeof fresh);
	rtls_entropy_add(c, fresh, sizeof fresh);
	rtls_entropy_add(c, &c->entropy_n, sizeof c->entropy_n);
	tmp = c->pool;
	br_sha256_out(&tmp, out);
	br_ssl_engine_inject_entropy(&c->sc.eng, out, sizeof out);
	memset(out, 0, sizeof out);
	memset(fresh, 0, sizeof fresh);
}

/* 1 if the extra header block has a line starting with name: */
static int has_header(const char *hdrs, const char *name)
{
	const char *p = hdrs;
	size_t n = strlen(name);
	if (!p) return 0;
	while (*p) {
		if (prefix_ci(p, name) && p[n] == ':') return 1;
		while (*p && *p != '\n') p++;
		if (*p) p++;
	}
	return 0;
}

/* a reused connection failed before any answer byte: not a cancel/timeout,
 * so assume the server closed it while idle */
static int stale_err(rtls_ctx *c)
{
	return c->io_err != RTLS_IO_CANCEL && c->io_err != RTLS_IO_TIMEOUT;
}

static void retry_stale(rtls_ctx *c, const char *why)
{
	LOG_BEGIN(c, l);
	sb_s(&l, "reused connection is stale (");
	sb_s(&l, why);
	sb_s(&l, "), reconnecting");
	logf_(c);
	close_conn(c);
}

int rtls_get(rtls_ctx *c, const char *url, const rtls_io *io,
	unsigned long now_days, unsigned long now_secs, rtls_result *res)
{
	return rtls_request(c, url, 0, io, now_days, now_secs, res);
}

int rtls_request(rtls_ctx *c, const char *url, const rtls_req *req,
	const rtls_io *io, unsigned long now_days, unsigned long now_secs,
	rtls_result *res)
{
	int hop;
	const char *method = "GET";
	const char *xh = 0;
	const unsigned char *body = 0;
	size_t blen = 0;
	if (req) {
		if (req->method && req->method[0]) method = req->method;
		xh = (req->headers && req->headers[0]) ? req->headers : 0;
		body = req->body;
		blen = req->body ? req->body_len : 0;
	}
	memset(res, 0, sizeof *res);
	res->total = -1;
	c->io = io;
	c->host[0] = 0;
	c->can_keep = 0;
	c->days = now_days;
	c->secs = now_secs;
	if (now_days < rtls_build_days) {
		LOG_BEGIN(c, l);
		sb_s(&l, "clock (day ");
		sb_l(&l, (long)now_days);
		sb_s(&l, ") is before the build date ");
		sb_s(&l, rtls_build_date);
		sb_s(&l, ": checking certificates at the build date");
		logf_(c);
		c->days = rtls_build_days;
		c->secs = 0;
	}
	if (strlen(url) >= sizeof c->loc || !parse_url(c, url)) {
		LOG_BEGIN(c, l);
		sb_s(&l, "bad URL (https:// only): ");
		sb_s(&l, url);
		logf_(c);
		return finish(c, res, RTLS_E_URL, 0);
	}
	for (hop = 0;; hop++) {
		int r, oserr = 0, status, chunked = 0, have_loc = 0, reuse = 0, conn_close = 0;
		int http11 = 1, wrote_conn = 0, resumed = 0;
		long clen = -1;
		unsigned long skey;
		const char *target = io->connect_host ? io->connect_host : c->host;
		{
			LOG_BEGIN(c, l);
			sb_s(&l, method);
			sb_s(&l, " https://");
			sb_s(&l, c->host);
			if (c->port != 443) { sb_c(&l, ':'); sb_l(&l, c->port); }
			/* the path can be a long signed query: log its start only */
			{
				size_t i;
				for (i = 0; c->path[i] && i < 120; i++) sb_c(&l, c->path[i]);
				if (c->path[i]) sb_s(&l, "...");
			}
			logf_(c);
		}
		skey = hash_key(c->host, c->port);
	again:
		/* reuse the idle connection when it is for this host and fresh */
		reuse = 0;
		if (c->keep && c->connected && same_str(c->keep_host, c->host) && c->keep_port == c->port &&
		    secs_between(c->keep_days, c->keep_secs, c->days, c->secs) <= RTLS_KEEP_IDLE_SECS &&
		    c->rpos == c->rlen)
			reuse = 1;
		if (!reuse && c->connected) {
			LOG_BEGIN(c, l);
			sb_s(&l, "dropping idle connection to ");
			sb_s(&l, c->keep_host);
			logf_(c);
			close_conn(c);
		}
		c->keep = 0;
		c->can_keep = 0;
		c->io_err = c->io_os = c->eof = 0;
		if (cancelled(c, RTLS_PH_CONNECT, 0, -1)) return finish(c, res, RTLS_E_CANCEL, 0);
		if (reuse) {
			LOG_BEGIN(c, l);
			sb_s(&l, "reused connection to ");
			sb_s(&l, c->host);
			logf_(c);
			c->rpos = c->rlen = 0;
		} else {
			int i, have_sess = 0;
			r = io->connect(io->ctx, target, c->port, &oserr);
			if (r != 0) return finish(c, res, r, oserr);
			c->connected = 1;
			c->rpos = c->rlen = 0;
			{
				LOG_BEGIN(c, l);
				sb_s(&l, "new connection to ");
				sb_s(&l, c->host);
				logf_(c);
			}
			client_setup(c);
			inject_entropy(c);
			br_ssl_engine_set_buffer(&c->sc.eng, c->iobuf, sizeof c->iobuf, 0);
			for (i = 0; i < RTLS_SESS_N; i++) {
				if (c->sess[i].key == skey && c->sess[i].sp.session_id_len > 0 &&
				    secs_between(c->sess[i].days, c->sess[i].secs, c->days, c->secs) <= RTLS_SESS_MAX_AGE) {
					br_ssl_engine_set_session_parameters(&c->sc.eng, &c->sess[i].sp);
					have_sess = 1;
					break;
				}
			}
			if (!br_ssl_client_reset(&c->sc, c->host, have_sess))
				return finish(c, res, RTLS_E_TLS, br_ssl_engine_last_error(&c->sc.eng));
			br_sslio_init(&c->ioc, &c->sc.eng, low_read, c, low_write, c);
			if (cancelled(c, RTLS_PH_TLS, 0, -1)) return finish(c, res, RTLS_E_CANCEL, 0);
		}

		/* request; the flush runs the handshake */
		{
			char port[8];
			sb ps;
			sb_init(&ps, port, sizeof port);
			if (c->port != 443) { sb_c(&ps, ':'); sb_l(&ps, c->port); }
			char clen_s[24];
			int bad = 0;
			sb cs;
			sb_init(&cs, clen_s, sizeof clen_s);
			sb_l(&cs, (long)blen);
			bad = wr(c, method) < 0 || wr(c, " ") < 0 || wr(c, c->path) < 0 ||
			    wr(c, " HTTP/1.1\r\nHost: ") < 0 || wr(c, c->host) < 0 || wr(c, port) < 0 ||
			    wr(c, "\r\n") < 0;
			if (!bad && !has_header(xh, "user-agent"))
				bad = wr(c, "User-Agent: RetroTLS/" RTLS_VERSION "\r\n") < 0;
			if (!bad && !has_header(xh, "accept"))
				bad = wr(c, "Accept: */*\r\n") < 0;
			if (!bad && xh)
				bad = wr(c, xh) < 0 || wr(c, "\r\n") < 0;
			if (!bad && (body || method[0] == 'P'))
				bad = wr(c, "Content-Length: ") < 0 || wr(c, clen_s) < 0 || wr(c, "\r\n") < 0;
			if (!bad && !has_header(xh, "connection")) {
				bad = wr(c, "Accept-Encoding: identity\r\nConnection: keep-alive\r\n\r\n") < 0;
				wrote_conn = 1;
			} else if (!bad) {
				bad = wr(c, "Accept-Encoding: identity\r\n\r\n") < 0;
			}
			if (!bad && blen)
				bad = br_sslio_write_all(&c->ioc, body, blen) < 0;
			if (bad || br_sslio_flush(&c->ioc) < 0) {
				if (reuse && stale_err(c)) { retry_stale(c, "send failed"); goto again; }
				return tls_fail(c, res, 0);
			}
		}
		{
			br_ssl_session_parameters sp;
			int i;
			LOG_BEGIN(c, l);
			br_ssl_engine_get_session_parameters(&c->sc.eng, &sp);
			res->cipher = sp.cipher_suite;
			if (!reuse) {
				/* remember the session; the same id back = it was resumed */
				for (i = 0; i < RTLS_SESS_N; i++)
					if (c->sess[i].key == skey && c->sess[i].sp.session_id_len == sp.session_id_len &&
					    sp.session_id_len > 0 &&
					    !memcmp(c->sess[i].sp.session_id, sp.session_id, sp.session_id_len))
						resumed = 1;
				if (sp.session_id_len > 0) {
					int slot = -1;
					for (i = 0; i < RTLS_SESS_N; i++) if (c->sess[i].key == skey) slot = i;
					if (slot < 0) { slot = c->sess_next; c->sess_next = (c->sess_next + 1) % RTLS_SESS_N; }
					c->sess[slot].key = skey;
					c->sess[slot].days = c->days;
					c->sess[slot].secs = c->secs;
					c->sess[slot].sp = sp;
				}
			}
			sb_s(&l, "TLS 1.2 ok: ");
			sb_s(&l, suite_name(sp.cipher_suite));
			sb_s(&l, " (0x");
			sb_hex(&l, sp.cipher_suite, 4);
			sb_s(&l, ")");
			if (resumed) sb_s(&l, ", session resumed");
			sb_s(&l, ", request sent");
			logf_(c);
		}
		if (cancelled(c, RTLS_PH_WAIT, 0, -1)) return finish(c, res, RTLS_E_CANCEL, 0);

		/* status line (skipping 1xx) and headers */
		for (;;) {
			const char *p;
			int g = getline_(c);
			if (g != 1 && reuse && c->rlen == 0 && stale_err(c)) { retry_stale(c, "closed by server"); goto again; }
			if (g != 1) return g == 0 ? finish(c, res, RTLS_E_PROTO, 0) :
				g == -2 ? finish(c, res, RTLS_E_PROTO, 0) : tls_fail(c, res, 0);
			if (!prefix_ci(c->line, "HTTP/1.")) return finish(c, res, RTLS_E_PROTO, 0);
			p = c->line;
			while (*p && *p != ' ') p++;
			{
				long st;
				if (!parse_long(p, &st, 10) || st < 100 || st > 999)
					return finish(c, res, RTLS_E_PROTO, 0);
				status = (int)st;
			}
			res->http_status = status;
			{
				LOG_BEGIN(c, l);
				sb_s(&l, c->line);
				logf_(c);
			}
			chunked = 0; clen = -1; have_loc = 0; conn_close = 0;
			http11 = prefix_ci(c->line, "HTTP/1.1");
			for (;;) {
				const char *v;
				g = getline_(c);
				if (g != 1) return (g == 0 || g == -2) ? finish(c, res, RTLS_E_PROTO, 0) : tls_fail(c, res, 0);
				if (!c->line[0]) break;
				if ((v = hval(c->line, "content-length")) != 0) {
					if (!parse_long(v, &clen, 10)) return finish(c, res, RTLS_E_PROTO, 0);
				} else if ((v = hval(c->line, "transfer-encoding")) != 0) {
					if (contains_ci(v, "chunked")) chunked = 1;
				} else if ((v = hval(c->line, "connection")) != 0) {
					if (contains_ci(v, "close")) conn_close = 1;
				} else if ((v = hval(c->line, "location")) != 0) {
					scopy(c->loc, v, sizeof c->loc);
					have_loc = 1;
				}
			}
			if (status >= 200) break;
		}
		if (chunked) clen = -1;
		/* the connection can stay if the body has a known end */
		c->can_keep = wrote_conn && http11 && !conn_close && (chunked || clen >= 0 || status == 204);

		if ((status == 301 || status == 302 || status == 303 || status == 307 || status == 308) && have_loc) {
			char *next = c->line;   /* free now; big enough for a URL */
			close_conn(c);
			if (hop + 1 > RTLS_MAX_REDIRECTS) return finish(c, res, RTLS_E_REDIRECTS, hop + 1);
			if (!resolve_loc(c, next, sizeof c->line) || strlen(next) >= sizeof c->path ||
			    !parse_url(c, next)) {
				LOG_BEGIN(c, l);
				sb_s(&l, "unusable redirect: ");
				sb_s(&l, c->loc);
				logf_(c);
				return finish(c, res, RTLS_E_URL, status);
			}
			res->redirects = hop + 1;
			if (status != 307 && status != 308 && method[0] == 'P') {
				method = "GET";   /* like browsers: the body is not sent again */
				body = 0;
				blen = 0;
			}
			{
				LOG_BEGIN(c, l);
				sb_s(&l, "redirect ");
				sb_l(&l, hop + 1);
				sb_s(&l, " to ");
				sb_s(&l, c->host);
				logf_(c);
			}
			continue;
		}
		if (status < 200 || status > 299) return finish(c, res, RTLS_E_HTTP, status);
		if (status == 204) { res->total = 0; return finish(c, res, RTLS_OK, 0); }
		return read_body(c, res, chunked, clen);
	}
}
