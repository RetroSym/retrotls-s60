/* RetroTLS core: HTTPS (TLS 1.2, BearSSL) GET client with no OS calls.
 * The caller supplies the network, the clock, entropy and a body sink
 * through rtls_io; everything else (TLS, certificate check against the
 * embedded roots, HTTP/1.1, redirects, chunked bodies) happens here.
 * MIT licence, see ../LICENSE. */
#ifndef RTLS_H
#define RTLS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RTLS_VERSION "0.4.0"
#define RTLS_SESS_N 4   /* TLS sessions remembered for resumption */

/* result codes (rtls_result.code) */
#define RTLS_OK            0
#define RTLS_E_URL        -1   /* bad or non-https URL */
#define RTLS_E_DNS        -2   /* host name lookup failed (detail: OS code) */
#define RTLS_E_CONNECT    -3   /* TCP connect failed (detail: OS code) */
#define RTLS_E_TLS        -4   /* TLS failed (detail: BearSSL error, see below) */
#define RTLS_E_HTTP       -5   /* final HTTP status not 2xx (detail: status) */
#define RTLS_E_PROTO      -6   /* malformed HTTP response */
#define RTLS_E_REDIRECTS  -7   /* more than RTLS_MAX_REDIRECTS */
#define RTLS_E_IO         -8   /* socket send/recv failed (detail: OS code) */
#define RTLS_E_WRITE      -9   /* body sink failed (detail: OS code) */
#define RTLS_E_CANCEL     -10  /* cancelled by the caller */
#define RTLS_E_NOMEM      -11
#define RTLS_E_TIMEOUT    -12  /* network timeout */
#define RTLS_E_SHORT      -13  /* connection closed before the whole body */
#define RTLS_E_NET        -14  /* no network connection (detail: OS code) */
/* For RTLS_E_TLS the detail is BearSSL's error: 1-31 TLS protocol,
 * 32-63 certificate (62 = not trusted, 54 = expired, 56 = wrong host name),
 * 256+n = the server sent fatal alert n, 512+n = we sent alert n. */

/* return values of the io callbacks (besides byte counts) */
#define RTLS_IO_EOF        0
#define RTLS_IO_ERR       -1
#define RTLS_IO_TIMEOUT   -2
#define RTLS_IO_CANCEL    -3

/* phases passed to progress() */
#define RTLS_PH_CONNECT    1   /* looking up / connecting to host */
#define RTLS_PH_TLS        2   /* TLS handshake */
#define RTLS_PH_WAIT       3   /* request sent, waiting for the answer */
#define RTLS_PH_BODY       4   /* receiving the final body */

#define RTLS_MAX_REDIRECTS 5
#define RTLS_URL_MAX       4096
#define RTLS_HOST_MAX      256
#define RTLS_LINE_MAX      6144

typedef struct {
	void *ctx;
	/* Resolve host and open a TCP connection. Returns 0, or RTLS_E_DNS,
	 * RTLS_E_CONNECT, RTLS_E_NET, RTLS_E_TIMEOUT, RTLS_E_CANCEL; *oserr gets
	 * the OS error code. */
	int (*connect)(void *ctx, const char *host, int port, int *oserr);
	/* > 0 bytes moved, or RTLS_IO_*; *oserr gets the OS code. */
	int (*send)(void *ctx, const unsigned char *buf, size_t len, int *oserr);
	int (*recv)(void *ctx, unsigned char *buf, size_t len, int *oserr);
	void (*close)(void *ctx);
	/* Fill buf with fresh entropy (any quality, it is hashed into a pool
	 * with everything given before). Called once per connection, after
	 * connect(), so socket timing can be part of it. */
	void (*entropy)(void *ctx, unsigned char *buf, size_t len);
	/* Body bytes of the final (2xx) response. 0 = ok, else OS error code. */
	int (*sink)(void *ctx, const unsigned char *data, size_t len);
	/* Return non-zero to cancel. total = -1 when unknown. May be NULL. */
	int (*progress)(void *ctx, int phase, long done, long total);
	/* One log line, no newline. May be NULL. */
	void (*log)(void *ctx, const char *line);
	/* Optional: replaces the host given to connect() (for tests: connect
	 * somewhere else, keep the SNI/name check). NULL = normal. */
	const char *connect_host;
} rtls_io;

typedef struct {
	int code;           /* RTLS_OK or RTLS_E_* */
	int detail;         /* see the codes */
	int http_status;    /* last HTTP status seen, 0 if none */
	int redirects;
	long bytes;         /* body bytes given to sink() */
	long total;         /* Content-Length of the final body, -1 unknown */
	unsigned cipher;    /* TLS suite of the last connection */
	char host[RTLS_HOST_MAX];   /* host of the last request */
	char message[200];  /* human-readable result */
} rtls_result;

/* Optional request details for rtls_request() (0.2.0). NULL fields mean
 * the defaults of rtls_get(). */
typedef struct {
	const char *method;          /* "GET" (default) or "POST" */
	/* Extra header lines, "Name: value" separated by "\r\n" (no
	 * trailing CRLF), e.g. "Range: bytes=0-1023". A User-Agent or Accept
	 * line given here replaces the default one. */
	const char *headers;
	const unsigned char *body;   /* request body (POST), may be NULL */
	size_t body_len;
} rtls_req;

/* Everything the client needs (about 32 KB); the caller allocates it
 * (heap, not stack) and passes it to rtls_get(). No other memory is used
 * except ~6 KB of stack inside BearSSL (RSA 4096 checks). */
typedef struct rtls_ctx_s rtls_ctx;
size_t rtls_ctx_size(void);

/* Adds caller entropy to the pool (call before rtls_get; at least 32
 * bytes of real randomness overall). */
void rtls_entropy_add(rtls_ctx *c, const void *data, size_t len);
void rtls_init(rtls_ctx *c);

/* GET url. now_days = days since 1 Jan 0 AD (UTC), now_secs = seconds in
 * the day. If now_days is before the build date, the build date is used
 * (and logged). Follows up to RTLS_MAX_REDIRECTS redirects. */
int rtls_get(rtls_ctx *c, const char *url, const rtls_io *io,
	unsigned long now_days, unsigned long now_secs, rtls_result *res);

/* Like rtls_get, with a method, extra headers and a body. A 2xx answer
 * (206 for a Range request too) is a success. On a 301/302/303 redirect a
 * POST becomes a GET without a body; 307/308 keep the method and body.
 * req may be NULL (= rtls_get). */
int rtls_request(rtls_ctx *c, const char *url, const rtls_req *req,
	const rtls_io *io, unsigned long now_days, unsigned long now_secs,
	rtls_result *res);

/* 0.4.0: the ctx keeps ONE idle TLS connection after a response that was
 * read completely (content-length / last chunk, no "Connection: close"), and
 * the next request to the same host:port reuses it. If a reused connection
 * fails before any response byte, the request is retried once on a new one.
 * A connection idle for more than ~25 s is not reused. Call rtls_drop() to
 * close it (idle timer, other network, shutdown); io is the same io struct
 * (only close() is used). TLS sessions are remembered per host to resume. */
void rtls_drop(rtls_ctx *c, const rtls_io *io);
/* 1 if an idle connection is held */
int rtls_idle(const rtls_ctx *c);

/* helpers */
unsigned long rtls_days_from_civil(int y, int m, int d);
const char *rtls_code_name(int code);
const char *rtls_br_err_name(int err);   /* BearSSL error -> name */
extern const unsigned long rtls_build_days;
extern const char rtls_build_date[];
extern const size_t rtls_tas_num;
extern const char *const rtls_ta_names[];

#ifdef __cplusplus
}
#endif
#endif
