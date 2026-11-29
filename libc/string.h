/* RetroTLS: string.h for BearSSL only (see rtls_libc.h) */
#ifndef RTLS_STRING_H
#define RTLS_STRING_H
#include "rtls_libc.h"
#define memcpy(d, s, n) rtls_memcpy((d), (s), (n))
#define memmove(d, s, n) rtls_memmove((d), (s), (n))
#define memset(d, c, n) rtls_memset((d), (c), (n))
#define memcmp(a, b, n) rtls_memcmp((a), (b), (n))
#define strlen(s) rtls_strlen(s)
#endif
