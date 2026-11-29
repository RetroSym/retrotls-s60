/* RetroTLS: minimal C library for BearSSL on Symbian (no estlib).
 * BearSSL only needs memcpy/memmove/memset/memcmp/strlen; they are
 * renamed to rtls_* so they never clash with euser's exports. */
#ifndef RTLS_LIBC_H
#define RTLS_LIBC_H
#include <stddef.h>
void* rtls_memcpy(void* d, const void* s, size_t n);
void* rtls_memmove(void* d, const void* s, size_t n);
void* rtls_memset(void* d, int c, size_t n);
int rtls_memcmp(const void* a, const void* b, size_t n);
size_t rtls_strlen(const char* s);
#endif
