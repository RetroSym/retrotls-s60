/* RetroTLS: the C library functions BearSSL uses (see rtls_libc.h).
 * Plain C, so the same file serves the Symbian and the PC build. */
#include "rtls_libc.h"

void* rtls_memcpy(void* d, const void* s, size_t n)
{
	unsigned char* dp = (unsigned char*)d;
	const unsigned char* sp = (const unsigned char*)s;
	while (n--) *dp++ = *sp++;
	return d;
}

void* rtls_memmove(void* d, const void* s, size_t n)
{
	unsigned char* dp = (unsigned char*)d;
	const unsigned char* sp = (const unsigned char*)s;
	if (dp == sp || n == 0) return d;
	if (dp < sp) {
		while (n--) *dp++ = *sp++;
	} else {
		dp += n; sp += n;
		while (n--) *--dp = *--sp;
	}
	return d;
}

void* rtls_memset(void* d, int c, size_t n)
{
	unsigned char* dp = (unsigned char*)d;
	while (n--) *dp++ = (unsigned char)c;
	return d;
}

int rtls_memcmp(const void* a, const void* b, size_t n)
{
	const unsigned char* x = (const unsigned char*)a;
	const unsigned char* y = (const unsigned char*)b;
	for (; n; n--, x++, y++)
		if (*x != *y) return (int)*x - (int)*y;
	return 0;
}

size_t rtls_strlen(const char* s)
{
	const char* p = s;
	while (*p) p++;
	return (size_t)(p - s);
}
