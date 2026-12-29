#ifndef CORE_WIPE_H
#define CORE_WIPE_H

#include <stddef.h>
#include <stdint.h>

/* Overwrites memory that held a secret, in a way the compiler keeps. */
static inline void wipe(void *p, size_t len)
{
	volatile uint8_t *v = p;

	while (len--)
		*v++ = 0;
}

/* Compares in constant time. Returns true if equal. */
static inline int equal_ct(const void *a, const void *b, size_t len)
{
	const volatile uint8_t *x = a, *y = b;
	uint8_t diff = 0;

	while (len--)
		diff |= *x++ ^ *y++;
	return diff == 0;
}

/*
 * Overwrites n bytes of stack below the caller: what deeper calls (the
 * big number code of BearSSL) have used and left. The n bytes are in use
 * for the duration of the call, so they count for the depth of the stack.
 */
void wipe_stack_bytes(size_t n);

/*
 * The same with an amount that covers the P-256 operations of BearSSL
 * (ECDSA with SHA-256: 2.8K, the largest figure in docs/piv.md and
 * docs/u2f.md) and HMAC with any hash. RSA, and paths that draw random
 * numbers below BearSSL, go deeper: see docs/openpgp.md and docs/piv.md.
 */
#define WIPE_STACK_BYTES 4096
void wipe_stack(void);

#endif /* CORE_WIPE_H */
