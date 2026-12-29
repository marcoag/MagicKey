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
 * Overwrites the part of the stack below the caller that deeper calls
 * (the big number code of BearSSL) have used and left.
 */
void wipe_stack(void);

#endif /* CORE_WIPE_H */
