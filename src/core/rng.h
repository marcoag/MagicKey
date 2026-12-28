#ifndef CORE_RNG_H
#define CORE_RNG_H

#include <stddef.h>
#include <stdint.h>

/*
 * Fills buf with len random bytes suitable for keys and nonces.
 *
 * STATUS: the target implementation (src/board/rng.c) is an INSECURE
 * PLACEHOLDER. The chip has no hardware random number generator; a real
 * implementation has to collect entropy (ADC noise, timing jitter, a seed
 * kept in the store) and run it through a DRBG. Until then no key made
 * on the badge is safe.
 *
 * The host test version reads /dev/urandom.
 */
void rng_bytes(uint8_t *buf, size_t len);

#endif /* CORE_RNG_H */
