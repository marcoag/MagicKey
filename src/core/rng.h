#ifndef CORE_RNG_H
#define CORE_RNG_H

#include <stddef.h>
#include <stdint.h>

/*
 * Fills buf with len random bytes for keys and nonces.
 *
 * On the badge (src/board/rng.c) this is an HMAC-DRBG seeded from the
 * noise the chip offers and from a seed file in the store. The chip has no
 * hardware random number generator; docs/RNG.md says what the sources are
 * and how far they can be trusted. If there is nothing to seed from, the
 * call does not return: the badge shows "RNG ERR" and stops.
 *
 * The host test version reads /dev/urandom.
 */
void rng_bytes(uint8_t *buf, size_t len);

/*
 * Collects noise and seeds the generator, which takes a few hundred
 * milliseconds. Needs store_init() to have run. Called by app_init_all()
 * at boot; without that the first rng_bytes() does it. Always returns.
 * Only on the badge: host tests have no such function.
 */
void rng_init(void);

/*
 * Tells the generator that something happened whose timing an outsider
 * cannot know exactly (a button edge, a USB packet). value is whatever
 * fine-grained time stamp the caller has at hand. Cheap, and safe to call
 * from an interrupt handler. Optional: the generator does not rely on it.
 */
void rng_event(uint32_t value);

#endif /* CORE_RNG_H */
