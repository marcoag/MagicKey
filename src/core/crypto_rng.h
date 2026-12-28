#ifndef CORE_CRYPTO_RNG_H
#define CORE_CRYPTO_RNG_H

#include "bearssl.h"

/*
 * Crypto: modules call BearSSL directly, there is no wrapper layer. This
 * is the one adapter: a BearSSL PRNG that draws from rng_bytes(), for the
 * BearSSL functions that take a "const br_prng_class **" (br_ec_keygen,
 * br_rsa_keygen, ...).
 *
 *   br_ec_keygen(crypto_rng(), br_ec_get_default(), &sk, buf, BR_EC_secp256r1);
 *
 * The generator has no state of its own; seeding it does nothing.
 */
const br_prng_class **crypto_rng(void);

#endif /* CORE_CRYPTO_RNG_H */
