#include "core/crypto_rng.h"
#include "core/rng.h"

static void prng_init(const br_prng_class **ctx, const void *params,
		const void *seed, size_t seed_len)
{
	(void)ctx;
	(void)params;
	(void)seed;
	(void)seed_len;
}

static void prng_generate(const br_prng_class **ctx, void *out, size_t len)
{
	(void)ctx;
	rng_bytes(out, len);
}

static void prng_update(const br_prng_class **ctx, const void *seed,
		size_t seed_len)
{
	(void)ctx;
	(void)seed;
	(void)seed_len;
}

static const br_prng_class prng_vtable = {
	sizeof(const br_prng_class *),
	prng_init,
	prng_generate,
	prng_update,
};

static const br_prng_class *prng_ctx = &prng_vtable;

const br_prng_class **crypto_rng(void)
{
	return &prng_ctx;
}
