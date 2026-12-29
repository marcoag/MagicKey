#ifndef CORE_DRBG_H
#define CORE_DRBG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bearssl.h"
#include "core/store.h"

/*
 * The portable half of the random number generator: health tests and
 * conditioning of raw noise samples, and the generator itself with its
 * seed file. The board half (src/board/rng.c) collects the samples and
 * implements rng_bytes() with this. See docs/RNG.md.
 */

/* The seed file: 32 bytes of seed and one byte of flags. */
#define STORE_ID_RNG_SEED STORE_ID(STORE_OWNER_CORE, 0x02)
#define DRBG_SEED_LEN 32
#define DRBG_SEED_FILE_LEN (DRBG_SEED_LEN + 1)
/* Flag: this seed descends from a start with healthy noise */
#define DRBG_SEED_GOOD 0x01

/*
 * Health tests on the raw samples, in the manner of NIST SP 800-90B 4.4
 * for a source assumed to give at least half a bit per sample:
 * - repetition count: the same value ENTROPY_RCT_CUTOFF times in a row
 * - adaptive proportion: the first value of a window of ENTROPY_APT_WINDOW
 *   samples comes ENTROPY_APT_CUTOFF times in that window
 * Either makes the collection fail.
 */
#define ENTROPY_RCT_CUTOFF 41
#define ENTROPY_APT_WINDOW 512
#define ENTROPY_APT_CUTOFF 410
/* Samples that entropy_finish() wants to have seen */
#define ENTROPY_MIN_SAMPLES 1024

struct entropy_health {
	uint16_t last;
	uint16_t run;
	uint16_t apt_value;
	uint16_t apt_count;
	uint16_t apt_seen;
	bool started;
	bool failed;
};

struct entropy {
	br_sha256_context sha;
	struct entropy_health health;
	uint32_t samples;
};

void entropy_health_init(struct entropy_health *h);
/* Feeds one raw sample to the tests. Returns false once a test failed. */
bool entropy_health_sample(struct entropy_health *h, uint16_t sample);

void entropy_init(struct entropy *e);
/* A raw sample of the noise source: tested and hashed. */
void entropy_sample(struct entropy *e, uint16_t sample);
/* Anything else worth mixing in: hashed, not tested, counts for nothing. */
void entropy_extra(struct entropy *e, const void *data, size_t len);
/*
 * Writes the SHA-256 over everything to out. Returns true if the tests
 * passed and there were at least ENTROPY_MIN_SAMPLES samples.
 */
bool entropy_finish(struct entropy *e, uint8_t out[32]);

typedef enum {
	DRBG_UNSEEDED, /* drbg_seed() not called yet */
	DRBG_OK, /* seeded with healthy noise */
	DRBG_DEGRADED, /* noise failed the tests; lives on the seed file */
	DRBG_FAILED, /* noise failed and there is no seed file to trust */
} drbg_state_t;

/* Back to DRBG_UNSEEDED, as after a reset. For tests. */
void drbg_init(void);

/*
 * Seeds the generator at start: from the seed file in the store (if any),
 * the conditioned noise and the personalisation string. Before it returns
 * a new seed file is written, so that the next start begins from a state
 * that never existed before, whatever the noise is worth. healthy tells
 * whether the noise passed its tests. Returns the resulting state.
 */
drbg_state_t drbg_seed(const uint8_t noise[32], bool healthy,
		const void *perso, size_t perso_len);

/* Mixes fresh input into the state. */
void drbg_reseed(const void *data, size_t len);

/* The noise failed its tests while running: DRBG_OK becomes DRBG_DEGRADED. */
void drbg_degrade(void);

drbg_state_t drbg_state(void);

/*
 * Produces output. Returns false, and zeros, in the states DRBG_UNSEEDED
 * and DRBG_FAILED. If the seed file is gone (store_wipe()), a new one is
 * written first.
 */
bool drbg_generate(uint8_t *out, size_t len);

#endif /* CORE_DRBG_H */
