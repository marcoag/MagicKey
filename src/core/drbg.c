/* Health tests, conditioning and the HMAC-DRBG with its seed file. */
#include <string.h>

#include "core/drbg.h"
#include "core/rng.h"
#include "core/time.h"
#include "core/wipe.h"

static br_hmac_drbg_context drbg;
static drbg_state_t state = DRBG_UNSEEDED;

/* Timing events, filled from anywhere including interrupt handlers */
static volatile uint32_t pool[4];
static volatile uint8_t pool_pos;
static volatile bool pool_dirty;

/* Health tests */

void entropy_health_init(struct entropy_health *h)
{
	memset(h, 0, sizeof(*h));
}

bool entropy_health_sample(struct entropy_health *h, uint16_t sample)
{
	/* Repetition count */
	if (h->started && sample == h->last) {
		if (++h->run >= ENTROPY_RCT_CUTOFF)
			h->failed = true;
	} else {
		h->last = sample;
		h->run = 1;
	}
	h->started = true;

	/* Adaptive proportion */
	if (h->apt_seen == 0) {
		h->apt_value = sample;
		h->apt_count = 0;
	}
	if (sample == h->apt_value && ++h->apt_count >= ENTROPY_APT_CUTOFF)
		h->failed = true;
	if (++h->apt_seen >= ENTROPY_APT_WINDOW)
		h->apt_seen = 0;

	return !h->failed;
}

/* Conditioning */

void entropy_init(struct entropy *e)
{
	br_sha256_init(&e->sha);
	entropy_health_init(&e->health);
	e->samples = 0;
}

void entropy_sample(struct entropy *e, uint16_t sample)
{
	uint8_t raw[2] = { sample & 0xff, sample >> 8 };

	entropy_health_sample(&e->health, sample);
	br_sha256_update(&e->sha, raw, sizeof(raw));
	e->samples++;
}

void entropy_extra(struct entropy *e, const void *data, size_t len)
{
	br_sha256_update(&e->sha, data, len);
}

bool entropy_finish(struct entropy *e, uint8_t out[32])
{
	bool ok = !e->health.failed && e->samples >= ENTROPY_MIN_SAMPLES;

	br_sha256_out(&e->sha, out);
	wipe(e, sizeof(*e));
	return ok;
}

/* Generator */

/* Draws a new seed file from the generator and stores it. */
static int save_seed(bool good)
{
	uint8_t file[DRBG_SEED_FILE_LEN];
	int err;

	br_hmac_drbg_generate(&drbg, file, DRBG_SEED_LEN);
	file[DRBG_SEED_LEN] = good ? DRBG_SEED_GOOD : 0;
	err = store_write(STORE_ID_RNG_SEED, file, sizeof(file));
	wipe(file, sizeof(file));
	return err;
}

void drbg_init(void)
{
	wipe(&drbg, sizeof(drbg));
	state = DRBG_UNSEEDED;
	pool_dirty = false;
	pool_pos = 0;
	for (int i = 0; i < 4; i++)
		pool[i] = 0;
}

drbg_state_t drbg_seed(const uint8_t noise[32], bool healthy,
		const void *perso, size_t perso_len)
{
	static const char label[] = "magickey rng 1";
	uint8_t file[DRBG_SEED_FILE_LEN];
	bool have, good;

	have = store_read(STORE_ID_RNG_SEED, file, sizeof(file)) ==
		DRBG_SEED_FILE_LEN;
	good = have && (file[DRBG_SEED_LEN] & DRBG_SEED_GOOD);

	br_hmac_drbg_init(&drbg, &br_sha256_vtable, label, sizeof(label));
	if (have)
		br_hmac_drbg_update(&drbg, file, DRBG_SEED_LEN);
	br_hmac_drbg_update(&drbg, noise, 32);
	if (perso_len)
		br_hmac_drbg_update(&drbg, perso, perso_len);
	wipe(file, sizeof(file));

	if (healthy)
		state = DRBG_OK;
	else if (good)
		state = DRBG_DEGRADED;
	else
		state = DRBG_FAILED;

	/*
	 * Without healthy noise the seed file is all that keeps this start
	 * from repeating an earlier one: it must have been replaced.
	 */
	if (save_seed(healthy || good) != 0 && !healthy)
		state = DRBG_FAILED;
	return state;
}

void drbg_reseed(const void *data, size_t len)
{
	if (state != DRBG_UNSEEDED)
		br_hmac_drbg_update(&drbg, data, len);
}

void drbg_degrade(void)
{
	if (state == DRBG_OK)
		state = DRBG_DEGRADED;
}

drbg_state_t drbg_state(void)
{
	return state;
}

void rng_event(uint32_t value)
{
	uint8_t i = pool_pos++ & 3;
	uint32_t old = pool[i];

	pool[i] = ((old << 7) | (old >> 25)) ^ value ^ millis();
	pool_dirty = true;
}

bool drbg_generate(uint8_t *out, size_t len)
{
	if (state != DRBG_OK && state != DRBG_DEGRADED) {
		memset(out, 0, len);
		return false;
	}
	if (pool_dirty) {
		uint32_t copy[4];

		pool_dirty = false;
		for (int i = 0; i < 4; i++)
			copy[i] = pool[i];
		br_hmac_drbg_update(&drbg, copy, sizeof(copy));
	}
	if (store_read(STORE_ID_RNG_SEED, NULL, 0) == STORE_ERR_NOT_FOUND)
		(void)save_seed(true);
	while (len) {
		size_t n = len < 1024 ? len : 1024;

		br_hmac_drbg_generate(&drbg, out, n);
		out += n;
		len -= n;
	}
	return true;
}
