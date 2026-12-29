/* The portable half of the random number generator: core/drbg.c. */
#include "core/drbg.h"
#include "core/rng.h"
#include "core/store.h"
#include "test.h"

static uint32_t lcg = 1;

/* A stand-in for a noisy 12-bit ADC */
static uint16_t noisy(void)
{
	lcg = lcg * 1664525u + 1013904223u;
	return 2000 + ((lcg >> 20) & 7);
}

static bool collect(uint8_t out[32], int samples, int kind)
{
	struct entropy e;

	entropy_init(&e);
	for (int i = 0; i < samples; i++)
		entropy_sample(&e, kind == 0 ? noisy() : kind == 1 ? 1234 :
			(uint16_t)(i % 97 == 0));
	entropy_extra(&e, "extra", 5);
	return entropy_finish(&e, out);
}

/* What a reset does */
static void reboot(void)
{
	mock_flash_power_on();
	drbg_init();
	store_init();
}

static int seed_file(uint8_t file[DRBG_SEED_FILE_LEN])
{
	return store_read(STORE_ID_RNG_SEED, file, DRBG_SEED_FILE_LEN);
}

TEST(health_repetition)
{
	struct entropy_health h;

	entropy_health_init(&h);
	for (int i = 0; i < ENTROPY_RCT_CUTOFF - 1; i++)
		CHECK(entropy_health_sample(&h, 77));
	CHECK(!entropy_health_sample(&h, 77));
	/* A failure sticks */
	CHECK(!entropy_health_sample(&h, 78));

	/* One sample short of the limit, again and again, is no failure */
	entropy_health_init(&h);
	for (int i = 0; i < 300; i++)
		CHECK(entropy_health_sample(&h,
			(uint16_t)(i / (ENTROPY_RCT_CUTOFF - 1))));
}

TEST(health_proportion)
{
	struct entropy_health h;
	bool ok = true;

	/* Mostly one value, never long enough in a row for the first test */
	entropy_health_init(&h);
	for (int i = 0; i < ENTROPY_APT_WINDOW; i++)
		ok = entropy_health_sample(&h, i % 10 == 9 ? 5 : 4);
	CHECK(!ok);

	/* Two values in turn pass: that is one bit per sample at best */
	entropy_health_init(&h);
	for (int i = 0; i < 5000; i++)
		CHECK(entropy_health_sample(&h, i & 1));
}

TEST(health_passes_noise)
{
	struct entropy_health h;

	entropy_health_init(&h);
	for (int i = 0; i < 200000; i++)
		if (!entropy_health_sample(&h, noisy())) {
			CHECK(0);
			break;
		}
}

TEST(conditioning)
{
	uint8_t a[32], b[32], zero[32] = { 0 };

	lcg = 1;
	CHECK(collect(a, ENTROPY_MIN_SAMPLES, 0));
	CHECK(collect(b, ENTROPY_MIN_SAMPLES, 0));
	CHECK(memcmp(a, b, 32) != 0);
	CHECK(memcmp(a, zero, 32) != 0);
	lcg = 1;
	CHECK(collect(b, ENTROPY_MIN_SAMPLES, 0));
	CHECK_MEM(a, b, 32);

	/* Too few samples, a stuck source, a nearly stuck source */
	CHECK(!collect(a, ENTROPY_MIN_SAMPLES - 1, 0));
	CHECK(!collect(a, 4096, 1));
	CHECK(!collect(a, 4096, 2));
}

TEST(unseeded_gives_nothing)
{
	uint8_t out[16];

	drbg_init();
	memset(out, 0xaa, sizeof(out));
	CHECK_EQ(drbg_state(), DRBG_UNSEEDED);
	CHECK(!drbg_generate(out, sizeof(out)));
	for (size_t i = 0; i < sizeof(out); i++)
		CHECK_EQ(out[i], 0);
}

TEST(seed_file_is_replaced_before_any_output)
{
	uint8_t noise[32], before[DRBG_SEED_FILE_LEN], after[DRBG_SEED_FILE_LEN];
	uint8_t out[32];

	drbg_init();
	lcg = 7;
	CHECK(collect(noise, 2048, 0));
	CHECK_EQ(seed_file(before), STORE_ERR_NOT_FOUND);
	CHECK_EQ(drbg_seed(noise, true, "id", 2), DRBG_OK);
	CHECK_EQ(seed_file(before), DRBG_SEED_FILE_LEN);
	CHECK_EQ(before[DRBG_SEED_LEN], DRBG_SEED_GOOD);

	/* Next start: the file changes in drbg_seed(), before any output */
	reboot();
	CHECK_EQ(drbg_seed(noise, true, "id", 2), DRBG_OK);
	CHECK_EQ(seed_file(after), DRBG_SEED_FILE_LEN);
	CHECK(memcmp(before, after, DRBG_SEED_LEN) != 0);
	CHECK(drbg_generate(out, sizeof(out)));
	/* The file is not what comes out */
	CHECK(memcmp(out, after, 32) != 0);
	CHECK(!mock_flash_contains(out, 16));
}

TEST(never_the_same_after_a_reset)
{
	/* The same noise and the same chip every time: only the file differs */
	static uint8_t outs[20][48];
	uint8_t noise[32];

	memset(noise, 0x11, sizeof(noise));
	drbg_init();
	CHECK_EQ(drbg_seed(noise, true, "chip", 4), DRBG_OK);
	for (int boot = 0; boot < 20; boot++) {
		CHECK(drbg_generate(outs[boot], sizeof(outs[boot])));
		for (int prev = 0; prev < boot; prev++)
			CHECK(memcmp(outs[prev], outs[boot], 48) != 0);
		reboot();
		/* From the second start on, the noise even fails its tests */
		CHECK_EQ(drbg_seed(noise, false, "chip", 4), DRBG_DEGRADED);
	}
}

TEST(output_is_deterministic_without_new_input)
{
	/* The check on which the tests above rest: no hidden randomness */
	uint8_t noise[32], a[32], b[32], c[32], d[32];

	memset(noise, 0x22, sizeof(noise));
	drbg_init();
	drbg_seed(noise, true, "chip", 4);
	CHECK(drbg_generate(a, 32));

	mock_reset();
	drbg_init();
	drbg_seed(noise, true, "chip", 4);
	CHECK(drbg_generate(b, 32));
	CHECK_MEM(a, b, 32);
	CHECK(drbg_generate(b, 32));
	CHECK(memcmp(a, b, 32) != 0);

	/* A different chip, new input, an event: each changes the output */
	mock_reset();
	drbg_init();
	drbg_seed(noise, true, "chiq", 4);
	CHECK(drbg_generate(c, 32));
	CHECK(memcmp(a, c, 32) != 0);

	mock_reset();
	drbg_init();
	drbg_seed(noise, true, "chip", 4);
	drbg_reseed("x", 1);
	CHECK(drbg_generate(c, 32));
	CHECK(memcmp(a, c, 32) != 0);

	mock_reset();
	drbg_init();
	drbg_seed(noise, true, "chip", 4);
	rng_event(12345);
	CHECK(drbg_generate(d, 32));
	CHECK(memcmp(a, d, 32) != 0);
	CHECK(memcmp(c, d, 32) != 0);
}

TEST(bad_noise_without_seed_file_fails)
{
	uint8_t noise[32], out[32], file[DRBG_SEED_FILE_LEN];

	drbg_init();
	CHECK(!collect(noise, 4096, 1));
	CHECK_EQ(drbg_seed(noise, false, "chip", 4), DRBG_FAILED);
	CHECK(!drbg_generate(out, sizeof(out)));

	/* The file written in that state is not trusted later either */
	CHECK_EQ(seed_file(file), DRBG_SEED_FILE_LEN);
	CHECK_EQ(file[DRBG_SEED_LEN], 0);
	reboot();
	CHECK_EQ(drbg_seed(noise, false, "chip", 4), DRBG_FAILED);
	CHECK(!drbg_generate(out, sizeof(out)));

	/* Healthy noise ends it, and a later bad start lives on the file */
	reboot();
	lcg = 3;
	CHECK(collect(noise, 2048, 0));
	CHECK_EQ(drbg_seed(noise, true, "chip", 4), DRBG_OK);
	CHECK(drbg_generate(out, sizeof(out)));
	reboot();
	CHECK_EQ(drbg_seed(noise, false, "chip", 4), DRBG_DEGRADED);
	CHECK(drbg_generate(out, sizeof(out)));
	CHECK_EQ(seed_file(file), DRBG_SEED_FILE_LEN);
	CHECK_EQ(file[DRBG_SEED_LEN], DRBG_SEED_GOOD);
}

TEST(seed_file_that_cannot_be_replaced)
{
	uint8_t noise[32], out[32];

	memset(noise, 0x33, sizeof(noise));
	drbg_init();
	CHECK_EQ(drbg_seed(noise, true, "chip", 4), DRBG_OK);

	/* Bad noise and the old file still in place: this start could repeat */
	reboot();
	mock_flash_fail_next(1000);
	CHECK_EQ(drbg_seed(noise, false, "chip", 4), DRBG_FAILED);
	CHECK(!drbg_generate(out, sizeof(out)));
	mock_flash_fail_next(0);

	/* With healthy noise the generator works without the store */
	reboot();
	mock_flash_fail_next(1000);
	CHECK_EQ(drbg_seed(noise, true, "chip", 4), DRBG_OK);
	CHECK(drbg_generate(out, sizeof(out)));
	mock_flash_fail_next(0);
}

TEST(power_cut_while_seeding)
{
	/* Wherever the power fails, the next start does not repeat this one */
	uint8_t noise[32], first[32], out[32];

	memset(noise, 0x44, sizeof(noise));
	for (uint32_t cut = 0; cut < 12; cut++) {
		drbg_state_t s;

		mock_reset();
		drbg_init();
		CHECK_EQ(drbg_seed(noise, true, "chip", 4), DRBG_OK);
		reboot();

		mock_flash_cut_after(cut, cut);
		s = drbg_seed(noise, false, "chip", 4);
		memset(first, 0, sizeof(first));
		if (s == DRBG_DEGRADED)
			CHECK(drbg_generate(first, sizeof(first)));
		else
			CHECK_EQ(s, DRBG_FAILED);

		reboot();
		s = drbg_seed(noise, false, "chip", 4);
		CHECK_EQ(s, DRBG_DEGRADED);
		CHECK(drbg_generate(out, sizeof(out)));
		CHECK(memcmp(first, out, 32) != 0);
	}
}

TEST(wipe_brings_a_new_seed_file)
{
	uint8_t noise[32], out[32], file[DRBG_SEED_FILE_LEN];

	memset(noise, 0x55, sizeof(noise));
	drbg_init();
	CHECK_EQ(drbg_seed(noise, true, "chip", 4), DRBG_OK);
	store_wipe();
	CHECK_EQ(seed_file(file), STORE_ERR_NOT_FOUND);
	CHECK(drbg_generate(out, sizeof(out)));
	CHECK_EQ(seed_file(file), DRBG_SEED_FILE_LEN);
	CHECK_EQ(file[DRBG_SEED_LEN], DRBG_SEED_GOOD);
}

TEST(degrade)
{
	uint8_t noise[32], out[32];

	memset(noise, 0x66, sizeof(noise));
	drbg_init();
	drbg_degrade();
	CHECK_EQ(drbg_state(), DRBG_UNSEEDED);
	CHECK_EQ(drbg_seed(noise, true, "chip", 4), DRBG_OK);
	drbg_degrade();
	CHECK_EQ(drbg_state(), DRBG_DEGRADED);
	CHECK(drbg_generate(out, sizeof(out)));
}

TEST(long_output)
{
	static uint8_t out[5000];
	uint8_t noise[32];
	int zeros = 0;

	memset(noise, 0x77, sizeof(noise));
	drbg_init();
	drbg_seed(noise, true, "chip", 4);
	memset(out, 0, sizeof(out));
	CHECK(drbg_generate(out, sizeof(out)));
	for (size_t i = 0; i < sizeof(out); i++)
		zeros += out[i] == 0;
	CHECK(zeros < 60);
	CHECK(memcmp(out, out + 2500, 2500) != 0);
}

TEST_MAIN()
