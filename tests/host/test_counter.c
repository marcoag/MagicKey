#include "core/counter.h"
#include "core/store.h"
#include "test.h"

static uint32_t stored(void)
{
	uint8_t raw[4];

	if (store_read(STORE_ID_COUNTER, raw, sizeof(raw)) != 4)
		return 0;
	return raw[0] | (raw[1] << 8) | ((uint32_t)raw[2] << 16) |
		((uint32_t)raw[3] << 24);
}

static void store(uint32_t v)
{
	uint8_t raw[4] = { v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, v >> 24 };

	CHECK_EQ(store_write(STORE_ID_COUNTER, raw, sizeof(raw)), 0);
}

/* What a reset does to the counter and the store */
static void reboot(void)
{
	mock_flash_power_on();
	counter_resync();
	store_init();
}

TEST(starts_at_one_and_increases)
{
	uint32_t prev;

	counter_resync();
	prev = counter_next();
	CHECK_EQ(prev, 1);
	for (int i = 0; i < 1000; i++) {
		uint32_t next = counter_next();

		CHECK_EQ(next, prev + 1);
		prev = next;
	}
	CHECK_EQ(prev, 1001);
}

TEST(stored_value_is_never_behind)
{
	counter_resync();
	for (int i = 0; i < 200; i++) {
		uint32_t v = counter_next();

		CHECK(v != 0);
		CHECK(stored() >= v);
		CHECK(stored() < v + COUNTER_RESERVE);
	}
}

TEST(writes_only_once_per_block_of_values)
{
	uint32_t before;

	counter_resync();
	CHECK_EQ(counter_next(), 1);
	before = mock_flash_ops();
	for (int i = 0; i < COUNTER_RESERVE - 1; i++)
		counter_next();
	CHECK_EQ(mock_flash_ops(), before);
	counter_next();
	CHECK(mock_flash_ops() > before);
}

TEST(continues_from_the_stored_value)
{
	counter_resync();
	CHECK_EQ(counter_next(), 1);
	CHECK_EQ(counter_next(), 2);
	store(0x100);
	CHECK_EQ(counter_next(), 0x101);
	CHECK_EQ(counter_next(), 0x102);
}

TEST(reset_skips_ahead)
{
	uint32_t v;

	counter_resync();
	for (int i = 0; i < 5; i++)
		v = counter_next();
	CHECK_EQ(v, 5);
	reboot();
	v = counter_next();
	CHECK_EQ(v, COUNTER_RESERVE + 1);
	CHECK_EQ(counter_next(), COUNTER_RESERVE + 2);
}

TEST(exhausted_or_broken_returns_zero)
{
	uint8_t raw[4] = { 0xff, 0xff, 0xff, 0xff };

	counter_resync();
	store(0xfffffffe);
	CHECK_EQ(counter_next(), 0xffffffff);
	CHECK_EQ(counter_next(), 0);
	CHECK_EQ(counter_next(), 0);
	reboot();
	CHECK_EQ(counter_next(), 0);

	/* A record of the wrong size is not silently restarted */
	CHECK_EQ(store_write(STORE_ID_COUNTER, raw, 2), 0);
	CHECK_EQ(counter_next(), 0);
}

TEST(store_failure_returns_zero)
{
	uint32_t v;

	counter_resync();
	for (int i = 0; i < COUNTER_RESERVE; i++)
		v = counter_next();
	CHECK_EQ(v, COUNTER_RESERVE);
	mock_flash_fail_next(1);
	CHECK_EQ(counter_next(), 0);
	mock_flash_fail_next(0);
	v = counter_next();
	CHECK(v > COUNTER_RESERVE);
}

TEST(after_wipe_starts_again)
{
	counter_resync();
	CHECK_EQ(counter_next(), 1);
	CHECK_EQ(counter_next(), 2);
	store_wipe();
	CHECK_EQ(counter_next(), 1);
}

TEST(never_goes_back_over_power_cuts)
{
	uint32_t highest = 0;
	unsigned seed = 4711;
	int resets = 0;

	counter_resync();
	for (int i = 0; i < 30000; i++) {
		uint32_t v;

		seed = seed * 1103515245u + 12345u;
		if ((seed >> 16) % 97 == 0)
			mock_flash_cut_after((seed >> 8) % 8, seed >> 4);
		v = counter_next();
		if (v != 0) {
			CHECK(v > highest);
			highest = v;
		}
		if (mock_flash_is_off() || (seed >> 16) % 211 == 0) {
			reboot();
			resets++;
		}
		if (test_failures) {
			printf("  at step %d\n", i);
			return;
		}
	}
	CHECK(resets > 100);
	CHECK(highest > 20000);
}

TEST(power_cut_at_every_point_of_an_update)
{
	/* The call that moves the stored value ahead, cut everywhere */
	for (uint32_t cut = 0; cut < 40; cut++) {
		uint32_t before, issued, v;

		mock_reset();
		counter_resync();
		for (int i = 0; i < COUNTER_RESERVE; i++)
			before = counter_next();
		CHECK_EQ(before, COUNTER_RESERVE);
		mock_flash_cut_after(cut, cut * 5);
		v = counter_next();
		CHECK(v == 0 || v == before + 1);
		issued = v ? v : before;
		reboot();
		v = counter_next();
		CHECK(v > issued);
		CHECK(v <= before + 1 + 2 * COUNTER_RESERVE);
	}
}

TEST_MAIN()
