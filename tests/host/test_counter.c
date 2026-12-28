#include "core/counter.h"
#include "core/store.h"
#include "test.h"

TEST(starts_at_one_and_increases)
{
	uint32_t prev = counter_next();

	CHECK_EQ(prev, 1);
	for (int i = 0; i < 1000; i++) {
		uint32_t next = counter_next();

		CHECK(next > prev);
		prev = next;
	}
	CHECK_EQ(prev, 1001);
}

TEST(value_is_in_the_store)
{
	uint8_t raw[4];

	CHECK_EQ(counter_next(), 1);
	CHECK_EQ(counter_next(), 2);
	CHECK_EQ(store_read(STORE_ID_COUNTER, raw, sizeof(raw)), 4);
	CHECK_EQ(raw[0], 2);

	/* Continues from the stored value */
	raw[0] = 0x00;
	raw[1] = 0x01;
	CHECK_EQ(store_write(STORE_ID_COUNTER, raw, sizeof(raw)), 0);
	CHECK_EQ(counter_next(), 0x101);
}

TEST(exhausted_or_broken_returns_zero)
{
	uint8_t raw[4] = { 0xff, 0xff, 0xff, 0xff };

	CHECK_EQ(store_write(STORE_ID_COUNTER, raw, sizeof(raw)), 0);
	CHECK_EQ(counter_next(), 0);
	CHECK_EQ(counter_next(), 0);

	/* A record of the wrong size is not silently restarted */
	CHECK_EQ(store_write(STORE_ID_COUNTER, raw, 2), 0);
	CHECK_EQ(counter_next(), 0);
}

TEST(after_wipe_starts_again)
{
	CHECK_EQ(counter_next(), 1);
	CHECK_EQ(counter_next(), 2);
	store_wipe();
	CHECK_EQ(counter_next(), 1);
}

TEST_MAIN()
