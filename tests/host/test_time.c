#include "core/time.h"
#include "test.h"

TEST(millis_and_delay)
{
	CHECK_EQ(millis(), 0);
	delay_ms(25);
	CHECK_EQ(millis(), 25);
	mock_time_advance(1000);
	CHECK_EQ(millis(), 1025);
}

TEST(clock_unset_is_zero)
{
	CHECK_EQ(clock_get(), 0);
	mock_time_advance(5000);
	CHECK_EQ(clock_get(), 0);
}

TEST(clock_runs)
{
	mock_time_advance(123456);
	clock_set(1700000000u);
	CHECK_EQ(clock_get(), 1700000000u);
	mock_time_advance(999);
	CHECK_EQ(clock_get(), 1700000000u);
	mock_time_advance(1);
	CHECK_EQ(clock_get(), 1700000001u);
	mock_time_advance(3600 * 1000);
	CHECK_EQ(clock_get(), 1700003601u);
}

/* millis() wraps after 49.7 days; clock_tick() carries the clock over */
TEST(clock_survives_millis_wrap)
{
	uint32_t expect = 1700000000u;

	mock_time_advance(0xfffff000u);
	clock_set(expect);
	for (int day = 0; day < 120; day++) {
		mock_time_advance(86400u * 1000u);
		expect += 86400u;
		clock_tick();
	}
	CHECK_EQ(clock_get(), expect);
}

TEST_MAIN()
