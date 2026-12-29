/*
 * The buttons feed the random number generator: every debounced edge is
 * an rng_event(), which changes what the generator gives out next. Runs
 * the real button code on scripted pins.
 */
#include "ui_host.h"
#include "core/drbg.h"
#include "core/rng.h"
#include "test.h"

/* The first output after a start with fixed noise and then a second of what() */
static void output_after(void (*what)(void), uint8_t out[32])
{
	uint8_t noise[32];

	memset(noise, 0x22, sizeof(noise));
	mock_reset();
	ui_host_reset();
	drbg_init();
	drbg_seed(noise, true, "chip", 4);
	if (what)
		what();
	host_delay_ms(1000);
	CHECK(drbg_generate(out, 32));
}

static void press(void)
{
	key_press_at(100, KEY1, 400);
}

static void press_one_scan_later(void)
{
	key_press_at(100 + BTN_SCAN_MS, KEY1, 400);
}

static void press_and_hold(void)
{
	key_at(100, KEY1, true);
}

static void press_other(void)
{
	key_press_at(100, KEY2, 400);
}

/* Too short for the debouncing to see */
static void glitch(void)
{
	key_press_at(100, KEY1, 30);
}

TEST(button_edges_reach_the_generator)
{
	uint8_t idle[32], again[32], a[32], b[32];

	/* The check this test rests on: without buttons nothing changes */
	output_after(NULL, idle);
	output_after(NULL, again);
	CHECK_MEM(idle, again, 32);

	output_after(press, a);
	CHECK(memcmp(a, idle, 32) != 0);
	output_after(press, again);
	CHECK_MEM(a, again, 32);

	/* When it happens counts, to the scan */
	output_after(press_one_scan_later, b);
	CHECK(memcmp(b, idle, 32) != 0);
	CHECK(memcmp(b, a, 32) != 0);

	/* The release is an event of its own */
	output_after(press_and_hold, b);
	CHECK(memcmp(b, idle, 32) != 0);
	CHECK(memcmp(b, a, 32) != 0);

	output_after(press_other, b);
	CHECK(memcmp(b, idle, 32) != 0);
}

TEST(what_the_debouncing_drops_is_no_event)
{
	uint8_t idle[32], out[32];

	output_after(NULL, idle);
	output_after(glitch, out);
	CHECK_MEM(out, idle, 32);
}

/* Taking the events in the main loop does not hide them from the generator */
TEST(events_are_seen_whoever_takes_the_press)
{
	uint8_t idle[32], out[32];
	uint8_t noise[32];

	output_after(NULL, idle);

	memset(noise, 0x22, sizeof(noise));
	mock_reset();
	ui_host_reset();
	drbg_init();
	drbg_seed(noise, true, "chip", 4);
	key_press_at(100, KEY1, 200);
	CHECK_EQ(ui_confirm("LOGIN?", 900, NULL), UI_YES);
	CHECK(drbg_generate(out, 32));
	CHECK(memcmp(out, idle, 32) != 0);
}

TEST_MAIN()
