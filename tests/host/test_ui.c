/* The real user interface on a simulated display, buttons and clock. */
#include "ui_host.h"
#include "test.h"

#define MARK_X (LED_COLS - 5) /* the mark of the YES key, right edge */

static int idle_calls;
static uint32_t idle_last, idle_max_gap;

static void idle_start(void)
{
	idle_calls = 0;
	idle_max_gap = 0;
	idle_last = millis();
}

static void idle_count(void)
{
	uint32_t gap = millis() - idle_last;

	idle_calls++;
	if (gap > idle_max_gap)
		idle_max_gap = gap;
	idle_last = millis();
}

static void idle_cancel_at_30(void)
{
	idle_count();
	if (idle_calls == 30)
		ui_cancel();
}

static ui_answer_t nested_answer;

static void idle_nested(void)
{
	if (idle_calls++ == 0)
		nested_answer = ui_confirm("NESTED", 1000, NULL);
}

/* What nothing should do: draw while the question is up */
static void idle_meddle(void)
{
	ui_show("X");
	ui_idle();
	ui_show_code("123456", 1, 30);
	ui_busy();
	ui_boot();
	ui_menu("M", 0, 3);
}

/* Is the frame this glyph, centred? */
static bool shows(const xbm_t *glyph)
{
	int x0 = (LED_COLS - glyph->w) / 2, y0 = (LED_ROWS - glyph->h) / 2;
	int n = 0;

	fb_clear();
	fb_draw_xbm(glyph, x0, y0);
	for (int x = 0; x < LED_COLS; x++) {
		for (int y = 0; y < LED_ROWS; y++) {
			if (fb_get(x, y) != lit(x, y))
				return false;
			n += lit(x, y);
		}
	}
	return n > 0;
}

TEST(key1_is_yes)
{
	uint32_t start;

	ui_host_reset();
	start = millis();
	key_press_at(1000, KEY1, 200);
	CHECK_EQ(ui_confirm("LOGIN?", 30000, NULL), UI_YES);
	/* Answered when the debounced press arrived, not at the timeout */
	CHECK(millis() - start >= 1000);
	CHECK(millis() - start <= 1200);
	CHECK(ui_is_idle());
	CHECK(shows(&glyph_tick));
}

TEST(key2_is_no)
{
	ui_host_reset();
	key_press_at(500, KEY2, 200);
	CHECK_EQ(ui_confirm("LOGIN?", 30000, NULL), UI_NO);
	CHECK(millis() <= 700);
	CHECK(ui_is_idle());
	CHECK(shows(&glyph_cross));
}

TEST(nobody_there_is_a_timeout)
{
	uint32_t start;

	ui_host_reset();
	start = millis();
	CHECK_EQ(ui_confirm("LOGIN?", 3000, NULL), UI_TIMEOUT);
	CHECK(millis() - start >= 3000);
	CHECK(millis() - start <= 3020);
	CHECK(ui_is_idle());
	CHECK(shows(&glyph_hourglass));

	/* No time at all */
	start = millis();
	CHECK_EQ(ui_confirm("LOGIN?", 0, NULL), UI_TIMEOUT);
	CHECK_EQ(millis(), start);
}

TEST(cancel_from_the_idle_callback)
{
	uint32_t start;

	ui_host_reset();
	start = millis();
	key_press_at(2000, KEY1, 200);
	idle_start();
	CHECK_EQ(ui_confirm("LOGIN?", 30000, idle_cancel_at_30), UI_TIMEOUT);
	CHECK_EQ(idle_calls, 30);
	CHECK(millis() - start <= 320);
	CHECK(ui_is_idle());
	CHECK(shows(&glyph_hourglass));

	/* A cancel outside of ui_confirm() does not touch the next one */
	loop_ms(3000);
	ui_cancel();
	key_press_at(200, KEY1, 200);
	CHECK_EQ(ui_confirm("LOGIN?", 30000, NULL), UI_YES);
}

TEST(idle_callback_at_least_every_50_ms)
{
	ui_host_reset();

	idle_start();
	CHECK_EQ(ui_confirm("A QUESTION THAT SCROLLS", 5000, idle_count),
			UI_TIMEOUT);
	CHECK(idle_calls >= 5000 / 50);
	CHECK(idle_max_gap <= 50);
	/* Also between the last call and the return */
	CHECK(millis() - idle_last <= 50);

	key_press_at(700, KEY2, 300);
	idle_start();
	CHECK_EQ(ui_confirm("OK?", 5000, idle_count), UI_NO);
	CHECK(idle_calls >= 10);
	CHECK(idle_max_gap <= 50);
	CHECK(millis() - idle_last <= 50);
}

TEST(nested_confirm_is_no_at_once)
{
	ui_host_reset();
	idle_calls = 0;
	nested_answer = UI_YES;
	key_press_at(400, KEY1, 200);
	CHECK_EQ(ui_confirm("OUTER", 5000, idle_nested), UI_YES);
	CHECK_EQ(nested_answer, UI_NO);
	CHECK(idle_calls > 1);
}

TEST(button_held_at_the_start_does_not_count)
{
	uint32_t start;

	ui_host_reset();
	/* KEY1 is down before the question and stays down for a second */
	key_at(0, KEY1, true);
	loop_ms(300);
	key_at(1000, KEY1, false);
	CHECK_EQ(ui_confirm("LOGIN?", 3000, NULL), UI_TIMEOUT);

	/* Released and pressed again, it counts */
	ui_host_reset();
	start = millis();
	key_at(0, KEY1, true);
	loop_ms(300);
	key_at(1000, KEY1, false);
	key_press_at(1500, KEY1, 200);
	CHECK_EQ(ui_confirm("LOGIN?", 3000, NULL), UI_YES);
	CHECK(millis() - start >= 1800);
}

TEST(button_held_after_the_answer_triggers_nothing)
{
	ui_host_reset();
	/* The press that answers goes on for two more seconds */
	key_press_at(300, KEY1, 2500);
	CHECK_EQ(ui_confirm("LOGIN?", 5000, NULL), UI_YES);
	CHECK(ui_is_idle());
	loop_ms(4000);
	CHECK_EQ(otp_events[1], 0);
	CHECK_EQ(otp_events[2], 0);
	CHECK(!btn_take_down(KEY1));
	CHECK(!btn_take_press(KEY1));

	/* The next long press is one again */
	key_press_at(100, KEY1, 800);
	loop_ms(1500);
	CHECK_EQ(otp_events[1], 1);
}

static int bar, last_bar;
static bool mark_on, mark_off, moved, have_first;
static uint16_t first_frame[LED_COLS];

/* Looks at the confirmation screen every 100 ms. */
static void watch_confirm(void)
{
	if (millis() % 100 != 50)
		return;
	bar = lit_in_row(LED_ROWS - 1, 0, LED_COLS);
	CHECK(bar <= last_bar);
	CHECK(bar >= 1);
	/* The bar is one piece that starts at the left */
	CHECK(lit(0, LED_ROWS - 1));
	CHECK_EQ(lit_in_row(LED_ROWS - 1, bar, LED_COLS), 0);
	last_bar = bar;

	if (lit_in_row(3, MARK_X, LED_COLS) && lit_in_row(6, MARK_X, LED_COLS))
		mark_on = true;
	else
		mark_off = true;
	/* The text keeps out of the columns of the mark */
	CHECK_EQ(lit_in_row(1, MARK_X - 1, LED_COLS), 0);
	CHECK_EQ(lit_in_row(7, MARK_X - 1, LED_COLS), 0);
	/* Rows 0, 8 and 9 stay empty */
	CHECK_EQ(lit_in_row(0, 0, LED_COLS) + lit_in_row(8, 0, LED_COLS) +
			lit_in_row(9, 0, LED_COLS), 0);

	/* Does the text move? Leave the bar out of the comparison */
	for (int x = 0; x < MARK_X - 1; x++) {
		uint16_t col = fb[x] & ((1u << (LED_ROWS - 1)) - 1);

		if (have_first && col != first_frame[x])
			moved = true;
		if (!have_first)
			first_frame[x] = col;
	}
	have_first = true;
}

TEST(confirm_screen_has_mark_and_countdown)
{
	ui_host_reset();
	last_bar = LED_COLS;
	mark_on = mark_off = moved = have_first = false;
	host_ms_hook = watch_confirm;
	CHECK_EQ(ui_confirm("A QUESTION THAT SCROLLS", 4000, NULL), UI_TIMEOUT);
	host_ms_hook = NULL;
	CHECK(last_bar <= 2);
	CHECK(mark_on);
	CHECK(mark_off);
	CHECK(moved);

	/* A short question stands still */
	ui_host_reset();
	last_bar = LED_COLS;
	mark_on = mark_off = moved = have_first = false;
	host_ms_hook = watch_confirm;
	CHECK_EQ(ui_confirm("LOGIN?", 4000, NULL), UI_TIMEOUT);
	host_ms_hook = NULL;
	CHECK(mark_on && mark_off);
	CHECK(!moved);
}

TEST(nothing_else_draws_during_a_confirm)
{
	ui_host_reset();
	key_press_at(500, KEY2, 200);
	CHECK_EQ(ui_confirm("LOGIN?", 3000, idle_meddle), UI_NO);
	CHECK(ui_is_idle());
	CHECK(shows(&glyph_cross));
}

TEST(answer_stays_briefly_then_the_dim_emblem)
{
	int min_x = LED_COLS, max_x = 0;

	ui_host_reset();
	key_press_at(300, KEY1, 200);
	(void)ui_confirm("LOGIN?", 3000, NULL);
	CHECK(shows(&glyph_tick));
	CHECK(fb_brightness() > 0);
	/* A feature that calls ui_idle() when done does not wipe the answer */
	ui_idle();
	loop_ms(400);
	CHECK(shows(&glyph_tick));
	loop_ms(600);
	CHECK(!shows(&glyph_tick));
	CHECK(ui_is_idle());

	/* The emblem: few LEDs, lowest brightness */
	CHECK_EQ(fb_brightness(), 0);
	CHECK(lit_count() > 0);
	CHECK(lit_count() <= 30);

	/* Over a few minutes it has been all over the display */
	for (int i = 0; i < 300; i++) {
		loop_ms(1000);
		CHECK(lit_count() > 0 && lit_count() <= 30);
		for (int x = 0; x < LED_COLS; x++) {
			if (!fb[x])
				continue;
			if (x < min_x)
				min_x = x;
			if (x > max_x)
				max_x = x;
		}
	}
	CHECK_EQ(min_x, 0);
	CHECK_EQ(max_x, LED_COLS - 1);
	CHECK(ui_is_idle());
}

TEST(show_centres_short_text_and_scrolls_long_text)
{
	uint16_t first[LED_COLS];
	int left, right;

	ui_host_reset();
	CHECK(!ui_is_idle());
	CHECK_EQ(lit_count(), 0);

	ui_show("HH");
	CHECK(!ui_is_idle());
	CHECK_EQ(fb_brightness(), 1);
	for (left = 0; left < LED_COLS && !fb[left]; left++)
		;
	for (right = LED_COLS - 1; right > 0 && !fb[right]; right--)
		;
	CHECK_EQ(right - left + 1, 2 * FB_CHAR_W - 1);
	CHECK(left - (LED_COLS - 1 - right) <= 1);
	CHECK((LED_COLS - 1 - right) - left <= 1);
	memcpy(first, fb, sizeof(fb));
	loop_ms(3000);
	CHECK_MEM(first, fb, sizeof(fb));

	/* Seven characters still fit */
	ui_show("WORKING");
	memcpy(first, fb, sizeof(fb));
	loop_ms(3000);
	CHECK_MEM(first, fb, sizeof(fb));

	/* Eight do not: readable from the left edge at first, then moving */
	ui_show("TOO LONG");
	CHECK(fb[0] != 0);
	memcpy(first, fb, sizeof(fb));
	loop_ms(300);
	CHECK_MEM(first, fb, sizeof(fb));
	loop_ms(1500);
	CHECK(memcmp(first, fb, sizeof(fb)) != 0);
	/* It goes out to the left and comes back in from the right */
	loop_ms(700);
	CHECK_EQ(lit_count(), 0);
	loop_ms(400);
	CHECK(lit_count() > 0);
	CHECK_EQ(lit_in_row(5, 0, LED_COLS / 2), 0);

	/* The longest text and beyond */
	ui_show("0123456789012345678901234567890123456789012345678901234567890123"
		"456789");
	loop_ms(30000);
	ui_show("");
	loop_ms(100);
	CHECK_EQ(lit_count(), 0);

	ui_idle();
	CHECK(ui_is_idle());
	ui_show("AGAIN");
	CHECK(!ui_is_idle());
}

/* The lit pixels of the digits (not the bar) left and right of the middle. */
static void code_halves(int *l, int *r)
{
	*l = *r = 0;
	for (int y = 0; y < LED_ROWS - 1; y++) {
		*l += lit_in_row(y, 0, LED_COLS / 2);
		*r += lit_in_row(y, LED_COLS / 2, LED_COLS);
	}
}

TEST(code_is_shown_large_with_its_time_left)
{
	static const char *const code6[LED_ROWS] = {
		"............................................",
		"......#...###...###......###..#####...#.....",
		".....##..#...#.#...#....#...#....#...##.....",
		"....#.#..#...#.....#....#..##...#.....#.....",
		"...#..#...####....#.....#.#.#....#....#.....",
		"...#####.....#...#......##..#.....#...#.....",
		"......#.....#...#.......#...#.#...#...#.....",
		"......#...##...#####.....###...###...###....",
		"............................................",
		"............................................",
		"######################......................",
	};
	static const char *const code8[LED_ROWS] = {
		"............................................",
		"....#..##...##...##.....###....#...##..####.",
		"...##.#..#.#..#.#..#.......#..##..#..#....#.",
		"..#.#.#..#....#.#..#.......#...#..#..#....#.",
		".#..#..###...#..#..#.....##....#...##....#..",
		".####....#..#...#..#.......#...#..#..#...#..",
		"....#....#.#....#..#.......#...#..#..#..#...",
		"....#..##..####..##.....###...###..##...#...",
		"............................................",
		"............................................",
		"############################################",
	};
	uint16_t a[LED_COLS];
	int l, r;

	ui_host_reset();
	ui_show_code("492031", 15, 30);
	if (!fb_is(code6))
		print_fb();
	CHECK(fb_is(code6));
	CHECK(!ui_is_idle());

	ui_show_code("49203187", 30, 30);
	if (!fb_is(code8))
		print_fb();
	CHECK(fb_is(code8));

	/* The bar follows the time, the digits stay */
	for (int left = 30; left >= 0; left--) {
		ui_show_code("492031", (uint8_t)left, 30);
		CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS),
				(left * LED_COLS + 29) / 30);
		CHECK(lit(6, 1) && lit(5, 2));
	}
	ui_show_code("492031", 31, 30);
	CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS), LED_COLS);
	ui_show_code("492031", 5, 0);
	CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS), 0);

	/* Other digits, other picture */
	memcpy(a, fb, sizeof(fb));
	ui_show_code("492032", 5, 0);
	CHECK(memcmp(a, fb, sizeof(fb)) != 0);

	/* 1 to 8 digits all fit, with a margin, and fill both halves */
	for (int n = 1; n <= 8; n++) {
		char digits[9] = "86427531";

		digits[n] = '\0';
		ui_show_code(digits, 0, 30);
		CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS), 0);
		CHECK(lit_count() >= n * 7);
		CHECK_EQ(lit_in_row(0, 0, LED_COLS), 0);
		CHECK_EQ(lit_in_row(8, 0, LED_COLS), 0);
		code_halves(&l, &r);
		CHECK(l > 0 && r > 0);
		CHECK(fb[0] == 0 && fb[LED_COLS - 1] == 0);
	}

	/* Every digit in both sizes */
	ui_show_code("0123456", 1, 2);
	ui_show_code("01234567", 1, 2);
	code_halves(&l, &r);
	CHECK(l > 30 && r > 30);
	ui_show_code("89898989", 1, 2);
	loop_ms(2000);
	CHECK(!ui_is_idle());

	/* Not a code: shown as text */
	ui_show_code("123456789", 15, 30);
	CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS), 0);
	CHECK(lit_count() > 0);
	ui_show_code("12AB", 15, 30);
	CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS), 0);
	CHECK(lit_count() > 0);
	ui_show_code("", 15, 30);
	CHECK_EQ(lit_count(), 0);

	ui_idle();
	CHECK(ui_is_idle());
}

static bool code_seen_by_idle;

static void idle_code_shown(void)
{
	code_seen_by_idle |= ui_code_shown();
}

TEST(code_shown_tells_whether_the_code_screen_is_up)
{
	ui_host_reset();
	CHECK(!ui_code_shown());
	ui_boot();
	CHECK(!ui_code_shown());
	ui_idle();
	CHECK(!ui_code_shown());

	ui_show_code("492031", 15, 30);
	CHECK(ui_code_shown());
	/* Moving the bar, the mark of ui_busy() and time change nothing */
	ui_show_code("492031", 14, 30);
	ui_busy();
	loop_ms(3000);
	CHECK(ui_code_shown());
	ui_show_code("12345678", 0, 0);
	CHECK(ui_code_shown());

	/* Every other screen ends it */
	ui_show("TEXT");
	CHECK(!ui_code_shown());
	ui_show_code("492031", 15, 30);
	ui_idle();
	CHECK(!ui_code_shown());
	ui_show_code("492031", 15, 30);
	ui_menu("INFO", 0, 5);
	CHECK(!ui_code_shown());
	ui_show_code("492031", 15, 30);
	code_seen_by_idle = false;
	CHECK_EQ(ui_confirm("LOGIN?", 300, idle_code_shown), UI_TIMEOUT);
	CHECK(!code_seen_by_idle);
	CHECK(!ui_code_shown());

	/* What is not a code is a text */
	ui_show_code("123456789", 15, 30);
	CHECK(!ui_code_shown());
	ui_show_code("12AB", 15, 30);
	CHECK(!ui_code_shown());
}

TEST(busy_mark_runs_and_goes_away)
{
	int min_x = LED_COLS, max_x = 0;

	ui_host_reset();
	ui_idle();
	loop_ms(100);
	CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS), 0);

	/* A long computation: no main loop, only ui_busy() */
	for (int i = 0; i < 3000; i++) {
		ui_busy();
		host_delay_ms(1);
		if (i < 30)
			continue;
		CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS), 5);
		for (int x = 0; x < LED_COLS; x++) {
			if (!lit(x, LED_ROWS - 1))
				continue;
			if (x < min_x)
				min_x = x;
			if (x > max_x)
				max_x = x;
		}
	}
	CHECK_EQ(min_x, 0);
	CHECK_EQ(max_x, LED_COLS - 1);
	CHECK(ui_is_idle());
	CHECK(fb_brightness() > 0);

	/* Back in the main loop it is gone within half a second */
	loop_ms(500);
	CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS), 0);
	CHECK_EQ(fb_brightness(), 0);

	/* On a text it leaves the text alone */
	ui_show("SIGN");
	for (int i = 0; i < 100; i++) {
		ui_busy();
		host_delay_ms(1);
	}
	CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS), 5);
	CHECK(lit_in_row(5, 0, LED_COLS) > 0);
	CHECK(!ui_is_idle());
	loop_ms(500);
	CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS), 0);
	CHECK(lit_in_row(5, 0, LED_COLS) > 0);
}

TEST(hold_needs_a_release_and_an_unbroken_press)
{
	uint32_t start;

	ui_host_reset();
	start = millis();
	/* Down from before: only a later press counts, and only a whole one */
	key_at(0, KEY1, true);
	loop_ms(300);
	key_at(1500, KEY1, false);
	key_press_at(2000, KEY1, 800); /* too short */
	key_press_at(3200, KEY1, 2500);
	CHECK(ui_hold("HOLD K1", key1_down, KEY2, 2000, 10000));
	CHECK(millis() - start >= 300 + 3200 + 2000);
	CHECK(millis() - start <= 300 + 3200 + 2000 + 200);
	CHECK(ui_is_idle());
	CHECK(shows(&glyph_tick));

	/* Held from before and never released */
	ui_host_reset();
	key_at(0, KEY1, true);
	loop_ms(300);
	CHECK(!ui_hold("HOLD K1", key1_down, KEY2, 2000, 5000));
	CHECK(shows(&glyph_hourglass));

	/* The other button gives up */
	ui_host_reset();
	start = millis();
	key_press_at(200, KEY1, 3000);
	key_press_at(1000, KEY2, 200);
	CHECK(!ui_hold("HOLD K1", key1_down, KEY2, 2000, 5000));
	CHECK(millis() - start <= 1200);
	CHECK(shows(&glyph_cross));

	/* Nobody */
	ui_host_reset();
	start = millis();
	CHECK(!ui_hold("HOLD K1", key1_down, KEY2, 2000, 5000));
	CHECK(millis() - start >= 5000);
}

static int hold_bar_max;

static void watch_hold(void)
{
	int b = lit_in_row(LED_ROWS - 1, 0, LED_COLS);

	CHECK_EQ(b, lit_in_row(LED_ROWS - 2, 0, LED_COLS));
	if (b > hold_bar_max)
		hold_bar_max = b;
	/* Empty until the button is down */
	if (!key_raw[KEY1] && hold_bar_max == 0)
		CHECK_EQ(b, 0);
}

TEST(hold_bar_fills)
{
	ui_host_reset();
	hold_bar_max = 0;
	key_press_at(500, KEY1, 3000);
	host_ms_hook = watch_hold;
	CHECK(ui_hold("HOLD K1", key1_down, KEY2, 2000, 5000));
	host_ms_hook = NULL;
	CHECK(hold_bar_max >= LED_COLS - 2);
}

TEST_MAIN()
