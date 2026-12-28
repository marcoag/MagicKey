/* Framebuffer drawing: canvas and flush, clipping, rectangles, images. */
#include "ui_host.h"
#include "test.h"

static const uint8_t corner_bits[] = {
	0x07, 0x02, /* ###......# */
	0x01, 0x02, /* #........# */
	0x01, 0x03, /* #.......## */
};
static const xbm_t corner = { corner_bits, 10, 3 };

static void start(void)
{
	ui_host_reset();
	fb_clear();
	fb_flush();
}

TEST(drawing_shows_only_after_flush)
{
	start();
	fb_rect(0, 0, LED_COLS, LED_ROWS, FB_SET);
	CHECK(fb_get(0, 0));
	CHECK_EQ(lit_count(), 0);
	fb_flush();
	CHECK_EQ(lit_count(), LED_COLS * LED_ROWS);
	fb_clear();
	CHECK_EQ(lit_count(), LED_COLS * LED_ROWS);
	fb_flush();
	CHECK_EQ(lit_count(), 0);
}

TEST(rect_set_clear_invert_and_clipping)
{
	start();
	fb_rect(-5, -5, 8, 8, FB_SET); /* 3x3 remain */
	fb_rect(LED_COLS - 2, LED_ROWS - 1, 10, 10, FB_SET); /* 2x1 remain */
	fb_rect(10, 3, 0, 5, FB_SET);
	fb_rect(10, 3, 5, 0, FB_SET);
	fb_rect(10, 3, -2, -2, FB_SET);
	fb_rect(100, 3, 5, 5, FB_SET);
	fb_rect(10, 30, 5, 5, FB_SET);
	fb_flush();
	CHECK_EQ(lit_count(), 9 + 2);
	CHECK(lit(2, 2));
	CHECK(!lit(3, 3));
	CHECK(lit(LED_COLS - 1, LED_ROWS - 1));

	fb_rect(0, 0, LED_COLS, LED_ROWS, FB_INVERT);
	fb_flush();
	CHECK_EQ(lit_count(), LED_COLS * LED_ROWS - 11);
	fb_rect(1, 0, LED_COLS, LED_ROWS, FB_CLEAR);
	fb_flush();
	CHECK_EQ(lit_count(), LED_ROWS - 3);
	CHECK(!fb_get(-1, 0));
	CHECK(!fb_get(0, LED_ROWS));
}

TEST(text_is_clipped_at_every_edge)
{
	start();
	fb_draw_text("A", 0, 0);
	fb_flush();
	/* 5x7 glyph after one empty column */
	CHECK_EQ(fb[0], 0);
	CHECK(lit_count() > 10);
	CHECK_EQ(fb[6], 0);

	for (int x = -40; x < LED_COLS + 10; x += 3) {
		for (int y = -12; y < LED_ROWS + 5; y += 2) {
			fb_clear();
			fb_draw_text("MW@#", x, y);
			fb_draw_text_small("MW@#", x, y);
			fb_draw_xbm(&corner, x, y);
			fb_flush();
			for (int c = 0; c < LED_COLS; c++)
				CHECK_EQ(fb[c] >> LED_ROWS, 0);
		}
	}

	/* Characters outside the font do not read outside its table */
	fb_clear();
	fb_draw_text("\x01\x7f\x80\xff", 0, 0);
	fb_draw_text_small("\x01\x7f\x80\xff", 0, 0);
	fb_flush();
	CHECK_EQ(fb_text_width("abc"), 3 * FB_CHAR_W);
}

TEST(image_and_part_of_an_image)
{
	start();
	fb_draw_xbm(&corner, 2, 1);
	fb_flush();
	CHECK_EQ(lit_count(), 9);
	CHECK(lit(2, 1) && lit(4, 1) && lit(2, 3));
	CHECK(lit(11, 1) && lit(11, 2) && lit(11, 3) && lit(10, 3));
	CHECK(!lit(10, 2));

	/* The two columns on the right, moved to the left edge */
	fb_clear();
	fb_draw_xbm_part(&corner, 8, 2, 0, 0);
	fb_flush();
	CHECK_EQ(lit_count(), 4);
	CHECK(lit(1, 0) && lit(1, 1) && lit(1, 2) && lit(0, 2));

	/* Parts beyond the image are cut down to it */
	fb_clear();
	fb_draw_xbm_part(&corner, -3, 5, 0, 0);
	fb_draw_xbm_part(&corner, 9, 50, 20, 0);
	fb_draw_xbm_part(&corner, 50, 5, 30, 0);
	fb_draw_xbm_part(&corner, 0, 0, 40, 0);
	fb_flush();
	CHECK(lit(3, 0) && lit(4, 0) && !lit(2, 0) && !lit(5, 0));
	CHECK(lit(20, 1) && !lit(21, 1));
	CHECK_EQ(lit_count(), 2 + 2 + 3);
}

TEST(scrolling_text_enters_right_and_leaves_left)
{
	int steps;

	start();
	steps = fb_scroll_text("HI", 0);
	fb_flush();
	CHECK_EQ(steps, 2 * FB_CHAR_W + LED_COLS);
	CHECK_EQ(lit_count(), 0);
	fb_scroll_text("HI", 3);
	fb_flush();
	CHECK(lit_count() > 0);
	CHECK_EQ(lit_in_row(5, 0, LED_COLS - 3), 0);
	fb_scroll_text("HI", steps - 2);
	fb_flush();
	CHECK(lit_count() > 0);
	CHECK_EQ(lit_in_row(5, 3, LED_COLS), 0);
}

TEST(brightness_is_limited)
{
	start();
	fb_set_brightness(-3);
	CHECK_EQ(fb_brightness(), 0);
	fb_set_brightness(99);
	CHECK_EQ(fb_brightness(), BRIGHTNESS_LEVELS - 1);
	fb_set_brightness(2);
	CHECK_EQ(fb_brightness(), 2);
}

TEST_MAIN()
