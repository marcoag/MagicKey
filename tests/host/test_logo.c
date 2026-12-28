/* The boot animation: the key, then the name. */
#include "ui_host.h"
#include "test.h"

static const char *const key[LED_ROWS] = {
	"..............############################..",
	".............#............................#.",
	"#############.........###..................#",
	"#...........#........#...#.........###.....#",
	"#..#####....#.......#.###.#.......#...#....#",
	"#...........#.......#.###.#.......#...#....#",
	"#..#####....#.......#.###.#.......#...#....#",
	"#...........#........#...#.........###.....#",
	"#############.........###..................#",
	".............#............................#.",
	"..............############################..",
};

static const char *const words[LED_ROWS] = {
	"............................................",
	"....#...#...........#.....#..#..............",
	"....##.##.................#..#..............",
	"....#.#.#..##...###.#..##.#.#...##..#..#....",
	"....#.#.#....#.#..#.#.#...##...#..#.#..#....",
	"....#...#..###.#..#.#.#...#.#..####.#..#....",
	"....#...#.#..#.#..#.#.#...#..#.#....#..#....",
	"....#...#..###..###.#..##.#..#..###..###....",
	"..................#....................#....",
	"................##...................##.....",
	"............................................",
};

static void draw(int frame)
{
	fb_clear();
	logo_draw(frame);
	fb_flush();
}

TEST(bitmaps_fit_the_display)
{
	ui_host_reset();
	CHECK(glyph_usbkey.w <= LED_COLS && glyph_usbkey.h <= LED_ROWS);
	/* It fills the display along its whole length */
	CHECK(glyph_usbkey.w >= LED_COLS - 2);
	CHECK_EQ(glyph_usbkey_lit.w, glyph_usbkey.w);
	CHECK_EQ(glyph_usbkey_lit.h, glyph_usbkey.h);
	/* The name fits without scrolling, with a margin */
	CHECK(glyph_words.w <= LED_COLS - 2);
	CHECK(glyph_words.h <= LED_ROWS);
	CHECK(glyph_key.w <= LED_COLS && glyph_key.h <= LED_ROWS);
	CHECK(glyph_tick.h <= LED_ROWS && glyph_cross.h <= LED_ROWS);
	CHECK(glyph_hourglass.h <= LED_ROWS);
	CHECK_EQ(glyph_digits.w, 10 * 4);
	CHECK_EQ(glyph_digits.h, FB_CHAR_H);
}

TEST(final_frame_is_the_name)
{
	ui_host_reset();
	draw(logo_frames() - 1);
	if (!fb_is(words))
		print_fb();
	CHECK(fb_is(words));
	CHECK(lit_count() > 60);

	/* Any frame after the animation is the name too */
	draw(logo_frames());
	CHECK(fb_is(words));
	draw(100000);
	CHECK(fb_is(words));
	/* A frame before the first is the first */
	draw(-1);
	CHECK(!fb_is(words));
	CHECK(lit_count() > 0);

	/* The key alone and whole */
	draw(logo_key_frame());
	if (!fb_is(key))
		print_fb();
	CHECK(fb_is(key));
}

TEST(key_slides_in_from_the_right_then_blinks)
{
	int frames, first_full = -1, blinks = 0, left = LED_COLS;
	bool was_lit = false;

	ui_host_reset();
	frames = logo_key_frame();

	for (int f = 0; f <= frames; f++) {
		int edge;
		bool is_lit;

		draw(f);
		CHECK(lit_count() > 0);
		for (int c = 0; c < LED_COLS; c++)
			CHECK_EQ(fb[c] >> LED_ROWS, 0);

		if (first_full < 0) {
			/* Its left end moves to the left and never back; the
			 * right edge of the display is covered from the start */
			for (edge = 0; edge < LED_COLS && !fb[edge]; edge++)
				;
			CHECK(edge < left);
			left = edge;
			CHECK(fb[LED_COLS - 1] != 0);
			if (fb_is(key))
				first_full = f;
			continue;
		}

		/* Afterwards it is the key, at times with the button lit */
		is_lit = !fb_is(key);
		if (is_lit) {
			int more = 0;

			/* The key and a few LEDs more, all in the button */
			for (int y = 0; y < LED_ROWS; y++) {
				for (int x = 0; x < LED_COLS; x++) {
					if (key[y][x] == '#')
						CHECK(lit(x, y));
					else if (lit(x, y))
						more++;
				}
			}
			CHECK(more > 5 && more <= 20);
			CHECK(lit(22, 5) && lit(26, 5) && lit(24, 3));
		}
		if (is_lit && !was_lit)
			blinks++;
		was_lit = is_lit;
	}
	CHECK_EQ(left, 0);
	CHECK(first_full > 10);
	CHECK(first_full * LOGO_FRAME_MS <= 1200);
	CHECK_EQ(blinks, 2);
	CHECK(!was_lit);
}

TEST(key_leaves_to_the_left_and_the_name_follows)
{
	int frames, first_name = -1, key_right = LED_COLS;

	ui_host_reset();
	frames = logo_frames();
	/* Three and a half to four seconds in all */
	CHECK(frames * LOGO_FRAME_MS >= 3500);
	CHECK(frames * LOGO_FRAME_MS <= 4000);

	for (int f = logo_key_frame(); f < frames; f++) {
		int edge;

		draw(f);
		CHECK(lit_count() > 0);
		for (int c = 0; c < LED_COLS; c++)
			CHECK_EQ(fb[c] >> LED_ROWS, 0);
		if (first_name >= 0) {
			/* Once the name is there, nothing changes any more */
			CHECK(fb_is(words));
			continue;
		}
		if (fb_is(words)) {
			first_name = f;
			continue;
		}
		if (fb_is(key))
			continue;

		/*
		 * In between: the top and bottom rows belong to the key
		 * only, and its right end moves to the left and never back.
		 */
		for (edge = LED_COLS; edge > 0 && !lit(edge - 1, 0); edge--)
			;
		CHECK(edge < key_right);
		key_right = edge;
	}
	CHECK(key_right <= 2);
	CHECK(first_name > logo_key_frame() + 5);
	/* The name stays for about a second */
	CHECK((frames - first_name) * LOGO_FRAME_MS >= 900);
	CHECK((frames - first_name) * LOGO_FRAME_MS <= 1200);
}

TEST(boot_animation_ends_with_the_idle_screen)
{
	uint32_t length;

	ui_host_reset();
	length = (uint32_t)logo_frames() * LOGO_FRAME_MS;
	ui_boot();
	CHECK(!ui_is_idle());
	CHECK(lit_count() > 0);
	loop_ms((uint32_t)logo_key_frame() * LOGO_FRAME_MS + 20);
	CHECK(fb_is(key));
	loop_ms(length - (uint32_t)logo_key_frame() * LOGO_FRAME_MS - 70);
	CHECK(!ui_is_idle());
	CHECK(fb_is(words));
	loop_ms(100);
	CHECK(ui_is_idle());
	CHECK(!fb_is(words));
	CHECK(lit_count() > 0);
}

TEST(boot_animation_gives_way_to_a_request)
{
	ui_host_reset();
	ui_boot();
	loop_ms(300);
	key_press_at(300, KEY1, 200);
	CHECK_EQ(ui_confirm("LOGIN?", 5000, NULL), UI_YES);
	CHECK(ui_is_idle());
	loop_ms(5000);
	CHECK(ui_is_idle());
	CHECK(!fb_is(words) && !fb_is(key));
}

TEST_MAIN()
