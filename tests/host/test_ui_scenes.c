/*
 * Plays every screen of the user interface once, as a smoke test under
 * the sanitizers. With UI_DUMP=file in the environment the frames are
 * also written there as text, which tools/preview.sh turns into the
 * pictures in assets/.
 */
#include "ui_host.h"
#include "test.h"

#define FRAME_MS 40

static FILE *dump;

static void snap(void)
{
	CHECK(lit_count() <= LED_COLS * LED_ROWS);
	if (!dump)
		return;
	fprintf(dump, "frame %d\n", fb_brightness());
	for (int y = 0; y < LED_ROWS; y++) {
		for (int x = 0; x < LED_COLS; x++)
			fputc(lit(x, y) ? '#' : '.', dump);
		fputc('\n', dump);
	}
}

/* While set as host_ms_hook, a frame is taken every FRAME_MS. */
static void record(void)
{
	if (millis() % FRAME_MS == 0)
		snap();
}

static void scene(const char *name)
{
	ui_host_reset();
	if (dump)
		fprintf(dump, "scene %s %d\n", name, FRAME_MS);
}

/* Starts a scene of one frame without touching the state. */
static void still(const char *name)
{
	if (dump)
		fprintf(dump, "scene %s %d\n", name, FRAME_MS);
	snap();
}

/* Runs the main loop for ms and records it. */
static void play(uint32_t ms)
{
	host_ms_hook = record;
	loop_ms(ms);
	host_ms_hook = NULL;
}

TEST(boot)
{
	scene("boot");
	ui_boot();
	play((uint32_t)logo_frames() * LOGO_FRAME_MS + 400);
	CHECK(ui_is_idle());

	scene("logo");
	ui_boot();
	loop_ms((uint32_t)logo_key_frame() * LOGO_FRAME_MS + 20);
	snap();
	loop_ms((uint32_t)(logo_frames() - 1 - logo_key_frame()) * LOGO_FRAME_MS);
	still("words");
}

TEST(idle_and_busy)
{
	scene("idle");
	ui_idle();
	play(200);

	scene("busy");
	ui_idle();
	host_ms_hook = record;
	for (int i = 0; i < 2400; i++) {
		ui_busy();
		host_delay_ms(1);
	}
}

TEST(text)
{
	scene("text_short");
	ui_show("WORKING");
	snap();

	scene("text_long");
	ui_show("A TEXT THAT IS TOO LONG");
	play(6500);
}

TEST(confirm)
{
	scene("confirm");
	key_press_at(3600, KEY1, 200);
	host_ms_hook = record;
	CHECK_EQ(ui_confirm("LOGIN EXAMPLE.ORG?", 6000, NULL), UI_YES);
	play(1200);

	scene("confirm_short");
	host_ms_hook = record;
	CHECK_EQ(ui_confirm("LOGIN?", 3000, NULL), UI_TIMEOUT);
	play(1000);

	scene("accepted");
	key_press_at(200, KEY1, 200);
	CHECK_EQ(ui_confirm("OK?", 1000, NULL), UI_YES);
	snap();

	scene("declined");
	key_press_at(200, KEY2, 200);
	CHECK_EQ(ui_confirm("OK?", 1000, NULL), UI_NO);
	snap();

	scene("timed_out");
	CHECK_EQ(ui_confirm("OK?", 1000, NULL), UI_TIMEOUT);
	snap();
}

TEST(codes)
{
	scene("code6");
	ui_show_code("492031", 21, 30);
	snap();

	scene("code7");
	ui_show_code("4920318", 9, 30);
	snap();

	scene("code8");
	ui_show_code("49203187", 30, 30);
	snap();

	scene("code_countdown");
	for (int left = 30; left >= 0; left--) {
		ui_show_code("071546", (uint8_t)left, 30);
		snap();
	}
}

TEST(menu)
{
	static const char *const names[] = {
		"menu_info", "menu_flash", "menu_reset", "menu_off", "menu_exit",
	};

	scene("menu_nav");
	ui_idle();
	key_press_at(100, KEY1, 1300);
	key_press_at(150, KEY2, 1300);
	loop_ms(1600);
	CHECK(menu_is_open());
	for (int i = 0; i < 5; i++) {
		still(names[i]);
		key_press_at(10, KEY2, 200);
		loop_ms(500);
	}

	/* INFO */
	scene("info_nav");
	ui_idle();
	key_press_at(100, KEY1, 1300);
	key_press_at(150, KEY2, 1300);
	key_press_at(1700, KEY1, 200);
	loop_ms(2100);
	still("info");
	play(6000);

	/* RESET, given up one second before the wipe */
	scene("reset_nav");
	ui_idle();
	key_press_at(100, KEY1, 1300);
	key_press_at(150, KEY2, 1300);
	key_press_at(1700, KEY2, 200);
	key_press_at(2200, KEY2, 200);
	loop_ms(2700);
	still("reset");
	key_press_at(10, KEY1, 200); /* select */
	key_press_at(3000, KEY1, 200); /* yes */
	key_press_at(4000, KEY1, 2000); /* held, but not long enough */
	play(7500);
	CHECK(!menu_is_open());
	CHECK_EQ(wipe_count, 0);
}

__attribute__((constructor)) static void open_dump(void)
{
	const char *path = getenv("UI_DUMP");

	if (path && !(dump = fopen(path, "w"))) {
		perror(path);
		exit(1);
	}
}

TEST_MAIN()
