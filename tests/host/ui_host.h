#ifndef UI_HOST_H
#define UI_HOST_H

/*
 * Runs the real user interface (src/board: framebuffer, buttons, ui.c,
 * logo, menu) in a host test, on simulated time and scripted buttons.
 *
 * Include this first in a test file, before test.h. It compiles the board
 * sources into the test itself. Their public functions are renamed
 * (ui_confirm becomes real_ui_confirm and so on), because the scripted
 * mocks of the same names stay linked for the rest of the firmware; inside
 * this file and the test the plain names mean the real ones.
 *
 * The hardware underneath is replaced here:
 *   time     delay_ms() moves the mock clock millisecond by millisecond,
 *            runs the button scan like the tick interrupt does and
 *            calls host_ms_hook
 *   buttons  key_at() scripts the pins; the real debouncing runs on them
 *   power    poweroff(), system_reset(), enter_bootloader() are counted
 *   store    the real one, with store_wipe() counted
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ui_confirm real_ui_confirm
#define ui_cancel real_ui_cancel
#define ui_show real_ui_show
#define ui_idle real_ui_idle
#define ui_is_idle real_ui_is_idle
#define ui_tick real_ui_tick
#define ui_show_code real_ui_show_code
#define ui_code_shown real_ui_code_shown
#define ui_busy real_ui_busy
#define delay_ms host_delay_ms

#include "board/button.h"
#include "core/store.h"
#include "core/time.h"
#include "core/ui.h"
#include "core/ui_ext.h"
#include "mock.h"

#define UNUSED __attribute__((unused))

/* Buttons: the pin states and a script of changes at given times. */

#define KEY_BOOT 2 /* the boot pin, for key_at() */
#define KEY_SCRIPT_MAX 64

static bool key_raw[3];
static struct {
	uint32_t at;
	uint8_t key;
	bool down;
	bool done;
} key_script[KEY_SCRIPT_MAX];
static int key_script_len;

/* The pin of key changes ms milliseconds from now (0: at the next tick). */
UNUSED static void key_at(uint32_t ms, int key, bool down)
{
	int n = 0;

	/* Drop what is over */
	for (int i = 0; i < key_script_len; i++) {
		if (!key_script[i].done)
			key_script[n++] = key_script[i];
	}
	key_script_len = n;

	if (key_script_len >= KEY_SCRIPT_MAX) {
		fprintf(stderr, "key_at: script full\n");
		abort();
	}
	key_script[key_script_len].at = millis() + ms;
	key_script[key_script_len].key = (uint8_t)key;
	key_script[key_script_len].down = down;
	key_script[key_script_len].done = false;
	key_script_len++;
}

/*
 * The key goes down ms milliseconds from now and stays down for len. The
 * debouncing needs 6 scans (120 ms) to see a press, and as long to see
 * the release.
 */
UNUSED static void key_press_at(uint32_t ms, int key, uint32_t len)
{
	key_at(ms, key, true);
	key_at(ms + len, key, false);
}

static void key_script_run(void)
{
	for (int i = 0; i < key_script_len; i++) {
		if (key_script[i].done ||
				(int32_t)(millis() - key_script[i].at) < 0)
			continue;
		key_raw[key_script[i].key] = key_script[i].down;
		key_script[i].done = true;
	}
}

bool host_key_raw(int key)
{
	return key_raw[key];
}

bool host_boot_key_raw(void)
{
	return key_raw[KEY_BOOT];
}

/* Called after every simulated millisecond, if set. */
static void (*host_ms_hook)(void);

void host_delay_ms(uint32_t ms)
{
	while (ms--) {
		mock_time_advance(1);
		key_script_run();
		if (millis() % BTN_SCAN_MS == 0)
			btn_scan();
		if (host_ms_hook)
			host_ms_hook();
	}
}

/* Power: what the menu did last. */

static int poweroff_count, reset_count, bootloader_count;
/* State of the boot pin when enter_bootloader() was called */
static bool bootloader_key_held;
static int host_boot_key = 1; /* KEY2 */

void poweroff(void)
{
	poweroff_count++;
}

void system_reset(void)
{
	reset_count++;
}

int boot_key(void)
{
	return host_boot_key;
}

bool boot_key_down(void)
{
	return key_raw[KEY_BOOT];
}

void enter_bootloader(void)
{
	bootloader_count++;
	bootloader_key_held = key_raw[KEY_BOOT];
}

const char *board_flags(void)
{
	return "REV2 KEYS4";
}

/* Store: count the wipes. */

static int wipe_count;

static void counted_store_wipe(void)
{
	wipe_count++;
	store_wipe();
}

#define store_wipe counted_store_wipe

#include "board/button.c"
#include "board/fb.c"
#include "board/font.c"
#include "board/font3x5.c"
#include "board/glyphs.c"
#include "board/logo.c"
#include "board/menu.c"
#include "board/ui.c"

/* Calls of otp_button_event() the main loop would have made, per slot */
static int otp_events[3];
/* Calls of app_show_next() it would have made */
static int show_events;
/* What app_show_active() says: a code of a feature is on the display */
static bool show_active;

/* Call at the start of every test, after the mock_reset() of test.h. */
UNUSED static void ui_host_reset(void)
{
	memset(key_raw, 0, sizeof(key_raw));
	key_script_len = 0;
	host_ms_hook = NULL;
	memset(otp_events, 0, sizeof(otp_events));
	show_events = 0;
	show_active = false;
	poweroff_count = reset_count = bootloader_count = wipe_count = 0;
	bootloader_key_held = false;
	host_boot_key = 1;
	btn_init();
	menu_state = MENU_CLOSED;
	chord = false;
	memset(fb, 0, sizeof(fb));
	fb_set_brightness(1);
	ui_init();
}

/* What the main loop does with the buttons and the display, for ms. */

UNUSED static void loop_ms(uint32_t ms)
{
	while (ms--) {
		if (!menu_task()) {
			bool long1 = btn_take_long(KEY1);
			bool long2 = btn_take_long(KEY2);
			bool press2 = btn_take_press(KEY2);

			(void)btn_take_down(KEY1);
			(void)btn_take_down(KEY2);
			(void)btn_take_press(KEY1);
			if (press2 && (ui_is_idle() || show_active))
				show_events++;
			else if (ui_is_idle() && long1)
				otp_events[1]++;
			else if (ui_is_idle() && long2)
				otp_events[2]++;
		}
		ui_tick();
		host_delay_ms(1);
	}
}

/* The displayed frame. */

UNUSED static bool lit(int x, int y)
{
	return (fb[x] >> y) & 1;
}

UNUSED static int lit_count(void)
{
	int n = 0;

	for (int x = 0; x < LED_COLS; x++)
		n += __builtin_popcount(fb[x]);
	return n;
}

/* Lit pixels in a row, from column x0 to x1 - 1. */
UNUSED static int lit_in_row(int y, int x0, int x1)
{
	int n = 0;

	for (int x = x0; x < x1; x++)
		n += lit(x, y);
	return n;
}

UNUSED static void print_fb(void)
{
	for (int y = 0; y < LED_ROWS; y++) {
		for (int x = 0; x < LED_COLS; x++)
			putchar(lit(x, y) ? '#' : '.');
		putchar('\n');
	}
}

/* Compares the frame with LED_ROWS strings of '#' and '.'. */
UNUSED static bool fb_is(const char *const rows[LED_ROWS])
{
	for (int y = 0; y < LED_ROWS; y++) {
		for (int x = 0; x < LED_COLS; x++) {
			if (lit(x, y) != (rows[y][x] == '#'))
				return false;
		}
	}
	return true;
}

#endif /* UI_HOST_H */
