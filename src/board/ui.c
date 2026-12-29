/*
 * User interface on the LED matrix and the two buttons, see core/ui.h,
 * core/ui_ext.h and ui_board.h.
 *
 * There is one screen at a time. What it looks like at a given moment
 * follows from the screen, its text and the time since it came up, so
 * render() can redraw it at any time and nothing has to be advanced in
 * step.
 */
#include <string.h>

#include "button.h"
#include "core/time.h"
#include "core/ui.h"
#include "core/ui_ext.h"
#include "fb.h"
#include "glyphs.h"
#include "logo.h"
#include "ui_board.h"

/*
 * Side of the display on which the mark of the confirming key (KEY1)
 * blinks. Set this to where KEY1 is on the badge.
 */
#ifndef UI_YES_ON_LEFT
#define UI_YES_ON_LEFT 0
#endif

#define RENDER_MS (20) /* ui_tick() redraws this often */
#define CONFIRM_POLL_MS (10)
#define SCROLL_STEP_MS (40) /* per column */
#define SCROLL_PAUSE_MS (600) /* a long text rests before it moves */
#define BLINK_ON_MS (400)
#define BLINK_OFF_MS (200)
#define FEEDBACK_MS (700) /* how long the answer stays */
#define BUSY_STEP_MS (25)
#define BUSY_HOLD_MS (300) /* the mark stays this long after ui_busy() */
#define BUSY_W (5)
#define IDLE_X_STEP_MS (2000) /* the idle emblem wanders this slowly */
#define IDLE_Y_STEP_MS (7000)

#define BRIGHT_IDLE (0)
#define BRIGHT_ACTIVE (1)

/*
 * Brightness of the frame being drawn. It is applied together with the
 * frame: changing it while drawing would light the idle screen at the
 * wrong level for part of a refresh, which shows as flicker.
 */
static int frame_bright = BRIGHT_ACTIVE;

#define BAR_ROW (LED_ROWS - 1)
#define TEXT_Y_MID ((LED_ROWS - FB_CHAR_H) / 2)
#define TEXT_Y_BAR (1) /* text above a bar on the bottom row */
#define MARK_W (glyph_mark.w + 1)

#define CODE_MAX (8)
#define CODE_GROUP_GAP (3)
#define DIGIT_W (4) /* glyph_digits */

enum screen {
	SCR_NONE,
	SCR_BOOT,
	SCR_IDLE,
	SCR_TEXT,
	SCR_CODE,
	SCR_CONFIRM,
	SCR_HOLD,
	SCR_MENU,
};

static enum screen screen;
static char text[UI_TEXT_MAX + 1];
static uint32_t screen_ms; /* when the screen came up */
static uint32_t render_ms;

/* ui_confirm() or ui_hold() is running */
static bool confirming;
static volatile bool cancel;
static uint32_t confirm_timeout;
static uint32_t hold_ms, hold_target;

/* Answer shown at the start of the idle screen */
static const xbm_t *feedback;

static bool busy;
static uint32_t busy_start_ms, busy_last_ms;

static uint8_t code_left, code_period;
static uint8_t menu_index, menu_count;

/* 0, 1, ... range, ... 1, 0, 1, ... */
static int bounce(uint32_t n, int range)
{
	if (range <= 0)
		return 0;
	n %= 2 * (uint32_t)range;
	return n <= (uint32_t)range ? (int)n : 2 * range - (int)n;
}

/* Length of a bar of at most full columns that stands for part of whole. */
static int bar_len(uint32_t part, uint32_t whole, int full)
{
	if (whole == 0)
		return 0;
	if (part >= whole)
		return full;
	return (int)(((uint64_t)part * full + whole - 1) / whole);
}

/*
 * The text in the columns x0 to x0 + w - 1: centred if it fits, otherwise
 * it rests left-aligned for a moment, moves out to the left and then
 * keeps coming through from the right.
 */
static void draw_text(int x0, int w, int y, uint32_t elapsed)
{
	int tw = fb_text_width(text); /* the glyphs have an empty first column */
	int x;

	if (tw - 1 <= w) {
		x = x0 + (w - (tw - 1)) / 2 - 1;
	} else if (elapsed < SCROLL_PAUSE_MS) {
		x = x0 - 1;
	} else {
		uint32_t step = (elapsed - SCROLL_PAUSE_MS) / SCROLL_STEP_MS;

		if (step < (uint32_t)tw)
			x = x0 - 1 - (int)step;
		else
			x = x0 + w - (int)((step - tw) % (uint32_t)(tw + w));
	}
	fb_draw_text(text, x, y);
	fb_rect(0, y, x0, FB_CHAR_H, FB_CLEAR);
	fb_rect(x0 + w, y, LED_COLS - x0 - w, FB_CHAR_H, FB_CLEAR);
}

static void draw_centred(const xbm_t *xbm)
{
	fb_draw_xbm(xbm, (LED_COLS - xbm->w) / 2, (LED_ROWS - xbm->h) / 2);
}

static void draw_idle(uint32_t elapsed)
{
	int x, y;

	if (feedback) {
		if (elapsed < FEEDBACK_MS) {
			draw_centred(feedback);
			return;
		}
		feedback = NULL;
	}

	/*
	 * The key, small and at low brightness, wanders slowly over the
	 * whole display, so that no LED is lit all the time.
	 */
	x = bounce(elapsed / IDLE_X_STEP_MS + (LED_COLS - glyph_key.w) / 2,
			LED_COLS - glyph_key.w);
	y = bounce(elapsed / IDLE_Y_STEP_MS + (LED_ROWS - glyph_key.h) / 2,
			LED_ROWS - glyph_key.h);
	fb_draw_xbm(&glyph_key, x, y);
	if (!busy)
		frame_bright = BRIGHT_IDLE;
}

static bool is_code(const char *s)
{
	size_t n = strlen(s);

	if (n < 1 || n > CODE_MAX)
		return false;
	for (size_t i = 0; i < n; i++) {
		if (s[i] < '0' || s[i] > '9')
			return false;
	}
	return true;
}

/*
 * Up to 7 digits in the 5x7 font, 8 in the narrow one; 6 and 8 digits in
 * two groups.
 */
static void draw_code(void)
{
	int n = (int)strlen(text);
	bool narrow = n * FB_CHAR_W - 1 > LED_COLS;
	int adv = narrow ? DIGIT_W + 1 : FB_CHAR_W;
	int gap = (n == 6 || n == 8) ? CODE_GROUP_GAP : 0;
	int x = (LED_COLS - (n * adv - 1 + gap)) / 2;

	for (int i = 0; i < n; i++) {
		if (gap && i == n / 2)
			x += gap;
		if (narrow) {
			fb_draw_xbm_part(&glyph_digits, (text[i] - '0') * DIGIT_W,
					DIGIT_W, x, TEXT_Y_BAR);
		} else {
			char s[2] = { text[i], '\0' };

			fb_draw_text(s, x - 1, TEXT_Y_BAR);
		}
		x += adv;
	}
	fb_rect(0, BAR_ROW, bar_len(code_left, code_period, LED_COLS), 1,
			FB_SET);
}

static void draw_confirm(uint32_t elapsed)
{
	int mark_x = UI_YES_ON_LEFT ? 0 : LED_COLS - glyph_mark.w;
	int text_x = UI_YES_ON_LEFT ? MARK_W : 0;
	uint32_t left = elapsed < confirm_timeout ? confirm_timeout - elapsed : 0;

	draw_text(text_x, LED_COLS - MARK_W, TEXT_Y_BAR, elapsed);
	if (elapsed % (BLINK_ON_MS + BLINK_OFF_MS) < BLINK_ON_MS)
		fb_draw_xbm(&glyph_mark, mark_x, TEXT_Y_BAR + 2);
	/* The time that is left */
	fb_rect(0, BAR_ROW, bar_len(left, confirm_timeout, LED_COLS), 1, FB_SET);
}

static void draw_hold(uint32_t elapsed)
{
	draw_text(0, LED_COLS, 0, elapsed);
	/* Fills up while the button is held, two rows to tell it from a
	 * countdown */
	fb_rect(0, BAR_ROW - 1, bar_len(hold_ms, hold_target, LED_COLS), 2,
			FB_SET);
}

/* One mark per item, a longer one for the current item. */
static void draw_menu(uint32_t elapsed)
{
	int x = (LED_COLS - (menu_count * 4 - 1)) / 2;

	if (menu_count == 0) {
		draw_text(0, LED_COLS, TEXT_Y_MID, elapsed);
		return;
	}
	draw_text(0, LED_COLS, TEXT_Y_BAR, elapsed);
	for (int i = 0; i < menu_count; i++, x += 4) {
		if (i == menu_index)
			fb_rect(x, BAR_ROW, 3, 1, FB_SET);
		else
			fb_rect(x + 1, BAR_ROW, 1, 1, FB_SET);
	}
}

static void render(void)
{
	uint32_t now = millis();
	uint32_t elapsed = now - screen_ms;

	render_ms = now;
	fb_clear();
	frame_bright = BRIGHT_ACTIVE;

	switch (screen) {
	case SCR_NONE:
		break;
	case SCR_BOOT:
		logo_draw((int)(elapsed / LOGO_FRAME_MS));
		break;
	case SCR_IDLE:
		draw_idle(elapsed);
		break;
	case SCR_TEXT:
		draw_text(0, LED_COLS, TEXT_Y_MID, elapsed);
		break;
	case SCR_CODE:
		draw_code();
		break;
	case SCR_CONFIRM:
		draw_confirm(elapsed);
		break;
	case SCR_HOLD:
		draw_hold(elapsed);
		break;
	case SCR_MENU:
		draw_menu(elapsed);
		break;
	}

	/* Working: a mark runs back and forth along the bottom row */
	if (busy) {
		fb_rect(0, BAR_ROW, LED_COLS, 1, FB_CLEAR);
		fb_rect(bounce((now - busy_start_ms) / BUSY_STEP_MS,
				LED_COLS - BUSY_W), BAR_ROW, BUSY_W, 1, FB_SET);
	}
	fb_set_brightness(frame_bright);
	fb_flush();
}

static void set_screen(enum screen scr, const char *s)
{
	screen = scr;
	if (s) {
		strncpy(text, s, UI_TEXT_MAX);
		text[UI_TEXT_MAX] = '\0';
	}
	screen_ms = millis();
	render();
}

void ui_init(void)
{
	confirming = false;
	cancel = false;
	busy = false;
	feedback = NULL;
	set_screen(SCR_NONE, "");
}

void ui_boot(void)
{
	if (!confirming)
		set_screen(SCR_BOOT, NULL);
}

void ui_show(const char *s)
{
	if (!confirming)
		set_screen(SCR_TEXT, s);
}

void ui_show_code(const char *digits, uint8_t seconds_left, uint8_t period)
{
	if (confirming)
		return;
	code_left = seconds_left;
	code_period = period;
	/* The same code again only moves the bar */
	if (screen == SCR_CODE && strncmp(text, digits, UI_TEXT_MAX) == 0) {
		render();
		return;
	}
	set_screen(is_code(digits) ? SCR_CODE : SCR_TEXT, digits);
}

bool ui_code_shown(void)
{
	return screen == SCR_CODE;
}

void ui_idle(void)
{
	/* Already idle: leave the answer of the last ui_confirm() standing */
	if (confirming || screen == SCR_IDLE)
		return;
	feedback = NULL;
	set_screen(SCR_IDLE, NULL);
}

bool ui_is_idle(void)
{
	return screen == SCR_IDLE;
}

void ui_menu(const char *label, int index, int count)
{
	if (confirming)
		return;
	menu_index = (uint8_t)index;
	menu_count = (uint8_t)count;
	set_screen(SCR_MENU, label);
}

bool ui_menu_shown(void)
{
	return screen == SCR_MENU;
}

void ui_busy(void)
{
	uint32_t now = millis();

	if (confirming)
		return;
	if (!busy) {
		busy = true;
		busy_start_ms = now;
	}
	busy_last_ms = now;
	if ((uint32_t)(now - render_ms) >= RENDER_MS)
		render();
}

void ui_tick(void)
{
	uint32_t now = millis();

	if (confirming || (uint32_t)(now - render_ms) < RENDER_MS)
		return;
	if (busy && (uint32_t)(now - busy_last_ms) >= BUSY_HOLD_MS)
		busy = false;
	if (screen == SCR_BOOT && (uint32_t)(now - screen_ms) >=
			(uint32_t)logo_frames() * LOGO_FRAME_MS) {
		ui_idle();
		return;
	}
	render();
}

void ui_cancel(void)
{
	if (confirming)
		cancel = true;
}

/* Ends ui_confirm() and ui_hold(): idle screen that starts with the answer. */
static void confirm_done(const xbm_t *answer)
{
	btn_flush();
	confirming = false;
	feedback = answer;
	set_screen(SCR_IDLE, NULL);
}

ui_answer_t ui_confirm(const char *s, uint32_t timeout_ms, ui_idle_fn idle)
{
	ui_answer_t answer = UI_TIMEOUT;

	if (confirming)
		return UI_NO;
	confirming = true;
	cancel = false;
	busy = false;
	confirm_timeout = timeout_ms;
	btn_flush();
	set_screen(SCR_CONFIRM, s);

	while (!cancel && (uint32_t)(millis() - screen_ms) < timeout_ms) {
		if (btn_take_down(KEY1)) {
			answer = UI_YES;
			break;
		}
		if (btn_take_down(KEY2)) {
			answer = UI_NO;
			break;
		}
		render();
		if (idle)
			idle();
		delay_ms(CONFIRM_POLL_MS);
	}

	confirm_done(answer == UI_YES ? &glyph_tick :
			answer == UI_NO ? &glyph_cross : &glyph_hourglass);
	return answer;
}

bool ui_hold(const char *s, bool (*is_down)(void), int cancel_key,
		uint32_t target_ms, uint32_t timeout_ms)
{
	const xbm_t *answer = &glyph_hourglass;
	bool released = false, holding = false;
	uint32_t since = 0;

	if (confirming)
		return false;
	confirming = true;
	cancel = false;
	busy = false;
	hold_ms = 0;
	hold_target = target_ms;
	btn_flush();
	set_screen(SCR_HOLD, s);

	while (!cancel && (uint32_t)(millis() - screen_ms) < timeout_ms) {
		uint32_t now = millis();

		if (btn_take_down(cancel_key)) {
			answer = &glyph_cross;
			break;
		}
		if (!is_down()) {
			released = true;
			holding = false;
			hold_ms = 0;
		} else if (released) {
			if (!holding) {
				holding = true;
				since = now;
			}
			hold_ms = now - since;
			if (hold_ms >= target_ms) {
				answer = &glyph_tick;
				break;
			}
		}
		render();
		delay_ms(CONFIRM_POLL_MS);
	}

	confirm_done(answer);
	return answer == &glyph_tick;
}
