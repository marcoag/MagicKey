/* User interface on the LED matrix and the two buttons, see core/ui.h. */
#include <string.h>

#include "button.h"
#include "core/time.h"
#include "core/ui.h"
#include "fb.h"

#define SCROLL_STEP_MS (40)
#define CONFIRM_POLL_MS (10)
#define IDLE_TEXT "READY"

static char text[UI_TEXT_MAX + 1];
static int scroll_step;
static uint32_t last_step_ms;
static bool idle_screen;
static bool confirming;
static volatile bool cancel;

static void draw(void)
{
	int w = fb_text_width(text);

	if (w <= LED_COLS) {
		fb_clear();
		fb_draw_text(text, (LED_COLS - w) / 2,
				(LED_ROWS - FB_CHAR_H) / 2);
	} else {
		int steps = fb_scroll_text(text, scroll_step);

		if (++scroll_step >= steps)
			scroll_step = 0;
	}
}

static void set_text(const char *s)
{
	strncpy(text, s, UI_TEXT_MAX);
	text[UI_TEXT_MAX] = '\0';
	scroll_step = 0;
	last_step_ms = millis();
	draw();
}

void ui_show(const char *s)
{
	idle_screen = false;
	set_text(s);
}

void ui_idle(void)
{
	idle_screen = true;
	set_text(IDLE_TEXT);
}

bool ui_is_idle(void)
{
	return idle_screen;
}

void ui_tick(void)
{
	if ((uint32_t)(millis() - last_step_ms) < SCROLL_STEP_MS)
		return;
	last_step_ms = millis();
	if (fb_text_width(text) > LED_COLS)
		draw();
}

void ui_cancel(void)
{
	if (confirming)
		cancel = true;
}

ui_answer_t ui_confirm(const char *s, uint32_t timeout_ms, ui_idle_fn idle)
{
	ui_answer_t answer = UI_TIMEOUT;
	uint32_t start = millis();

	if (confirming)
		return UI_NO;
	confirming = true;
	cancel = false;

	ui_show(s);
	btn_flush();

	while (!cancel && (uint32_t)(millis() - start) < timeout_ms) {
		if (btn_take_down(KEY1)) {
			answer = UI_YES;
			break;
		}
		if (btn_take_down(KEY2)) {
			answer = UI_NO;
			break;
		}
		ui_tick();
		if (idle)
			idle();
		delay_ms(CONFIRM_POLL_MS);
	}

	btn_flush();
	confirming = false;
	ui_idle();
	return answer;
}
