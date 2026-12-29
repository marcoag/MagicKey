/* Host mocks of core/ui_ext.h. */
#include "core/ui.h"
#include "core/ui_ext.h"
#include "mock_ui_ext.h"

#include <string.h>

static int code_count, busy_count;
static uint8_t code_left, code_period;
static bool code_shown;

void ui_show_code(const char *digits, uint8_t seconds_left, uint8_t period)
{
	size_t n = strlen(digits);

	code_count++;
	code_left = seconds_left;
	code_period = period;
	ui_show(digits);
	/* As on the badge: anything but 1 to 8 digits is a text */
	code_shown = n >= 1 && n <= 8 && strspn(digits, "0123456789") == n;
}

bool ui_code_shown(void)
{
	return code_shown;
}

/* Called by the mocks of ui_show() and ui_idle() */
void mock_ui_ext_screen_changed(void)
{
	code_shown = false;
}

void ui_busy(void)
{
	busy_count++;
}

int mock_ui_code_count(void)
{
	return code_count;
}

uint8_t mock_ui_code_seconds_left(void)
{
	return code_left;
}

uint8_t mock_ui_code_period(void)
{
	return code_period;
}

int mock_ui_busy_count(void)
{
	return busy_count;
}

void mock_ui_ext_reset(void)
{
	code_count = busy_count = 0;
	code_left = code_period = 0;
	code_shown = false;
}
