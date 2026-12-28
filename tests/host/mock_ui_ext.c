/* Host mocks of core/ui_ext.h. */
#include "core/ui.h"
#include "core/ui_ext.h"
#include "mock_ui_ext.h"

static int code_count, busy_count;
static uint8_t code_left, code_period;

void ui_show_code(const char *digits, uint8_t seconds_left, uint8_t period)
{
	code_count++;
	code_left = seconds_left;
	code_period = period;
	ui_show(digits);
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
}
