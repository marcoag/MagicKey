/* Wall clock on top of millis(). */
#include <stdbool.h>

#include "core/time.h"

static bool is_set;
static uint32_t base; /* unix time at base_ms */
static uint32_t base_ms;

/* Moves whole elapsed seconds from the millisecond counter into base. */
static void advance(void)
{
	uint32_t secs = (uint32_t)(millis() - base_ms) / 1000;

	base += secs;
	base_ms += secs * 1000;
}

void clock_set(uint32_t unix_time)
{
	base = unix_time;
	base_ms = millis();
	is_set = unix_time != 0;
}

uint32_t clock_get(void)
{
	if (!is_set)
		return 0;
	advance();
	return base;
}

void clock_tick(void)
{
	if (is_set)
		advance();
}
