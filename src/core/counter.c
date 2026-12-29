/*
 * Persistent counter on top of the store.
 *
 * The record holds the highest value that may have been handed out, 4
 * bytes little-endian. It is moved ahead COUNTER_RESERVE values at a time,
 * so that only one call in COUNTER_RESERVE writes to flash; the values in
 * between are counted in RAM. After a reset the counter continues above
 * the stored value: it skips what was reserved and not used, and never
 * repeats a value.
 */
#include <stdbool.h>

#include "core/counter.h"
#include "core/store.h"

static uint32_t current; /* last value handed out */
static uint32_t reserved; /* what the record holds; 0: no record */

void counter_resync(void)
{
	current = 0;
	reserved = 0;
}

uint32_t counter_next(void)
{
	uint8_t raw[4];
	uint32_t stored = 0;
	int len = store_read(STORE_ID_COUNTER, raw, sizeof(raw));

	if (len == sizeof(raw))
		stored = raw[0] | (raw[1] << 8) | ((uint32_t)raw[2] << 16) |
			((uint32_t)raw[3] << 24);
	else if (len != STORE_ERR_NOT_FOUND)
		return 0;

	/* After a reset, a wipe, or when someone else wrote the record */
	if (stored != reserved || current > reserved) {
		reserved = stored;
		current = stored;
	}
	if (current == UINT32_MAX)
		return 0;

	if (current == reserved) {
		uint32_t ahead = UINT32_MAX - reserved < COUNTER_RESERVE ?
			UINT32_MAX : reserved + COUNTER_RESERVE;

		raw[0] = ahead & 0xff;
		raw[1] = (ahead >> 8) & 0xff;
		raw[2] = (ahead >> 16) & 0xff;
		raw[3] = (ahead >> 24) & 0xff;
		if (store_write(STORE_ID_COUNTER, raw, sizeof(raw)) != 0)
			return 0;
		reserved = ahead;
	}
	return ++current;
}
