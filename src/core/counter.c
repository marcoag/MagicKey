/* Persistent counter on top of the store: one 4-byte little-endian record. */
#include "core/counter.h"
#include "core/store.h"

uint32_t counter_next(void)
{
	uint8_t raw[4];
	uint32_t value = 0;
	int len = store_read(STORE_ID_COUNTER, raw, sizeof(raw));

	if (len == sizeof(raw))
		value = raw[0] | (raw[1] << 8) | ((uint32_t)raw[2] << 16) |
			((uint32_t)raw[3] << 24);
	else if (len != STORE_ERR_NOT_FOUND)
		return 0;
	if (value == UINT32_MAX)
		return 0;
	value++;
	raw[0] = value & 0xff;
	raw[1] = (value >> 8) & 0xff;
	raw[2] = (value >> 16) & 0xff;
	raw[3] = (value >> 24) & 0xff;
	if (store_write(STORE_ID_COUNTER, raw, sizeof(raw)) != 0)
		return 0;
	return value;
}
