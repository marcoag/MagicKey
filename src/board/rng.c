/*
 * INSECURE PLACEHOLDER for the random number generator.
 *
 * This is a xorshift generator seeded from the chip id and the uptime.
 * Its output is predictable. It exists so that the rest of the firmware
 * links and can be exercised; it must be replaced before any key made on
 * the badge is trusted. See src/core/rng.h.
 */
#include "CH58x_common.h"

#include "core/rng.h"
#include "core/time.h"

#pragma message("rng_bytes() is an INSECURE PLACEHOLDER, see src/core/rng.h")

static uint32_t state;

static uint32_t next(void)
{
	state ^= state << 13;
	state ^= state >> 17;
	state ^= state << 5;
	return state;
}

void rng_bytes(uint8_t *buf, size_t len)
{
	if (state == 0) {
		uint8_t id[8] = { 0 };

		GET_UNIQUE_ID(id);
		for (int i = 0; i < 8; i++)
			state = (state << 4) ^ (state >> 28) ^ id[i];
		state ^= millis();
		if (state == 0)
			state = 0x1234567;
	}
	state ^= millis();
	if (state == 0)
		state = 0x1234567;
	while (len--)
		*buf++ = next() >> 24;
}
