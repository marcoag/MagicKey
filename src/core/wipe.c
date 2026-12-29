#include "core/wipe.h"

/* More than the P-256 code of BearSSL puts on the stack */
#define WIPE_STACK_BYTES 3072

__attribute__((noinline)) void wipe_stack(void)
{
	volatile uint8_t area[WIPE_STACK_BYTES];

	for (size_t i = 0; i < sizeof(area); i++)
		area[i] = 0;
}
