#include "core/wipe.h"

/*
 * The area is a local variable of a function that is not inlined, so it
 * lies below the frame of the caller, where the calls the caller made
 * before had their frames.
 */
__attribute__((noinline)) void wipe_stack_bytes(size_t n)
{
	uint8_t area[n ? n : 1];

	wipe(area, n);
}

void wipe_stack(void)
{
	wipe_stack_bytes(WIPE_STACK_BYTES);
}
