#ifndef CORE_COUNTER_H
#define CORE_COUNTER_H

#include <stdint.h>

/*
 * Global signature counter, shared by all modules that need one.
 *
 * Returns the next value: 1 on the first call ever, then strictly
 * increasing, also across resets and power cuts. It is made sure in the
 * store that a value cannot come again before it is returned. Returns 0 if
 * that failed or the counter is exhausted; the caller must then fail the
 * operation instead of using the value.
 *
 * Values are reserved in the store COUNTER_RESERVE at a time, to spare the
 * flash. A reset therefore makes the counter jump ahead by up to
 * COUNTER_RESERVE.
 */
#define COUNTER_RESERVE 32

uint32_t counter_next(void);

/* Forgets what is kept in RAM, as a reset does. For tests. */
void counter_resync(void);

#endif /* CORE_COUNTER_H */
