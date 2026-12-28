#ifndef CORE_COUNTER_H
#define CORE_COUNTER_H

#include <stdint.h>

/*
 * Global signature counter, shared by all modules that need one.
 *
 * Returns the next value: 1 on the first call ever, then strictly
 * increasing across resets (as far as the store is persistent). The new
 * value is stored before it is returned. Returns 0 if it could not be
 * stored or the counter is exhausted; the caller must then fail the
 * operation instead of using the value.
 */
uint32_t counter_next(void);

#endif /* CORE_COUNTER_H */
