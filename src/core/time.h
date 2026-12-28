#ifndef CORE_TIME_H
#define CORE_TIME_H

#include <stdint.h>

/*
 * Milliseconds since boot. Wraps around after 49.7 days; compare times
 * with subtraction: (uint32_t)(millis() - start) >= interval.
 */
uint32_t millis(void);

/* Busy-waits for at least ms milliseconds. Interrupts keep running. */
void delay_ms(uint32_t ms);

/*
 * Wall clock. The badge has no battery-backed clock that survives a
 * reset: the time is unknown until a host sets it.
 *
 * clock_set() sets the current time as seconds since 1970-01-01 UTC.
 * clock_get() returns the current time, or 0 if it was never set since
 * boot. clock_tick() is called by the main loop; it keeps the clock
 * correct across the wrap-around of millis().
 */
void clock_set(uint32_t unix_time);
uint32_t clock_get(void);
void clock_tick(void);

#endif /* CORE_TIME_H */
