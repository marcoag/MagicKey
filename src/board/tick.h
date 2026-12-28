#ifndef BOARD_TICK_H
#define BOARD_TICK_H

/*
 * Starts TMR0. Its interrupt runs at LED_SCAN_HZ and does three things:
 * it refreshes the display, counts milliseconds for millis() and scans
 * the buttons every BTN_SCAN_MS. No other timer is used.
 */
void tick_init(void);

#endif /* BOARD_TICK_H */
