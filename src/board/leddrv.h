#ifndef BOARD_LEDDRV_H
#define BOARD_LEDDRV_H

#include <stdint.h>

#define LED_COLS 44
#define LED_ROWS 11

#define BRIGHTNESS_LEVELS (4)

/* Calls per second that led_scan_step() expects. */
#define LED_SCAN_HZ (4000)

void led_init(void);
void leds_releaseall(void);
void led_write2dcol(int dcol, uint16_t col1_val, uint16_t col2_val);
void led_write2row_raw(int row, int which_half, uint32_t val);
void led_scan_step(const uint16_t *fb, int brightness);

#endif /* BOARD_LEDDRV_H */
