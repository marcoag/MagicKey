#ifndef BOARD_FB_H
#define BOARD_FB_H

#include <stdint.h>

#include "leddrv.h"

/*
 * Framebuffer of the 44x11 display: one word per column, bit 0 is the top
 * row. The timer interrupt shows it continuously, so drawing is just
 * writing to it. No locking: a half-drawn frame may be visible for one
 * refresh.
 */
extern uint16_t fb[LED_COLS];

#define FB_CHAR_W 6 /* column advance of the 5x7 font */
#define FB_CHAR_H 7
#define FB_SMALL_CHAR_W 4 /* column advance of the 3x5 font */

/* 1-bit image, rows of bytes, bit 0 of each byte is the leftmost pixel. */
typedef struct {
	const uint8_t *bits;
	int w;
	int h;
} xbm_t;

void fb_clear(void);

/* Display brightness, 0 (dim) to BRIGHTNESS_LEVELS - 1. */
void fb_set_brightness(int level);
int fb_brightness(void);

/* Width in columns of a string in the 5x7 font. */
int fb_text_width(const char *s);

/*
 * Draw a string in the 5x7 font with its top left corner at column x,
 * row y. x and y may be negative or beyond the display, the text is
 * clipped. Pixels are ORed into the framebuffer. Characters outside
 * 0x20..0x7f are drawn as '?'.
 */
void fb_draw_text(const char *s, int x, int y);

/* Same in the 3x5 font. */
void fb_draw_text_small(const char *s, int x, int y);

/* Draw an image with its top left corner at column x, row y, clipped. */
void fb_draw_xbm(const xbm_t *xbm, int x, int y);

/*
 * Draw one frame of a scrolling text: the string enters at the right edge
 * and leaves at the left. step counts from 0; returns the number of steps
 * of one full pass, after which the caller wraps step around.
 */
int fb_scroll_text(const char *s, int step);

#endif /* BOARD_FB_H */
