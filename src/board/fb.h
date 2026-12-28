#ifndef BOARD_FB_H
#define BOARD_FB_H

#include <stdbool.h>
#include <stdint.h>

#include "leddrv.h"

/*
 * Framebuffer of the 44x11 display: one word per column, bit 0 is the top
 * row. The timer interrupt shows it continuously.
 *
 * The drawing functions below work on a canvas that is not shown;
 * fb_flush() copies the finished canvas to fb[]. That keeps half-drawn
 * frames off the display.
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

/* Clears the canvas. */
void fb_clear(void);

/* Shows the canvas. */
void fb_flush(void);

/* State of one pixel of the canvas; false outside the display. */
bool fb_get(int x, int y);

/* Sets, clears or inverts the w x h pixels at column x, row y, clipped. */
typedef enum { FB_SET, FB_CLEAR, FB_INVERT } fb_op_t;
void fb_rect(int x, int y, int w, int h, fb_op_t op);

/* Display brightness, 0 (dim) to BRIGHTNESS_LEVELS - 1. */
void fb_set_brightness(int level);
int fb_brightness(void);

/* Width in columns of a string in the 5x7 font. */
int fb_text_width(const char *s);

/*
 * Draw a string in the 5x7 font with its top left corner at column x,
 * row y. x and y may be negative or beyond the display, the text is
 * clipped. Pixels are ORed into the canvas. Characters outside
 * 0x20..0x7f are drawn as '?'.
 */
void fb_draw_text(const char *s, int x, int y);

/* Same in the 3x5 font, which has the characters 0x20..0x7e. */
void fb_draw_text_small(const char *s, int x, int y);

/* Draw an image with its top left corner at column x, row y, clipped. */
void fb_draw_xbm(const xbm_t *xbm, int x, int y);

/* Same for the w columns of the image that start at its column sx. */
void fb_draw_xbm_part(const xbm_t *xbm, int sx, int w, int x, int y);

/*
 * Clear the canvas and draw one frame of a scrolling text: the string enters at the right edge
 * and leaves at the left. step counts from 0; returns the number of steps
 * of one full pass, after which the caller wraps step around.
 */
int fb_scroll_text(const char *s, int step);

#endif /* BOARD_FB_H */
