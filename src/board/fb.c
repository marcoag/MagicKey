#include <string.h>

#include "fb.h"
#include "font.h"

#define ROW_MASK ((1u << LED_ROWS) - 1)

uint16_t fb[LED_COLS];

static uint16_t canvas[LED_COLS];
static volatile int brightness = 1;

void fb_clear(void)
{
	memset(canvas, 0, sizeof(canvas));
}

void fb_flush(void)
{
	memcpy(fb, canvas, sizeof(fb));
}

bool fb_get(int x, int y)
{
	if (x < 0 || x >= LED_COLS || y < 0 || y >= LED_ROWS)
		return false;
	return (canvas[x] >> y) & 1;
}

void fb_rect(int x, int y, int w, int h, fb_op_t op)
{
	uint16_t bits;

	if (y < 0) {
		h += y;
		y = 0;
	}
	if (h > LED_ROWS - y)
		h = LED_ROWS - y;
	if (h <= 0)
		return;
	bits = (uint16_t)(((1u << h) - 1) << y);

	for (int col = x < 0 ? 0 : x; col < x + w && col < LED_COLS; col++) {
		if (op == FB_SET)
			canvas[col] |= bits;
		else if (op == FB_CLEAR)
			canvas[col] &= ~bits;
		else
			canvas[col] ^= bits;
	}
}

void fb_set_brightness(int level)
{
	if (level < 0)
		level = 0;
	if (level >= BRIGHTNESS_LEVELS)
		level = BRIGHTNESS_LEVELS - 1;
	brightness = level;
}

int fb_brightness(void)
{
	return brightness;
}

/* OR one column of pixels (bit 0 on top) into column x, shifted to row y. */
static void put_col(int x, int y, uint16_t bits)
{
	if (x < 0 || x >= LED_COLS)
		return;
	if (y >= LED_ROWS || y <= -16)
		return;
	if (y >= 0)
		bits <<= y;
	else
		bits >>= -y;
	canvas[x] |= bits & ROW_MASK;
}

/* The 5x7 font ends at 0x7f, the 3x5 font at 0x7e. */
static int glyph_index(char c, unsigned char last)
{
	unsigned char u = (unsigned char)c;

	if (u < 0x20 || u > last)
		u = '?';
	return u - 0x20;
}

int fb_text_width(const char *s)
{
	return (int)strlen(s) * FB_CHAR_W;
}

void fb_draw_text(const char *s, int x, int y)
{
	for (; *s; s++, x += FB_CHAR_W) {
		if (x <= -FB_CHAR_W || x >= LED_COLS)
			continue;
		const uint8_t *g = font5x7[glyph_index(*s, 0x7f)];
		for (int i = 0; i < FB_CHAR_W; i++)
			put_col(x + i, y, g[i]);
	}
}

void fb_draw_text_small(const char *s, int x, int y)
{
	for (; *s; s++, x += FB_SMALL_CHAR_W) {
		if (x <= -FB_SMALL_CHAR_W || x >= LED_COLS)
			continue;
		const uint8_t *g = font3x5[glyph_index(*s, 0x7e)];
		for (int i = 0; i < FB_SMALL_CHAR_W; i++)
			put_col(x + i, y, g[i]);
	}
}

void fb_draw_xbm_part(const xbm_t *xbm, int sx, int w, int x, int y)
{
	int stride = (xbm->w + 7) / 8;

	if (sx < 0) {
		w += sx;
		x -= sx;
		sx = 0;
	}
	if (w > xbm->w - sx)
		w = xbm->w - sx;

	for (int col = sx; col < sx + w; col++, x++) {
		uint16_t bits = 0;

		if (x < 0 || x >= LED_COLS)
			continue;
		for (int row = 0; row < xbm->h && row < 16; row++) {
			if (xbm->bits[row * stride + col / 8] & (1 << (col % 8)))
				bits |= 1u << row;
		}
		put_col(x, y, bits);
	}
}

void fb_draw_xbm(const xbm_t *xbm, int x, int y)
{
	fb_draw_xbm_part(xbm, 0, xbm->w, x, y);
}

int fb_scroll_text(const char *s, int step)
{
	int steps = fb_text_width(s) + LED_COLS;

	fb_clear();
	fb_draw_text(s, LED_COLS - (step % steps), (LED_ROWS - FB_CHAR_H) / 2);
	return steps;
}
