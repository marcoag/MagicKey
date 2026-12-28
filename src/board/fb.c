#include <string.h>

#include "fb.h"
#include "font.h"

uint16_t fb[LED_COLS];

static volatile int brightness = 1;

void fb_clear(void)
{
	memset(fb, 0, sizeof(fb));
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
	fb[x] |= bits & ((1u << LED_ROWS) - 1);
}

static int glyph_index(char c)
{
	unsigned char u = (unsigned char)c;

	if (u < 0x20 || u > 0x7f)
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
		const uint8_t *g = font5x7[glyph_index(*s)];
		for (int i = 0; i < FB_CHAR_W; i++)
			put_col(x + i, y, g[i]);
	}
}

void fb_draw_text_small(const char *s, int x, int y)
{
	for (; *s; s++, x += FB_SMALL_CHAR_W) {
		if (x <= -FB_SMALL_CHAR_W || x >= LED_COLS)
			continue;
		const uint8_t *g = font3x5[glyph_index(*s)];
		for (int i = 0; i < FB_SMALL_CHAR_W; i++)
			put_col(x + i, y, g[i]);
	}
}

void fb_draw_xbm(const xbm_t *xbm, int x, int y)
{
	int stride = (xbm->w + 7) / 8;

	for (int col = 0; col < xbm->w; col++) {
		uint16_t bits = 0;

		if (x + col < 0 || x + col >= LED_COLS)
			continue;
		for (int row = 0; row < xbm->h && row < 16; row++) {
			if (xbm->bits[row * stride + col / 8] & (1 << (col % 8)))
				bits |= 1u << row;
		}
		put_col(x + col, y, bits);
	}
}

int fb_scroll_text(const char *s, int step)
{
	int steps = fb_text_width(s) + LED_COLS;

	fb_clear();
	fb_draw_text(s, LED_COLS - (step % steps), (LED_ROWS - FB_CHAR_H) / 2);
	return steps;
}
