/* The logo and the boot animation, see logo.h. */
#include "fb.h"
#include "glyphs.h"
#include "logo.h"

#define KEY_X ((LED_COLS - glyph_usbkey.w) / 2)
#define KEY_Y ((LED_ROWS - glyph_usbkey.h) / 2)
#define WORDS_X ((LED_COLS - glyph_words.w) / 2)
#define WORDS_Y ((LED_ROWS - glyph_words.h) / 2)

/* Everything moves this many columns per frame */
#define SLIDE_STEP (2)
/* Frames between the arrival of the key and the blinking */
#define PAUSE_FRAMES (4)
/* The touch button lights up this often, for this many frames, and is
 * dark for as many in between */
#define BLINKS (2)
#define BLINK_FRAMES (4)
/* Frames for which the key stays after that */
#define KEY_HOLD_FRAMES (6)
/* Dark columns between the key and the name while they move */
#define GAP (4)
/* Frames for which the name stays at the end */
#define HOLD_FRAMES (25)

/* The key comes in from the right edge */
static int slide_frames(void)
{
	return (LED_COLS - KEY_X + SLIDE_STEP - 1) / SLIDE_STEP;
}

/* The key goes out to the left and pulls the name in behind it */
static int change_frames(void)
{
	return (glyph_usbkey.w + GAP - WORDS_X + SLIDE_STEP - 1) / SLIDE_STEP;
}

int logo_key_frame(void)
{
	return slide_frames() + PAUSE_FRAMES + 2 * BLINKS * BLINK_FRAMES;
}

int logo_frames(void)
{
	return logo_key_frame() + KEY_HOLD_FRAMES + change_frames() +
			HOLD_FRAMES;
}

void logo_draw(int frame)
{
	const xbm_t *key = &glyph_usbkey;
	int x = KEY_X;
	int blink, change;

	if (frame < 0)
		frame = 0;

	/* The key comes in from the right edge, plug first */
	if (frame < slide_frames()) {
		x = LED_COLS - (frame + 1) * SLIDE_STEP;
		if (x < KEY_X)
			x = KEY_X;
	}

	blink = frame - slide_frames() - PAUSE_FRAMES;
	if (blink >= 0 && blink < 2 * BLINKS * BLINK_FRAMES &&
			blink / BLINK_FRAMES % 2 == 0)
		key = &glyph_usbkey_lit;

	/* It moves on to the left, the name follows and stops in the centre */
	change = frame - logo_key_frame() - KEY_HOLD_FRAMES;
	if (change >= 0) {
		int words_x = KEY_X + glyph_usbkey.w + GAP -
				(change + 1) * SLIDE_STEP;

		if (words_x < WORDS_X)
			words_x = WORDS_X;
		x = words_x - GAP - glyph_usbkey.w;
		fb_draw_xbm(&glyph_words, words_x, WORDS_Y);
	}

	fb_draw_xbm(key, x, KEY_Y);
}
