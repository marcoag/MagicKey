#ifndef BOARD_LOGO_H
#define BOARD_LOGO_H

/*
 * The boot animation: a USB security key slides in from the right edge,
 * plug first, until it fills the display, and its touch button blinks
 * twice. Then it moves on and out to the left, the name follows it in
 * from the right, stops in the centre and stays for a moment. The bitmaps
 * are in glyphs.c.
 */

/* Time per frame of the animation. */
#define LOGO_FRAME_MS (40)

/* Number of frames. The last ones all show the name. */
int logo_frames(void);

/* A frame that shows the key alone, complete and at rest. */
int logo_key_frame(void);

/*
 * Draws a frame on the canvas of fb.h, which the caller has cleared.
 * Frames beyond the last show the name.
 */
void logo_draw(int frame);

#endif /* BOARD_LOGO_H */
