#ifndef BOARD_FONT_H
#define BOARD_FONT_H

#include <stdint.h>

/*
 * Glyphs for the characters 0x20..0x7f. One byte per column, bit 0 is the
 * top row.
 */
extern const uint8_t font5x7[][6]; /* 5x7 glyph, first column is empty */
extern const uint8_t font3x5[][4]; /* 3x5 glyph, last column is empty */

#endif /* BOARD_FONT_H */
