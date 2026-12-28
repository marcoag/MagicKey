#ifndef BOARD_FONT_H
#define BOARD_FONT_H

#include <stdint.h>

/*
 * Glyphs for the characters from 0x20 on. One byte per column, bit 0 is
 * the top row.
 */
extern const uint8_t font5x7[][6]; /* 0x20..0x7f; first column is empty */
extern const uint8_t font3x5[][4]; /* 0x20..0x7e; last column is empty */

#endif /* BOARD_FONT_H */
