#ifndef BOARD_BOARD_H
#define BOARD_BOARD_H

/*
 * Board bring-up. Target only: nothing outside src/board, src/usb and
 * src/main.c may include headers that need the WCH library.
 */

/*
 * Sets the system clock to 60 MHz and starts the display, the buttons and
 * the millisecond tick.
 */
void board_init(void);

#endif /* BOARD_BOARD_H */
