#ifndef BOARD_MENU_H
#define BOARD_MENU_H

#include <stdbool.h>

/*
 * The menu on the badge itself, see docs/ui.md.
 *
 * Holding KEY1 and KEY2 together for MENU_CHORD_MS on the idle screen
 * opens it. KEY2 steps to the next item, KEY1 selects it; a long press of
 * KEY2 or MENU_TIMEOUT_MS without a button closes it.
 */
#define MENU_CHORD_MS (1000)
#define MENU_TIMEOUT_MS (15000)
#define MENU_CONFIRM_MS (10000) /* time to answer the questions it asks */
#define MENU_RESET_HOLD_MS (3000)
#define MENU_BOOT_HOLD_MS (500)

/*
 * Called on every pass of the main loop, before the main loop looks at
 * the buttons itself. Returns true while the buttons belong to the menu:
 * while it is open and while the two buttons are held to open it.
 */
bool menu_task(void);

/* True while the menu is open. */
bool menu_is_open(void);

#endif /* BOARD_MENU_H */
