#ifndef BOARD_UI_BOARD_H
#define BOARD_UI_BOARD_H

#include <stdbool.h>
#include <stdint.h>

/*
 * The parts of ui.c that are for main.c and menu.c only. Features use
 * core/ui.h and core/ui_ext.h.
 */

/* Blank display, no screen. Once at boot, and before every host test. */
void ui_init(void);

/*
 * Starts the boot animation and returns. ui_tick() plays it and shows the
 * idle screen when it is over, unless something else was shown meanwhile.
 */
void ui_boot(void);

/*
 * Menu screen: the label of item index out of count, with a row of marks
 * that shows the position. With a count of 0 it is just the text, which
 * scrolls if it is long. Stays until the next call of any function that
 * shows something.
 */
void ui_menu(const char *label, int index, int count);

/* True while the screen of ui_menu() is still the one shown. */
bool ui_menu_shown(void);

/*
 * Asks for a long, deliberate press. Blocks while showing text and a bar
 * that fills as long as is_down() says the button is held. Returns true
 * once it has been held for hold_ms without a break; a button that is down
 * when the call starts has to be released first. Returns false after
 * timeout_ms or when cancel_key goes down. Shows the idle screen
 * afterwards, like ui_confirm().
 */
bool ui_hold(const char *text, bool (*is_down)(void), int cancel_key,
		uint32_t hold_ms, uint32_t timeout_ms);

#endif /* BOARD_UI_BOARD_H */
