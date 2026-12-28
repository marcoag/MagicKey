#ifndef CORE_UI_H
#define CORE_UI_H

#include <stdbool.h>
#include <stdint.h>

/*
 * User interface: the LED matrix and the two buttons.
 *
 * The target implementation is src/board/ui.c. In host tests these
 * functions are mocks driven by the test, see tests/host/mock.h.
 */

typedef void (*ui_idle_fn)(void);

typedef enum {
	UI_YES,
	UI_NO,
	UI_TIMEOUT,
} ui_answer_t;

/* Longest text shown; longer texts are cut. */
#define UI_TEXT_MAX 63

/*
 * Asks the user. Blocks while scrolling text until KEY1 is pressed
 * (UI_YES), KEY2 is pressed (UI_NO), timeout_ms have passed or ui_cancel()
 * is called (both UI_TIMEOUT). A button that is already down when the
 * call starts does not count until it has been released.
 *
 * While waiting, idle (if not NULL) is called at least every 50 ms, so
 * that the transport that waits for the answer can send keep-alives.
 * idle must not call ui_confirm().
 *
 * The rest of the main loop does not run during the call: requests on
 * other interfaces wait until it returns. Afterwards the idle screen is
 * shown.
 */
ui_answer_t ui_confirm(const char *text, uint32_t timeout_ms, ui_idle_fn idle);

/*
 * Makes a running ui_confirm() return UI_TIMEOUT right away. To be called
 * from its idle callback, for instance when the host cancels the request.
 * Does nothing when no ui_confirm() is running.
 */
void ui_cancel(void);

/*
 * Shows a status text and returns at once. The text is copied. It stays,
 * scrolling if it is wider than the display, until the next ui_show(),
 * ui_confirm() or ui_idle().
 */
void ui_show(const char *text);

/* Shows the screen for when nothing happens. */
void ui_idle(void);

/* True while the idle screen is shown. */
bool ui_is_idle(void);

/* Advances the scrolling text. Called by the main loop. */
void ui_tick(void);

#endif /* CORE_UI_H */
