#ifndef CORE_UI_EXT_H
#define CORE_UI_EXT_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Additions to core/ui.h, see docs/ui.md. The target implementation is
 * src/board/ui.c; in host tests these are mocks, see
 * tests/host/mock_ui_ext.h.
 */

/*
 * Shows a numeric code of up to 8 digits, large, with a bar that tells how
 * long it stays valid: seconds_left of period. A period of 0 leaves the
 * bar out. Returns at once; the text is copied. The code stays until the
 * next ui_show(), ui_show_code(), ui_confirm() or ui_idle(); call it again
 * to move the bar. Anything that is not 1 to 8 digits is shown like
 * ui_show() would.
 */
void ui_show_code(const char *digits, uint8_t seconds_left, uint8_t period);

/*
 * True while the screen of ui_show_code() is on the display: from a call
 * with 1 to 8 digits until anything else is shown. A feature that redraws
 * its code, or ends it with ui_idle(), asks this first, so that it does
 * not take the display away from whoever has it now.
 */
bool ui_code_shown(void);

/*
 * Tells the user that the badge is working. To be called again and again
 * during a long computation, as often as is convenient (every call is
 * cheap, at least every 100 ms looks smooth): a mark runs along the bottom
 * row. It disappears by itself shortly after the calls stop and the main
 * loop runs again. Does nothing while ui_confirm() waits.
 */
void ui_busy(void);

#endif /* CORE_UI_EXT_H */
