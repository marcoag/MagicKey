#ifndef MOCK_UI_EXT_H
#define MOCK_UI_EXT_H

/*
 * Handles on the mocks of core/ui_ext.h. The mock of ui_show_code() shows
 * the digits like ui_show() does, so mock_ui_text() returns them, and
 * ui_code_shown() is true from then until the next ui_show(), ui_idle()
 * or ui_confirm(). mock_reset() resets these too.
 */

#include <stdint.h>

int mock_ui_code_count(void); /* calls of ui_show_code() */
uint8_t mock_ui_code_seconds_left(void); /* arguments of the last one */
uint8_t mock_ui_code_period(void);
int mock_ui_busy_count(void); /* calls of ui_busy() */

#endif /* MOCK_UI_EXT_H */
