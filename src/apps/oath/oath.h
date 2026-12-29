#ifndef APPS_OATH_H
#define APPS_OATH_H

/*
 * OATH applet: TOTP and HOTP credentials behind the CCID dispatcher, and
 * their codes on the display. See docs/oath.md.
 */

#include <stdbool.h>
#include <stdint.h>

#define OATH_MAX_CREDS 32
#define OATH_NAME_MAX 64

/* Hooks of the main loop (core/app.h). */
void oath_init(void);
void oath_tick(void);

/*
 * Stand-alone mode, for a short press of a button on the idle screen or
 * while oath_show_active(): shows the next credential that is flagged
 * "show on badge", first its name, then its current TOTP code. Needs the
 * clock to be set. A credential that requires touch asks first. Returns
 * true if a credential is on its way to the display.
 */
bool oath_show_next(void);

/* True while this feature has a name or a code on the display. */
bool oath_show_active(void);

#endif /* APPS_OATH_H */
