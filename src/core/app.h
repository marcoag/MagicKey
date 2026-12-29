#ifndef CORE_APP_H
#define CORE_APP_H

#include <stdbool.h>

/*
 * Hooks of the features into the main loop.
 *
 * A feature that defines <name>_init() gets it called once at boot, after
 * the board, the store, the USB device and the transports are set up. A
 * feature that defines <name>_tick() gets it called on every pass of the
 * main loop; it must return quickly.
 *
 * Both are optional. The main loop refers to them as weak symbols and
 * skips the ones that are not linked, so a feature only has to define the
 * function in its own directory under src/apps.
 */
void u2f_init(void);
void fido2_init(void);
void otp_init(void);
void oath_init(void);
void openpgp_init(void);
void piv_init(void);

void u2f_tick(void);
void fido2_tick(void);
void otp_tick(void);
void oath_tick(void);
void openpgp_tick(void);
void piv_tick(void);

/*
 * Calls the init or tick hooks that are linked, in the order above. The
 * main loop does this; host tests may call them too. On the badge,
 * app_init_all() first seeds the random number generator (rng_init()).
 */
void app_init_all(void);
void app_tick_all(void);

/*
 * Codes on the display without a host, for a short press of KEY2. The
 * OATH feature provides them by defining
 *
 *   bool oath_show_next(void);    shows the next code
 *   bool oath_show_active(void);  true while one of its screens is up
 *
 * which are referred to as weak symbols like the hooks above. The main
 * loop calls app_show_next() on a short press of KEY2 while the idle
 * screen is shown or app_show_active() is true. Without the feature
 * app_show_active() is false and app_show_next() does nothing.
 */
bool app_show_active(void);
void app_show_next(void);

#endif /* CORE_APP_H */
