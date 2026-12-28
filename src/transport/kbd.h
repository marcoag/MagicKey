#ifndef TRANSPORT_KBD_H
#define TRANSPORT_KBD_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Keyboard: types text on the host through the boot keyboard interface.
 *
 * STATUS: stub. kbd_ready() tells whether the interface could send;
 * kbd_type() types nothing.
 */

/* Longest time kbd_type() waits for the host to fetch one report */
#define KBD_REPORT_TIMEOUT_MS 500

void kbd_init(void);

/* Called on every pass of the main loop. */
void kbd_task(void);

/* True if the device is configured and no report is waiting to be sent. */
bool kbd_ready(void);

/*
 * Types the string as key presses of a keyboard with US layout: printable
 * ASCII, '\n' (Enter) and '\t' (Tab); other characters are skipped.
 * Blocks until everything has been sent. Gives up without typing the rest
 * if the host does not fetch a report within KBD_REPORT_TIMEOUT_MS, for
 * instance because the device is not configured.
 */
void kbd_type(const char *ascii);

/*
 * Hook of the OTP feature. The main loop calls it on a long press of KEY1
 * (slot 1) or KEY2 (slot 2) while the idle screen is shown. The default,
 * used when no feature defines the hook, does nothing.
 */
void otp_button_event(uint8_t slot);

#endif /* TRANSPORT_KBD_H */
