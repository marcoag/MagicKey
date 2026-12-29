#ifndef TRANSPORT_KBD_H
#define TRANSPORT_KBD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Keyboard: types text on the host through the boot keyboard interface.
 */

/* Modifier bits of a report */
#define KBD_MOD_LCTRL 0x01
#define KBD_MOD_LSHIFT 0x02
#define KBD_MOD_LALT 0x04
#define KBD_MOD_LGUI 0x08
#define KBD_MOD_RCTRL 0x10
#define KBD_MOD_RSHIFT 0x20
#define KBD_MOD_RALT 0x40
#define KBD_MOD_RGUI 0x80

/* Key codes (usage page 0x07) of the keys without a character */
#define KBD_KEY_ENTER 0x28
#define KBD_KEY_TAB 0x2b

/* Longest time kbd_type() waits for the host to take one report */
#define KBD_REPORT_TIMEOUT_MS 500

void kbd_init(void);

/*
 * Called on every pass of the main loop. Releases the keys if typing was
 * given up while one was down.
 */
void kbd_task(void);

/* True if the device is configured and no report is waiting to be sent. */
bool kbd_ready(void);

/*
 * Types the string as key presses of a keyboard with US layout: printable
 * ASCII, '\n' (Enter) and '\t' (Tab); other characters are skipped.
 * Blocks until everything has been sent. Gives up without typing the rest
 * if the host does not fetch a report within KBD_REPORT_TIMEOUT_MS, or at
 * once if the device is not configured.
 *
 * Returns true if the host has fetched every report, the release of the
 * last key included; false if typing was given up, in which case the host
 * has an unknown part of the text. An empty string, or one of characters
 * that are all skipped, is true while the device is configured.
 */
bool kbd_type(const char *ascii);

/*
 * Presses and releases n keys one after the other, independent of any
 * layout: usage[i] is the key code (usage page 0x07) and mods[i] the
 * modifier bits held with it. mods may be NULL for none. Blocks, gives
 * up and returns like kbd_type().
 */
bool kbd_send_keys(const uint8_t *usage, const uint8_t *mods, size_t n);

/*
 * Hook of the OTP feature. The main loop calls it on a long press of KEY1
 * (slot 1) or KEY2 (slot 2) while the idle screen is shown. The default,
 * used when no feature defines the hook, does nothing.
 */
void otp_button_event(uint8_t slot);

#endif /* TRANSPORT_KBD_H */
