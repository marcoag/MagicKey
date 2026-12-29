#ifndef MOCK_H
#define MOCK_H

/*
 * Host replacements for the hardware-bound parts: time, random numbers,
 * the user interface, flash and the USB packet interface. They implement
 * the same headers as the target (core/time.h, core/rng.h, core/ui.h,
 * board/flash.h, usb/usb.h); the functions here are the test's handles
 * on them.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "board/flash.h"
#include "core/ui.h"
#include "usb/usb.h"

/* Puts all mocks and the store into their initial state. */
void mock_reset(void);

/* Time: millis() starts at 0 and only moves when told, or by delay_ms(). */
void mock_time_advance(uint32_t ms);

/*
 * Random numbers come from /dev/urandom. After mock_rng_fixed(seed) they
 * are a fixed sequence instead, for reproducible tests.
 */
void mock_rng_fixed(uint32_t seed);

/*
 * User interface. ui_confirm() takes its answer from a queue filled with
 * mock_ui_push_answer(); when the queue is empty it answers UI_TIMEOUT.
 * It calls the idle callback once (unless NULL), and on UI_TIMEOUT moves
 * the time forward by the timeout. An idle callback that calls
 * ui_cancel() turns the answer into UI_TIMEOUT without moving the time.
 */
void mock_ui_push_answer(ui_answer_t answer);
int mock_ui_confirm_count(void); /* calls of ui_confirm() */
const char *mock_ui_last_confirm(void); /* text of the last one, or "" */
const char *mock_ui_text(void); /* text shown by ui_show(), or "" */

/*
 * USB. "host" functions act as the host side: they queue what the device
 * will receive and fetch what the device has sent. usb_configured() is
 * true unless changed. Sending never reports busy unless told to.
 */
void mock_usb_set_configured(bool configured);
void mock_usb_set_tx_busy(bool busy); /* all writes fail while true */
/* The next n writes succeed; after them all fail, as with busy set. */
void mock_usb_set_tx_busy_after(int n);

void mock_usb_host_fido_send(const uint8_t report[USB_PACKET_SIZE]);
bool mock_usb_host_fido_recv(uint8_t report[USB_PACKET_SIZE]);

void mock_usb_host_ccid_send(const uint8_t *packet, uint8_t len);
int mock_usb_host_ccid_recv(uint8_t packet[USB_PACKET_SIZE]); /* -1: none */
int mock_usb_host_ccid_recv_notify(uint8_t msg[USB_CCID_NOTIFY_SIZE]);
void mock_usb_host_ccid_abort(uint8_t slot, uint8_t seq);

bool mock_usb_host_kbd_recv(uint8_t report[USB_KBD_REPORT_SIZE]);
void mock_usb_host_set_kbd_leds(uint8_t leds);

/*
 * Flash: both areas start erased (0xff). Writing ANDs into the content,
 * like real flash. The counters tell how often each block was erased.
 */
uint32_t mock_flash_erase_count(flash_area_t area, uint32_t block);
/* Makes the next n flash_write()/flash_erase() calls fail, then recovers. */
void mock_flash_fail_next(int n);

/*
 * Power cuts. After mock_flash_cut_after(n, tear), n more writes and
 * erases work; the next one is interrupted (how far it got depends on
 * tear) and from then on the flash refuses writes and erases, as if the
 * power were off, until mock_flash_power_on(). The test then "reboots"
 * with store_init(). mock_flash_ops() counts the writes and erases done.
 */
void mock_flash_cut_after(uint32_t ops, unsigned tear);
bool mock_flash_is_off(void);
void mock_flash_power_on(void);
uint32_t mock_flash_ops(void);

/* Keeps a copy of the flash content, and puts it back (with power on). */
void mock_flash_save(void);
void mock_flash_restore(void);

/* Looks for a byte sequence anywhere in the raw flash. */
bool mock_flash_contains(const void *pattern, size_t len);
/* The raw content of an area, to damage it on purpose. */
uint8_t *mock_flash_raw(flash_area_t area);

#endif /* MOCK_H */
