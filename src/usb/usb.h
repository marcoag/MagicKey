#ifndef USB_USB_H
#define USB_USB_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Packet interface between the USB device and the transports. This header
 * is portable; in host tests the functions are provided by
 * tests/host/mock_usb.c.
 *
 * The device is a composite of three interfaces, defined in desc.c:
 *   FIDO HID   interrupt OUT + IN, 64-byte reports
 *   keyboard   interrupt IN, 8-byte boot reports
 *   CCID       bulk OUT + IN, interrupt IN
 *
 * Received packets are queued by the USB interrupt and fetched here from
 * the main loop. While a receive queue is full the endpoint answers NAK,
 * so the host waits and nothing is lost. For sending there is one packet
 * slot per IN endpoint: a write fails while the previous packet has not
 * been fetched by the host yet, and the caller retries later.
 *
 * None of these functions block. All are for the main loop only, not for
 * interrupt handlers.
 */

#define USB_PACKET_SIZE 64
#define USB_KBD_REPORT_SIZE 8
#define USB_CCID_NOTIFY_SIZE 8

/*
 * Largest CCID message (10-byte header + data) in either direction, as
 * announced in dwMaxCCIDMessageLength.
 */
#define USB_CCID_MAX_MESSAGE 2067

/* Starts the device and connects it to the bus. */
void usb_init(void);

/* True once the host has configured the device. */
bool usb_configured(void);

/*
 * FIDO HID. Reports are always 64 bytes; a shorter OUT report is padded
 * with zeros.
 */
bool usb_fido_read(uint8_t report[USB_PACKET_SIZE]); /* false: none */
bool usb_fido_write(const uint8_t report[USB_PACKET_SIZE]); /* false: busy */
bool usb_fido_tx_busy(void);

/*
 * CCID bulk endpoints, one USB packet at a time. A CCID message ends with
 * a packet shorter than 64 bytes; a message whose length is a multiple of
 * 64 is followed by a packet of length 0.
 */
int usb_ccid_read(uint8_t packet[USB_PACKET_SIZE]); /* length, -1: none */
bool usb_ccid_write(const uint8_t *packet, uint8_t len); /* false: busy */
bool usb_ccid_tx_busy(void);
/* CCID interrupt endpoint (RDR_to_PC_NotifySlotChange), len <= 8. */
bool usb_ccid_notify(const uint8_t *msg, uint8_t len); /* false: busy */
/*
 * True once after the host sent the class request ABORT on the control
 * endpoint; slot and seq are the values from the request.
 */
bool usb_ccid_take_abort(uint8_t *slot, uint8_t *seq);

/* Boot keyboard: 8-byte report (modifiers, reserved, 6 key codes). */
bool usb_kbd_write(const uint8_t report[USB_KBD_REPORT_SIZE]); /* false: busy */
bool usb_kbd_tx_busy(void);
/* LED state last set by the host (bit 0 Num Lock, bit 1 Caps Lock, ...). */
uint8_t usb_kbd_leds(void);

#endif /* USB_USB_H */
