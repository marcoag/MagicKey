#ifndef USB_DESC_H
#define USB_DESC_H

#include <stdint.h>

/*
 * The composite device: identity, interfaces, endpoints and descriptors.
 * This file and desc.c are the one place that defines them. Portable, so
 * that host tests can check the descriptors.
 */

/*
 * pid.codes test ID. It is for development only: a product ID of its own
 * must be requested (https://pid.codes) before the firmware is distributed.
 */
#define USB_VID 0x1209
#define USB_PID 0x0001
#define USB_BCD_DEVICE 0x0001

#define USB_MANUFACTURER_STRING "MagicKey project"
#define USB_PRODUCT_STRING "MagicKey"

/* Interface numbers */
#define USB_IF_FIDO 0
#define USB_IF_KBD 1
#define USB_IF_CCID 2
#define USB_IF_COUNT 3

/*
 * Endpoint numbers. EP0 is the control endpoint; EP4, EP6 and EP7 are
 * unused. EP4 is avoided because it shares the buffer of EP0.
 */
#define USB_EP_FIDO 1 /* interrupt OUT 0x01 and interrupt IN 0x81 */
#define USB_EP_CCID 2 /* bulk OUT 0x02 and bulk IN 0x82 */
#define USB_EP_KBD 3 /* interrupt IN 0x83 */
#define USB_EP_CCID_INT 5 /* interrupt IN 0x85 */

/* String descriptor indexes */
enum {
	USB_STR_LANGID = 0,
	USB_STR_MANUFACTURER,
	USB_STR_PRODUCT,
	USB_STR_SERIAL,
	USB_STR_IF_FIDO,
	USB_STR_IF_KBD,
	USB_STR_IF_CCID,
	USB_STR_COUNT,
};

/* Descriptor types */
#define USB_DT_DEVICE 0x01
#define USB_DT_CONFIG 0x02
#define USB_DT_STRING 0x03
#define USB_DT_INTERFACE 0x04
#define USB_DT_ENDPOINT 0x05
#define USB_DT_HID 0x21
#define USB_DT_HID_REPORT 0x22
#define USB_DT_CCID 0x21

#define USB_DEVICE_DESC_SIZE 18
#define USB_CONFIG_DESC_SIZE 150
#define USB_HID_DESC_SIZE 9
#define USB_CCID_DESC_SIZE 54
#define USB_FIDO_REPORT_DESC_SIZE 34
#define USB_KBD_REPORT_DESC_SIZE 63

/* CCID clock frequency and data rate, also returned by class requests. */
#define USB_CCID_CLOCK_KHZ 4000
#define USB_CCID_DATA_RATE 9600

extern const uint8_t usb_device_desc[USB_DEVICE_DESC_SIZE];
extern const uint8_t usb_config_desc[USB_CONFIG_DESC_SIZE];
extern const uint8_t usb_fido_report_desc[USB_FIDO_REPORT_DESC_SIZE];
extern const uint8_t usb_kbd_report_desc[USB_KBD_REPORT_DESC_SIZE];

/*
 * The HID class descriptor of a HID interface (a part of usb_config_desc),
 * or NULL if the interface is not a HID interface.
 */
const uint8_t *usb_hid_desc(uint8_t interface);

/* The report descriptor of a HID interface and its length, or NULL. */
const uint8_t *usb_hid_report_desc(uint8_t interface, uint16_t *len);

/*
 * Text of string descriptor index (1..USB_STR_COUNT-1) in ASCII, or NULL.
 * The serial number string is the firmware version for now.
 */
const char *usb_string(uint8_t index);

/*
 * Builds string descriptor index in buf (UTF-16LE). Returns its length, or
 * 0 if there is no such string. Index 0 gives the language list. Text that
 * does not fit is cut.
 */
uint8_t usb_string_desc(uint8_t index, uint8_t *buf, uint8_t max);

#endif /* USB_DESC_H */
