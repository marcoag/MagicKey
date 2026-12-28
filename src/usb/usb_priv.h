#ifndef USB_PRIV_H
#define USB_PRIV_H

#include <stdbool.h>
#include <stdint.h>

/* Shared between dev.c (hardware, endpoints) and ctrl.c (control requests).
 * Target only. Everything here runs in the USB interrupt. */

struct usb_setup {
	uint8_t bmRequestType;
	uint8_t bRequest;
	uint16_t wValue;
	uint16_t wIndex;
	uint16_t wLength;
};

#define USB_REQ_DIR_IN 0x80
#define USB_REQ_TYPE_MASK 0x60
#define USB_REQ_TYPE_STD 0x00
#define USB_REQ_TYPE_CLASS 0x20
#define USB_REQ_RCPT_MASK 0x1f
#define USB_REQ_RCPT_DEVICE 0
#define USB_REQ_RCPT_INTERFACE 1
#define USB_REQ_RCPT_ENDPOINT 2

/* ctrl.c */

/*
 * Handles a SETUP packet. For a request with an IN data stage, sets *data
 * and *len to the answer (dev.c cuts it to wLength). Returns false if the
 * request is not supported; it is then answered with STALL.
 */
bool usb_ctrl_setup(const struct usb_setup *s, const uint8_t **data,
		uint16_t *len);
/* The data stage of an OUT request has arrived. */
void usb_ctrl_out(const struct usb_setup *s, const uint8_t *data, uint8_t len);
/* Bus reset */
void usb_ctrl_reset(void);

/* dev.c */

/* The address takes effect after the status stage of the request. */
void usb_dev_set_address(uint8_t addr);
void usb_dev_set_configuration(uint8_t value);
uint8_t usb_dev_configuration(void);
/* Endpoint halt (STALL) by endpoint address. -1: no such endpoint. */
int usb_dev_ep_halted(uint8_t ep_addr);
int usb_dev_ep_set_halt(uint8_t ep_addr, bool halt);

#endif /* USB_PRIV_H */
