/*
 * Control requests: standard requests, HID and CCID class requests.
 * Runs in the USB interrupt, called by dev.c.
 */
#include <string.h>

#include "CH58x_common.h"

#include "usb/desc.h"
#include "usb/usb.h"
#include "usb/usb_priv.h"

/* Standard requests */
#define REQ_GET_STATUS 0x00
#define REQ_CLEAR_FEATURE 0x01
#define REQ_SET_FEATURE 0x03
#define REQ_SET_ADDRESS 0x05
#define REQ_GET_DESCRIPTOR 0x06
#define REQ_GET_CONFIGURATION 0x08
#define REQ_SET_CONFIGURATION 0x09
#define REQ_GET_INTERFACE 0x0a
#define REQ_SET_INTERFACE 0x0b

#define FEATURE_ENDPOINT_HALT 0

/* HID class requests */
#define HID_REQ_GET_REPORT 0x01
#define HID_REQ_GET_IDLE 0x02
#define HID_REQ_GET_PROTOCOL 0x03
#define HID_REQ_SET_REPORT 0x09
#define HID_REQ_SET_IDLE 0x0a
#define HID_REQ_SET_PROTOCOL 0x0b

/* CCID class requests */
#define CCID_REQ_ABORT 0x01
#define CCID_REQ_GET_CLOCK_FREQUENCIES 0x02
#define CCID_REQ_GET_DATA_RATES 0x03

/* Scratch buffer for answers that are built on the fly */
static uint8_t reply[USB_PACKET_SIZE];

static uint8_t hid_idle[2]; /* per HID interface */
static uint8_t kbd_protocol = 1; /* 0 boot, 1 report */
static volatile uint8_t kbd_leds;

static volatile uint8_t abort_pending;
static volatile uint8_t abort_slot, abort_seq;

void usb_ctrl_reset(void)
{
	hid_idle[0] = hid_idle[1] = 0;
	kbd_protocol = 1;
	kbd_leds = 0;
	abort_pending = 0;
}

static bool answer(const uint8_t **data, uint16_t *len, const void *p,
		uint16_t n)
{
	*data = p;
	*len = n;
	return true;
}

static bool answer_bytes(const uint8_t **data, uint16_t *len, uint32_t value,
		uint8_t n)
{
	for (uint8_t i = 0; i < n; i++)
		reply[i] = (value >> (8 * i)) & 0xff;
	return answer(data, len, reply, n);
}

static bool get_descriptor(const struct usb_setup *s, const uint8_t **data,
		uint16_t *len)
{
	uint8_t type = s->wValue >> 8;
	uint8_t index = s->wValue & 0xff;
	uint8_t n;

	switch (type) {
	case USB_DT_DEVICE:
		return answer(data, len, usb_device_desc,
				sizeof(usb_device_desc));
	case USB_DT_CONFIG:
		if (index != 0)
			return false;
		return answer(data, len, usb_config_desc,
				sizeof(usb_config_desc));
	case USB_DT_STRING:
		n = usb_string_desc(index, reply, sizeof(reply));
		if (n == 0)
			return false;
		return answer(data, len, reply, n);
	default:
		/* Includes the device qualifier: full speed only */
		return false;
	}
}

static bool std_device(const struct usb_setup *s, const uint8_t **data,
		uint16_t *len)
{
	switch (s->bRequest) {
	case REQ_GET_STATUS:
		/* Bus powered, no remote wake-up */
		return answer_bytes(data, len, 0, 2);
	case REQ_SET_ADDRESS:
		usb_dev_set_address(s->wValue & 0x7f);
		return true;
	case REQ_GET_DESCRIPTOR:
		return get_descriptor(s, data, len);
	case REQ_GET_CONFIGURATION:
		return answer_bytes(data, len, usb_dev_configuration(), 1);
	case REQ_SET_CONFIGURATION:
		if (s->wValue > 1)
			return false;
		usb_dev_set_configuration(s->wValue);
		return true;
	default:
		return false;
	}
}

static bool std_interface(const struct usb_setup *s, const uint8_t **data,
		uint16_t *len)
{
	uint8_t interface = s->wIndex & 0xff;
	const uint8_t *desc;
	uint16_t desc_len;

	if (interface >= USB_IF_COUNT)
		return false;

	switch (s->bRequest) {
	case REQ_GET_STATUS:
		return answer_bytes(data, len, 0, 2);
	case REQ_GET_INTERFACE:
		return answer_bytes(data, len, 0, 1);
	case REQ_SET_INTERFACE:
		return s->wValue == 0;
	case REQ_GET_DESCRIPTOR:
		switch (s->wValue >> 8) {
		case USB_DT_HID:
			desc = usb_hid_desc(interface);
			if (!desc)
				return false;
			return answer(data, len, desc, USB_HID_DESC_SIZE);
		case USB_DT_HID_REPORT:
			desc = usb_hid_report_desc(interface, &desc_len);
			if (!desc)
				return false;
			return answer(data, len, desc, desc_len);
		default:
			return false;
		}
	default:
		return false;
	}
}

static bool std_endpoint(const struct usb_setup *s, const uint8_t **data,
		uint16_t *len)
{
	uint8_t ep_addr = s->wIndex & 0xff;
	int halted;

	switch (s->bRequest) {
	case REQ_GET_STATUS:
		halted = usb_dev_ep_halted(ep_addr);
		if (halted < 0)
			return false;
		return answer_bytes(data, len, halted, 2);
	case REQ_CLEAR_FEATURE:
		if (s->wValue != FEATURE_ENDPOINT_HALT)
			return false;
		return usb_dev_ep_set_halt(ep_addr, false) == 0;
	case REQ_SET_FEATURE:
		if (s->wValue != FEATURE_ENDPOINT_HALT)
			return false;
		return usb_dev_ep_set_halt(ep_addr, true) == 0;
	default:
		return false;
	}
}

static bool class_hid(const struct usb_setup *s, uint8_t interface,
		const uint8_t **data, uint16_t *len)
{
	bool is_kbd = interface == USB_IF_KBD;
	uint8_t idx = is_kbd ? 1 : 0;

	switch (s->bRequest) {
	case HID_REQ_GET_REPORT:
		/* No state to report: all zero, which is "no key pressed" */
		memset(reply, 0, sizeof(reply));
		return answer(data, len, reply,
				is_kbd ? USB_KBD_REPORT_SIZE : USB_PACKET_SIZE);
	case HID_REQ_GET_IDLE:
		return answer_bytes(data, len, hid_idle[idx], 1);
	case HID_REQ_GET_PROTOCOL:
		if (!is_kbd)
			return false;
		return answer_bytes(data, len, kbd_protocol, 1);
	case HID_REQ_SET_REPORT:
		/* The data stage is handled in usb_ctrl_out() */
		return s->wLength <= USB_PACKET_SIZE;
	case HID_REQ_SET_IDLE:
		hid_idle[idx] = s->wValue >> 8;
		return true;
	case HID_REQ_SET_PROTOCOL:
		if (!is_kbd)
			return false;
		kbd_protocol = s->wValue & 1;
		return true;
	default:
		return false;
	}
}

static bool class_ccid(const struct usb_setup *s, const uint8_t **data,
		uint16_t *len)
{
	switch (s->bRequest) {
	case CCID_REQ_ABORT:
		abort_slot = s->wValue & 0xff;
		abort_seq = s->wValue >> 8;
		abort_pending = 1;
		return true;
	case CCID_REQ_GET_CLOCK_FREQUENCIES:
		return answer_bytes(data, len, USB_CCID_CLOCK_KHZ, 4);
	case CCID_REQ_GET_DATA_RATES:
		return answer_bytes(data, len, USB_CCID_DATA_RATE, 4);
	default:
		return false;
	}
}

bool usb_ctrl_setup(const struct usb_setup *s, const uint8_t **data,
		uint16_t *len)
{
	uint8_t rcpt = s->bmRequestType & USB_REQ_RCPT_MASK;
	uint8_t interface = s->wIndex & 0xff;

	switch (s->bmRequestType & USB_REQ_TYPE_MASK) {
	case USB_REQ_TYPE_STD:
		switch (rcpt) {
		case USB_REQ_RCPT_DEVICE:
			return std_device(s, data, len);
		case USB_REQ_RCPT_INTERFACE:
			return std_interface(s, data, len);
		case USB_REQ_RCPT_ENDPOINT:
			return std_endpoint(s, data, len);
		default:
			return false;
		}
	case USB_REQ_TYPE_CLASS:
		if (rcpt != USB_REQ_RCPT_INTERFACE)
			return false;
		switch (interface) {
		case USB_IF_FIDO:
		case USB_IF_KBD:
			return class_hid(s, interface, data, len);
		case USB_IF_CCID:
			return class_ccid(s, data, len);
		default:
			return false;
		}
	default:
		return false;
	}
}

void usb_ctrl_out(const struct usb_setup *s, const uint8_t *data, uint8_t len)
{
	if ((s->bmRequestType & USB_REQ_TYPE_MASK) != USB_REQ_TYPE_CLASS)
		return;
	if (s->bRequest != HID_REQ_SET_REPORT)
		return;
	/* The only output report in use: the keyboard LEDs */
	if ((s->wIndex & 0xff) == USB_IF_KBD && len >= 1)
		kbd_leds = data[0];
}

uint8_t usb_kbd_leds(void)
{
	return kbd_leds;
}

bool usb_ccid_take_abort(uint8_t *slot, uint8_t *seq)
{
	bool ret = false;

	PFIC_DisableIRQ(USB_IRQn);
	if (abort_pending) {
		abort_pending = 0;
		*slot = abort_slot;
		*seq = abort_seq;
		ret = true;
	}
	PFIC_EnableIRQ(USB_IRQn);
	return ret;
}
