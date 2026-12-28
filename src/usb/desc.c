/* Descriptors of the composite device. See desc.h. */
#include <stddef.h>

#include "usb/desc.h"
#include "usb/usb.h"
#include "version.h"

#define LE16(v) ((v) & 0xff), (((v) >> 8) & 0xff)
#define LE32(v) ((v) & 0xff), (((v) >> 8) & 0xff), \
		(((v) >> 16) & 0xff), (((v) >> 24) & 0xff)

#define EP_IN 0x80
#define EP_ATTR_BULK 0x02
#define EP_ATTR_INTERRUPT 0x03

const uint8_t usb_device_desc[USB_DEVICE_DESC_SIZE] = {
	USB_DEVICE_DESC_SIZE,	/* bLength */
	USB_DT_DEVICE,		/* bDescriptorType */
	LE16(0x0200),		/* bcdUSB */
	0x00,			/* bDeviceClass: per interface */
	0x00,			/* bDeviceSubClass */
	0x00,			/* bDeviceProtocol */
	USB_PACKET_SIZE,	/* bMaxPacketSize0 */
	LE16(USB_VID),		/* idVendor */
	LE16(USB_PID),		/* idProduct */
	LE16(USB_BCD_DEVICE),	/* bcdDevice */
	USB_STR_MANUFACTURER,	/* iManufacturer */
	USB_STR_PRODUCT,	/* iProduct */
	USB_STR_SERIAL,		/* iSerialNumber */
	1,			/* bNumConfigurations */
};

/* Offsets of the class descriptors inside usb_config_desc */
#define OFF_FIDO_HID (9 + 9)
#define OFF_KBD_HID (9 + 9 + USB_HID_DESC_SIZE + 7 + 7 + 9)

const uint8_t usb_config_desc[USB_CONFIG_DESC_SIZE] = {
	/* Configuration */
	9,			/* bLength */
	USB_DT_CONFIG,		/* bDescriptorType */
	LE16(USB_CONFIG_DESC_SIZE), /* wTotalLength */
	USB_IF_COUNT,		/* bNumInterfaces */
	1,			/* bConfigurationValue */
	0,			/* iConfiguration */
	0x80,			/* bmAttributes: bus powered */
	50,			/* bMaxPower: 100 mA */

	/* Interface 0: FIDO HID */
	9,			/* bLength */
	USB_DT_INTERFACE,	/* bDescriptorType */
	USB_IF_FIDO,		/* bInterfaceNumber */
	0,			/* bAlternateSetting */
	2,			/* bNumEndpoints */
	0x03,			/* bInterfaceClass: HID */
	0x00,			/* bInterfaceSubClass */
	0x00,			/* bInterfaceProtocol */
	USB_STR_IF_FIDO,	/* iInterface */

	USB_HID_DESC_SIZE,	/* bLength */
	USB_DT_HID,		/* bDescriptorType */
	LE16(0x0111),		/* bcdHID */
	0,			/* bCountryCode */
	1,			/* bNumDescriptors */
	USB_DT_HID_REPORT,	/* bDescriptorType */
	LE16(USB_FIDO_REPORT_DESC_SIZE), /* wDescriptorLength */

	7,			/* bLength */
	USB_DT_ENDPOINT,	/* bDescriptorType */
	EP_IN | USB_EP_FIDO,	/* bEndpointAddress */
	EP_ATTR_INTERRUPT,	/* bmAttributes */
	LE16(USB_PACKET_SIZE),	/* wMaxPacketSize */
	5,			/* bInterval: 5 ms */

	7,			/* bLength */
	USB_DT_ENDPOINT,	/* bDescriptorType */
	USB_EP_FIDO,		/* bEndpointAddress: OUT */
	EP_ATTR_INTERRUPT,	/* bmAttributes */
	LE16(USB_PACKET_SIZE),	/* wMaxPacketSize */
	5,			/* bInterval: 5 ms */

	/* Interface 1: boot keyboard */
	9,			/* bLength */
	USB_DT_INTERFACE,	/* bDescriptorType */
	USB_IF_KBD,		/* bInterfaceNumber */
	0,			/* bAlternateSetting */
	1,			/* bNumEndpoints */
	0x03,			/* bInterfaceClass: HID */
	0x01,			/* bInterfaceSubClass: boot */
	0x01,			/* bInterfaceProtocol: keyboard */
	USB_STR_IF_KBD,		/* iInterface */

	USB_HID_DESC_SIZE,	/* bLength */
	USB_DT_HID,		/* bDescriptorType */
	LE16(0x0111),		/* bcdHID */
	0,			/* bCountryCode */
	1,			/* bNumDescriptors */
	USB_DT_HID_REPORT,	/* bDescriptorType */
	LE16(USB_KBD_REPORT_DESC_SIZE), /* wDescriptorLength */

	7,			/* bLength */
	USB_DT_ENDPOINT,	/* bDescriptorType */
	EP_IN | USB_EP_KBD,	/* bEndpointAddress */
	EP_ATTR_INTERRUPT,	/* bmAttributes */
	LE16(USB_KBD_REPORT_SIZE), /* wMaxPacketSize */
	10,			/* bInterval: 10 ms */

	/* Interface 2: CCID */
	9,			/* bLength */
	USB_DT_INTERFACE,	/* bDescriptorType */
	USB_IF_CCID,		/* bInterfaceNumber */
	0,			/* bAlternateSetting */
	3,			/* bNumEndpoints */
	0x0b,			/* bInterfaceClass: smart card */
	0x00,			/* bInterfaceSubClass */
	0x00,			/* bInterfaceProtocol: bulk transfer */
	USB_STR_IF_CCID,	/* iInterface */

	USB_CCID_DESC_SIZE,	/* bLength */
	USB_DT_CCID,		/* bDescriptorType */
	LE16(0x0110),		/* bcdCCID */
	0,			/* bMaxSlotIndex: one slot */
	0x07,			/* bVoltageSupport: 5 V, 3 V, 1.8 V */
	LE32(0x00000002),	/* dwProtocols: T=1 */
	LE32(USB_CCID_CLOCK_KHZ), /* dwDefaultClock */
	LE32(USB_CCID_CLOCK_KHZ), /* dwMaximumClock */
	0,			/* bNumClockSupported */
	LE32(USB_CCID_DATA_RATE), /* dwDataRate */
	LE32(USB_CCID_DATA_RATE), /* dwMaxDataRate */
	0,			/* bNumDataRatesSupported */
	LE32(254),		/* dwMaxIFSD */
	LE32(0),		/* dwSynchProtocols */
	LE32(0),		/* dwMechanical */
	/*
	 * dwFeatures: automatic parameter configuration, activation, voltage,
	 * clock, baud rate, parameter negotiation and PPS (0xfe); short and
	 * extended APDU level exchange (0x40000).
	 */
	LE32(0x000400fe),
	LE32(USB_CCID_MAX_MESSAGE), /* dwMaxCCIDMessageLength */
	0xff,			/* bClassGetResponse: echo */
	0xff,			/* bClassEnvelope: echo */
	LE16(0),		/* wLcdLayout: none */
	0,			/* bPINSupport: none */
	1,			/* bMaxCCIDBusySlots */

	7,			/* bLength */
	USB_DT_ENDPOINT,	/* bDescriptorType */
	USB_EP_CCID,		/* bEndpointAddress: OUT */
	EP_ATTR_BULK,		/* bmAttributes */
	LE16(USB_PACKET_SIZE),	/* wMaxPacketSize */
	0,			/* bInterval */

	7,			/* bLength */
	USB_DT_ENDPOINT,	/* bDescriptorType */
	EP_IN | USB_EP_CCID,	/* bEndpointAddress */
	EP_ATTR_BULK,		/* bmAttributes */
	LE16(USB_PACKET_SIZE),	/* wMaxPacketSize */
	0,			/* bInterval */

	7,			/* bLength */
	USB_DT_ENDPOINT,	/* bDescriptorType */
	EP_IN | USB_EP_CCID_INT, /* bEndpointAddress */
	EP_ATTR_INTERRUPT,	/* bmAttributes */
	LE16(USB_CCID_NOTIFY_SIZE), /* wMaxPacketSize */
	255,			/* bInterval: 255 ms */
};

/* FIDO Alliance usage page, 64-byte input and output reports */
const uint8_t usb_fido_report_desc[USB_FIDO_REPORT_DESC_SIZE] = {
	0x06, 0xd0, 0xf1,	/* Usage Page (FIDO Alliance) */
	0x09, 0x01,		/* Usage (U2F Authenticator Device) */
	0xa1, 0x01,		/* Collection (Application) */
	0x09, 0x20,		/*   Usage (Input Report Data) */
	0x15, 0x00,		/*   Logical Minimum (0) */
	0x26, 0xff, 0x00,	/*   Logical Maximum (255) */
	0x75, 0x08,		/*   Report Size (8) */
	0x95, 0x40,		/*   Report Count (64) */
	0x81, 0x02,		/*   Input (Data, Variable, Absolute) */
	0x09, 0x21,		/*   Usage (Output Report Data) */
	0x15, 0x00,		/*   Logical Minimum (0) */
	0x26, 0xff, 0x00,	/*   Logical Maximum (255) */
	0x75, 0x08,		/*   Report Size (8) */
	0x95, 0x40,		/*   Report Count (64) */
	0x91, 0x02,		/*   Output (Data, Variable, Absolute) */
	0xc0,			/* End Collection */
};

/* Boot protocol keyboard */
const uint8_t usb_kbd_report_desc[USB_KBD_REPORT_DESC_SIZE] = {
	0x05, 0x01,		/* Usage Page (Generic Desktop) */
	0x09, 0x06,		/* Usage (Keyboard) */
	0xa1, 0x01,		/* Collection (Application) */
	0x05, 0x07,		/*   Usage Page (Keyboard) */
	0x19, 0xe0,		/*   Usage Minimum (Left Control) */
	0x29, 0xe7,		/*   Usage Maximum (Right GUI) */
	0x15, 0x00,		/*   Logical Minimum (0) */
	0x25, 0x01,		/*   Logical Maximum (1) */
	0x75, 0x01,		/*   Report Size (1) */
	0x95, 0x08,		/*   Report Count (8) */
	0x81, 0x02,		/*   Input (Data, Variable, Absolute): modifiers */
	0x95, 0x01,		/*   Report Count (1) */
	0x75, 0x08,		/*   Report Size (8) */
	0x81, 0x01,		/*   Input (Constant): reserved byte */
	0x95, 0x05,		/*   Report Count (5) */
	0x75, 0x01,		/*   Report Size (1) */
	0x05, 0x08,		/*   Usage Page (LEDs) */
	0x19, 0x01,		/*   Usage Minimum (Num Lock) */
	0x29, 0x05,		/*   Usage Maximum (Kana) */
	0x91, 0x02,		/*   Output (Data, Variable, Absolute): LEDs */
	0x95, 0x01,		/*   Report Count (1) */
	0x75, 0x03,		/*   Report Size (3) */
	0x91, 0x01,		/*   Output (Constant): padding */
	0x95, 0x06,		/*   Report Count (6) */
	0x75, 0x08,		/*   Report Size (8) */
	0x15, 0x00,		/*   Logical Minimum (0) */
	0x25, 0x65,		/*   Logical Maximum (101) */
	0x05, 0x07,		/*   Usage Page (Keyboard) */
	0x19, 0x00,		/*   Usage Minimum (0) */
	0x29, 0x65,		/*   Usage Maximum (101) */
	0x81, 0x00,		/*   Input (Data, Array): key codes */
	0xc0,			/* End Collection */
};

const uint8_t *usb_hid_desc(uint8_t interface)
{
	switch (interface) {
	case USB_IF_FIDO:
		return usb_config_desc + OFF_FIDO_HID;
	case USB_IF_KBD:
		return usb_config_desc + OFF_KBD_HID;
	default:
		return NULL;
	}
}

const uint8_t *usb_hid_report_desc(uint8_t interface, uint16_t *len)
{
	switch (interface) {
	case USB_IF_FIDO:
		*len = sizeof(usb_fido_report_desc);
		return usb_fido_report_desc;
	case USB_IF_KBD:
		*len = sizeof(usb_kbd_report_desc);
		return usb_kbd_report_desc;
	default:
		return NULL;
	}
}

const char *usb_string(uint8_t index)
{
	switch (index) {
	case USB_STR_MANUFACTURER:
		return USB_MANUFACTURER_STRING;
	case USB_STR_PRODUCT:
		return USB_PRODUCT_STRING;
	case USB_STR_SERIAL:
		return VERSION;
	case USB_STR_IF_FIDO:
		return USB_PRODUCT_STRING " FIDO";
	case USB_STR_IF_KBD:
		return USB_PRODUCT_STRING " Keyboard";
	case USB_STR_IF_CCID:
		return USB_PRODUCT_STRING " CCID";
	default:
		return NULL;
	}
}

uint8_t usb_string_desc(uint8_t index, uint8_t *buf, uint8_t max)
{
	const char *s;
	uint8_t len = 2;

	if (max < 4)
		return 0;
	if (index == USB_STR_LANGID) {
		buf[2] = 0x09; /* en-US */
		buf[3] = 0x04;
		len = 4;
	} else {
		s = usb_string(index);
		if (!s)
			return 0;
		for (; *s && len + 2 <= max; s++) {
			/* Anything but printable ASCII becomes '?' */
			buf[len++] = (*s >= 0x20 && *s < 0x7f) ? *s : '?';
			buf[len++] = 0;
		}
	}
	buf[0] = len;
	buf[1] = USB_DT_STRING;
	return len;
}
