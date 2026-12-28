/* Consistency of the USB descriptors of the composite device. */
#include "transport/ccid.h"
#include "usb/desc.h"
#include "usb/usb.h"
#include "test.h"

static unsigned le16(const uint8_t *p)
{
	return p[0] | (p[1] << 8);
}

static unsigned long le32(const uint8_t *p)
{
	return le16(p) | ((unsigned long)le16(p + 2) << 16);
}

TEST(device_descriptor)
{
	const uint8_t *d = usb_device_desc;

	CHECK_EQ(d[0], 18);
	CHECK_EQ(d[1], USB_DT_DEVICE);
	CHECK_EQ(d[7], 64);
	CHECK_EQ(le16(d + 8), 0x1209);
	CHECK_EQ(le16(d + 10), 0x0001);
	CHECK_EQ(d[17], 1);
	CHECK_STR(usb_string(d[15]), "MagicKey");
	CHECK(usb_string(d[14]) != NULL);
	CHECK(usb_string(d[16]) != NULL);
}

/* Walks the configuration descriptor and checks its structure. */
TEST(config_descriptor)
{
	const uint8_t *d = usb_config_desc;
	size_t total = sizeof(usb_config_desc);
	size_t off = 0;
	int interfaces = 0, endpoints = 0, eps_left = 0;
	int cur_if = -1, cur_class = -1;
	unsigned seen_in = 0, seen_out = 0;

	CHECK_EQ(d[0], 9);
	CHECK_EQ(d[1], USB_DT_CONFIG);
	CHECK_EQ(le16(d + 2), total);
	CHECK_EQ(d[4], USB_IF_COUNT);

	while (off < total) {
		const uint8_t *p = d + off;

		CHECK(p[0] >= 2);
		CHECK(off + p[0] <= total);
		if (p[0] < 2 || off + p[0] > total)
			break;

		switch (p[1]) {
		case USB_DT_INTERFACE:
			CHECK_EQ(p[0], 9);
			CHECK_EQ(eps_left, 0);
			CHECK_EQ(p[2], interfaces);
			cur_if = p[2];
			cur_class = p[5];
			eps_left = p[4];
			interfaces++;
			CHECK(usb_string(p[8]) != NULL);
			break;
		case USB_DT_ENDPOINT:
			CHECK_EQ(p[0], 7);
			CHECK(eps_left > 0);
			eps_left--;
			endpoints++;
			CHECK((p[2] & 0x0f) >= 1 && (p[2] & 0x0f) <= 7);
			CHECK(le16(p + 4) <= USB_PACKET_SIZE);
			/* No endpoint address is used twice */
			if (p[2] & 0x80) {
				CHECK(!(seen_in & (1u << (p[2] & 0x0f))));
				seen_in |= 1u << (p[2] & 0x0f);
			} else {
				CHECK(!(seen_out & (1u << p[2])));
				seen_out |= 1u << p[2];
			}
			break;
		case 0x21: /* HID or CCID class descriptor */
			if (cur_class == 0x03) {
				uint16_t len = 0;

				CHECK_EQ(p[0], USB_HID_DESC_SIZE);
				CHECK(usb_hid_desc(cur_if) == p);
				CHECK(usb_hid_report_desc(cur_if, &len) != NULL);
				CHECK_EQ(p[6], USB_DT_HID_REPORT);
				CHECK_EQ(le16(p + 7), len);
			} else {
				CHECK_EQ(cur_class, 0x0b);
				CHECK_EQ(p[0], USB_CCID_DESC_SIZE);
			}
			break;
		default:
			break;
		}
		off += p[0];
	}
	CHECK_EQ(off, total);
	CHECK_EQ(eps_left, 0);
	CHECK_EQ(interfaces, 3);
	CHECK_EQ(endpoints, 6);
	CHECK_EQ(seen_out, (1u << USB_EP_FIDO) | (1u << USB_EP_CCID));
	CHECK_EQ(seen_in, (1u << USB_EP_FIDO) | (1u << USB_EP_CCID) |
		(1u << USB_EP_KBD) | (1u << USB_EP_CCID_INT));
}

TEST(fido_interface)
{
	uint16_t len = 0;
	const uint8_t *r = usb_hid_report_desc(USB_IF_FIDO, &len);

	CHECK_EQ(len, 34);
	/* Usage page 0xF1D0, usage 1 */
	CHECK_EQ(r[0], 0x06);
	CHECK_EQ(le16(r + 1), 0xf1d0);
	CHECK_EQ(r[3], 0x09);
	CHECK_EQ(r[4], 0x01);
	CHECK_EQ(r[len - 1], 0xc0);
}

TEST(keyboard_interface)
{
	uint16_t len = 0;
	const uint8_t *r = usb_hid_report_desc(USB_IF_KBD, &len);

	CHECK_EQ(len, 63);
	CHECK_EQ(r[0], 0x05);
	CHECK_EQ(r[1], 0x01);
	CHECK_EQ(r[3], 0x06);
	CHECK_EQ(r[len - 1], 0xc0);
	CHECK(usb_hid_desc(USB_IF_CCID) == NULL);
	CHECK(usb_hid_report_desc(USB_IF_CCID, &len) == NULL);
}

TEST(ccid_class_descriptor)
{
	const uint8_t *p = NULL;

	for (size_t off = 0; off < sizeof(usb_config_desc);
			off += usb_config_desc[off]) {
		if (usb_config_desc[off] == USB_CCID_DESC_SIZE &&
				usb_config_desc[off + 1] == USB_DT_CCID)
			p = usb_config_desc + off;
	}
	CHECK(p != NULL);
	if (!p)
		return;
	CHECK_EQ(le16(p + 2), 0x0110);
	CHECK_EQ(p[4], 0); /* one slot */
	CHECK_EQ(le32(p + 6), 2); /* T=1 */
	/* Extended APDU level exchange */
	CHECK_EQ(le32(p + 40) & 0x00070000, 0x00040000);
	CHECK_EQ(le32(p + 44), USB_CCID_MAX_MESSAGE);
	CHECK_EQ(le32(p + 44), CCID_APDU_MAX + 10);
	CHECK(le32(p + 44) >= CCID_RESP_MAX + 2 + 10);
}

TEST(string_descriptors)
{
	uint8_t buf[64];
	uint8_t len;

	len = usb_string_desc(USB_STR_LANGID, buf, sizeof(buf));
	CHECK_EQ(len, 4);
	CHECK_EQ(buf[1], USB_DT_STRING);
	CHECK_EQ(le16(buf + 2), 0x0409);

	len = usb_string_desc(USB_STR_PRODUCT, buf, sizeof(buf));
	CHECK_EQ(len, 2 + 2 * 8);
	CHECK_EQ(buf[0], len);
	CHECK_EQ(buf[2], 'M');
	CHECK_EQ(buf[3], 0);
	CHECK_EQ(buf[len - 2], 'y');

	for (int i = 1; i < USB_STR_COUNT; i++) {
		CHECK(usb_string(i) != NULL);
		len = usb_string_desc(i, buf, sizeof(buf));
		CHECK(len >= 4 && len <= sizeof(buf));
		/* Cut to fit a small buffer, never overrun */
		len = usb_string_desc(i, buf, 8);
		CHECK(len <= 8 && (len % 2) == 0);
	}
	CHECK_EQ(usb_string_desc(USB_STR_COUNT, buf, sizeof(buf)), 0);
	CHECK(usb_string(USB_STR_COUNT) == NULL);
}

/* The project must not present itself as a product of another vendor */
TEST(naming)
{
	CHECK(le16(usb_device_desc + 8) != 0x1050);
	for (int i = 1; i < USB_STR_COUNT; i++) {
		const char *s = usb_string(i);

		CHECK(strstr(s, "Yubi") == NULL && strstr(s, "yubi") == NULL);
	}
}

TEST_MAIN()
