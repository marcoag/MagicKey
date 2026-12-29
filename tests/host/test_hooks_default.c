/*
 * The default hooks, as long as no feature provides its own.
 * TEST_NO_APPS: linked without src/apps, so the defaults stay in place
 * whatever the features define.
 */
#include "core/app.h"
#include "transport/ccid.h"
#include "transport/ctaphid.h"
#include "transport/kbd.h"
#include "test.h"

TEST(u2f_default_is_ins_not_supported)
{
	uint8_t req[] = { 0x00, 0x03, 0x00, 0x00 };
	uint8_t resp[8];

	CHECK_EQ(u2f_handle_apdu(req, sizeof(req), resp, sizeof(resp)), 2);
	CHECK_EQ(resp[0], 0x6d);
	CHECK_EQ(resp[1], 0x00);
	CHECK_EQ(u2f_handle_apdu(req, sizeof(req), resp, 1), 0);
}

TEST(ctap2_default_is_invalid_command)
{
	uint8_t req[] = { 0x04 };
	uint8_t resp[8];

	CHECK_EQ(ctap2_handle_cbor(req, sizeof(req), resp, sizeof(resp)), 1);
	CHECK_EQ(resp[0], 0x01);
}

TEST(capabilities_without_features)
{
	ctaphid_init();
	CHECK_EQ(ctaphid_capabilities, CTAPHID_CAP_WINK | CTAPHID_CAP_NMSG);
	CHECK(!ctaphid_cancelled());
}

TEST(no_applets)
{
	const uint8_t aid[] = { 0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01 };

	CHECK_EQ(ccid_applet_count(), 0);
	CHECK(ccid_applet_get(0) == NULL);
	CHECK(ccid_applet_find(aid, sizeof(aid)) == NULL);
}

TEST(optional_hooks_are_skipped)
{
	app_init_all();
	app_tick_all();
	otp_button_event(1);
	otp_button_event(2);
	/* No feature with codes for the display */
	CHECK(!app_show_active());
	app_show_next();
}

/* Nothing the host sends is left in the queues */
TEST(transports_drain_the_queues)
{
	uint8_t pkt[USB_PACKET_SIZE] = { 0 };

	ctaphid_init();
	ccid_init();
	kbd_init();
	mock_usb_host_fido_send(pkt);
	mock_usb_host_ccid_send(pkt, 10);
	ctaphid_task();
	ccid_task();
	kbd_task();
	CHECK(!usb_fido_read(pkt));
	CHECK_EQ(usb_ccid_read(pkt), -1);
	/* A stray continuation packet gets no answer */
	CHECK(!mock_usb_host_fido_recv(pkt));
	/* An unknown CCID message is answered as not supported */
	CHECK_EQ(mock_usb_host_ccid_recv(pkt), 10);
	CHECK_EQ(pkt[0], 0x81);
	CHECK_EQ(pkt[7], 0x41);
	CHECK_EQ(pkt[8], 0x00);

	CHECK(kbd_ready());
	mock_usb_set_configured(false);
	CHECK(!kbd_ready());
}

TEST_MAIN()
