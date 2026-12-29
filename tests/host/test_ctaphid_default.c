/*
 * CTAPHID without the U2F and FIDO2 features: the framing works, MSG and
 * CBOR are refused.
 * TEST_NO_APPS: linked without src/apps, so the default hooks stay.
 */
#include "transport/ctaphid.h"
#include "test.h"

#define BROADCAST 0xffffffffu

static void host_send(uint32_t cid, uint8_t cmd, const uint8_t *data,
		uint8_t len)
{
	uint8_t report[USB_PACKET_SIZE] = { 0 };

	report[0] = cid >> 24;
	report[1] = cid >> 16;
	report[2] = cid >> 8;
	report[3] = cid;
	report[4] = cmd;
	report[6] = len;
	if (len)
		memcpy(report + 7, data, len);
	mock_usb_host_fido_send(report);
}

static uint32_t cid_of(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

TEST(msg_and_cbor_are_invalid_commands)
{
	static const uint8_t nonce[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t apdu[] = { 0x00, 0x03, 0x00, 0x00 };
	static const uint8_t get_info[] = { 0x04 };
	uint8_t report[USB_PACKET_SIZE];
	uint32_t cid;

	ctaphid_init();
	CHECK_EQ(ctaphid_capabilities, CTAPHID_CAP_WINK | CTAPHID_CAP_NMSG);

	host_send(BROADCAST, CTAPHID_INIT, nonce, sizeof(nonce));
	ctaphid_task();
	CHECK(mock_usb_host_fido_recv(report));
	CHECK_EQ(report[4], CTAPHID_INIT);
	CHECK_EQ(report[7 + 16], CTAPHID_CAP_WINK | CTAPHID_CAP_NMSG);
	cid = cid_of(report + 7 + 8);

	host_send(cid, CTAPHID_MSG, apdu, sizeof(apdu));
	ctaphid_task();
	CHECK(mock_usb_host_fido_recv(report));
	CHECK_EQ(cid_of(report), cid);
	CHECK_EQ(report[4], CTAPHID_ERROR);
	CHECK_EQ(report[6], 1);
	CHECK_EQ(report[7], CTAP1_ERR_INVALID_COMMAND);

	host_send(cid, CTAPHID_CBOR, get_info, sizeof(get_info));
	ctaphid_task();
	CHECK(mock_usb_host_fido_recv(report));
	CHECK_EQ(report[4], CTAPHID_ERROR);
	CHECK_EQ(report[7], CTAP1_ERR_INVALID_COMMAND);

	/* PING does not need a feature */
	host_send(cid, CTAPHID_PING, nonce, sizeof(nonce));
	ctaphid_task();
	CHECK(mock_usb_host_fido_recv(report));
	CHECK_EQ(report[4], CTAPHID_PING);
	CHECK_MEM(report + 7, nonce, sizeof(nonce));
	CHECK(!mock_usb_host_fido_recv(report));
}

/* A feature that clears NMSG without a hook gets the default answer */
TEST(default_u2f_hook_through_the_transport)
{
	static const uint8_t nonce[8] = { 0 };
	static const uint8_t apdu[] = { 0x00, 0x03, 0x00, 0x00 };
	uint8_t report[USB_PACKET_SIZE];
	uint32_t cid;

	ctaphid_init();
	ctaphid_capabilities &= ~CTAPHID_CAP_NMSG;
	host_send(BROADCAST, CTAPHID_INIT, nonce, sizeof(nonce));
	ctaphid_task();
	CHECK(mock_usb_host_fido_recv(report));
	cid = cid_of(report + 7 + 8);

	host_send(cid, CTAPHID_MSG, apdu, sizeof(apdu));
	ctaphid_task();
	CHECK(mock_usb_host_fido_recv(report));
	CHECK_EQ(report[4], CTAPHID_MSG);
	CHECK_EQ(report[6], 2);
	CHECK_EQ(report[7], 0x6d);
	CHECK_EQ(report[8], 0x00);
}

TEST_MAIN()
