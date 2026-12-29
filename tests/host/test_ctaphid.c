/*
 * CTAPHID: framing in both directions, channels, errors, timeouts,
 * keep-alive and cancel. The test plays the host.
 * TEST_NO_APPS: the two hooks are fakes defined here.
 */
#include "core/time.h"
#include "core/ui.h"
#include "transport/ctaphid.h"
#include "test.h"

#define BROADCAST 0xffffffffu
#define INIT_DATA 57
#define CONT_DATA 59

#define STATUS_CANCELLED 0x2d /* CTAP2_ERR_KEEPALIVE_CANCEL */
#define STATUS_TIMEOUT 0x2f /* CTAP2_ERR_USER_ACTION_TIMEOUT */
#define STATUS_DENIED 0x27 /* CTAP2_ERR_OPERATION_DENIED */

/* The fake features */

enum cbor_mode {
	CBOR_ECHO, /* status 0 and the request */
	CBOR_BIG, /* the largest response */
	CBOR_CONFIRM, /* asks the user */
	CBOR_WORK, /* computes for 450 ms, keep-alive every 10 ms */
	CBOR_TWO_PHASES, /* processing, then user presence */
	CBOR_NOTHING, /* returns 0, which a hook must not do */
};

static enum cbor_mode cbor_mode;
static int cbor_calls, u2f_calls;
static uint16_t hook_req_len, hook_resp_max;
static uint8_t hook_req[CTAPHID_MAX_MESSAGE];
static const uint8_t *hook_req_buf; /* the request buffer of the transport */
static bool cancelled_at_start;

static void record(const uint8_t *req, uint16_t req_len, uint16_t resp_max)
{
	hook_req_len = req_len;
	hook_resp_max = resp_max;
	hook_req_buf = req;
	memcpy(hook_req, req, req_len);
	cancelled_at_start = ctaphid_cancelled();
}

uint16_t u2f_handle_apdu(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max)
{
	u2f_calls++;
	record(req, req_len, resp_max);
	/* The APDU backwards and a status word */
	for (uint16_t i = 0; i < req_len; i++)
		resp[i] = req[req_len - 1 - i];
	resp[req_len] = 0x90;
	resp[req_len + 1] = 0x00;
	return req_len + 2;
}

uint16_t ctap2_handle_cbor(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max)
{
	cbor_calls++;
	record(req, req_len, resp_max);

	switch (cbor_mode) {
	case CBOR_ECHO:
		resp[0] = 0x00;
		memcpy(resp + 1, req, req_len < resp_max ? req_len : resp_max - 1);
		return req_len < resp_max ? req_len + 1 : resp_max;
	case CBOR_BIG:
		for (uint16_t i = 0; i < resp_max; i++)
			resp[i] = (i * 7) & 0xff;
		return resp_max;
	case CBOR_CONFIRM:
		switch (ui_confirm("LOGIN?", 30000, ctaphid_keepalive_upneeded)) {
		case UI_YES:
			resp[0] = 0x00;
			break;
		case UI_NO:
			resp[0] = STATUS_DENIED;
			break;
		default:
			resp[0] = ctaphid_cancelled() ?
				STATUS_CANCELLED : STATUS_TIMEOUT;
			break;
		}
		return 1;
	case CBOR_WORK:
		for (int i = 0; i < 45; i++) {
			ctaphid_keepalive_processing();
			mock_time_advance(10);
		}
		resp[0] = 0x00;
		return 1;
	case CBOR_TWO_PHASES:
		ctaphid_keepalive(CTAPHID_STATUS_PROCESSING);
		ctaphid_keepalive(CTAPHID_STATUS_PROCESSING);
		ctaphid_keepalive(CTAPHID_STATUS_UPNEEDED);
		ctaphid_keepalive(CTAPHID_STATUS_UPNEEDED);
		resp[0] = 0x00;
		return 1;
	default:
		return 0;
	}
}

/* The host side */

struct msg {
	uint32_t cid;
	uint8_t cmd;
	uint16_t len;
	uint8_t data[CTAPHID_MAX_MESSAGE];
};

static uint8_t pattern[CTAPHID_MAX_MESSAGE + 100];

static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

static void put_cid(uint8_t *report, uint32_t cid)
{
	report[0] = cid >> 24;
	report[1] = cid >> 16;
	report[2] = cid >> 8;
	report[3] = cid;
}

/* One initialization packet: the stated length and n bytes of data */
static void host_send_init(uint32_t cid, uint8_t cmd, uint16_t bcnt,
		const uint8_t *data, size_t n)
{
	uint8_t report[USB_PACKET_SIZE] = { 0 };

	put_cid(report, cid);
	report[4] = cmd;
	report[5] = bcnt >> 8;
	report[6] = bcnt & 0xff;
	if (n)
		memcpy(report + 7, data, n);
	mock_usb_host_fido_send(report);
}

static void host_send_cont(uint32_t cid, uint8_t seq, const uint8_t *data,
		size_t n)
{
	uint8_t report[USB_PACKET_SIZE] = { 0 };

	put_cid(report, cid);
	report[4] = seq;
	if (n)
		memcpy(report + 5, data, n);
	mock_usb_host_fido_send(report);
}

/* A whole message in as many packets as it takes */
static void host_send(uint32_t cid, uint8_t cmd, const uint8_t *data,
		uint16_t len)
{
	uint16_t off = len < INIT_DATA ? len : INIT_DATA;
	uint8_t seq = 0;

	host_send_init(cid, cmd, len, data, off);
	while (off < len) {
		uint16_t n = len - off < CONT_DATA ? len - off : CONT_DATA;

		host_send_cont(cid, seq++, data + off, n);
		off += n;
	}
}

/* Puts the next message of the device together; false if there is none */
static bool host_recv(struct msg *m)
{
	uint8_t report[USB_PACKET_SIZE];
	uint16_t off, n;
	uint8_t seq = 0;

	memset(m, 0, sizeof(*m));
	if (!mock_usb_host_fido_recv(report))
		return false;
	m->cid = be32(report);
	m->cmd = report[4];
	m->len = (report[5] << 8) | report[6];
	CHECK(m->cmd & 0x80);
	CHECK(m->len <= CTAPHID_MAX_MESSAGE);
	if (!(m->cmd & 0x80) || m->len > CTAPHID_MAX_MESSAGE)
		return false;
	off = m->len < INIT_DATA ? m->len : INIT_DATA;
	memcpy(m->data, report + 7, off);
	for (int i = 7 + off; i < USB_PACKET_SIZE; i++)
		CHECK_EQ(report[i], 0);

	while (off < m->len) {
		n = m->len - off < CONT_DATA ? m->len - off : CONT_DATA;
		if (!mock_usb_host_fido_recv(report)) {
			CHECK(!"message is not complete");
			return false;
		}
		CHECK_EQ(be32(report), m->cid);
		CHECK_EQ(report[4], seq);
		seq++;
		memcpy(m->data + off, report + 5, n);
		for (int i = 5 + n; i < USB_PACKET_SIZE; i++)
			CHECK_EQ(report[i], 0);
		off += n;
	}
	return true;
}

static bool host_idle(void)
{
	uint8_t report[USB_PACKET_SIZE];

	return !mock_usb_host_fido_recv(report);
}

#define EXPECT_ERROR(channel, code) \
	do { \
		struct msg err_m; \
		CHECK(host_recv(&err_m)); \
		CHECK_EQ(err_m.cid, (channel)); \
		CHECK_EQ(err_m.cmd, CTAPHID_ERROR); \
		CHECK_EQ(err_m.len, 1); \
		CHECK_EQ(err_m.data[0], (code)); \
	} while (0)

#define EXPECT_KEEPALIVE(channel, status) \
	do { \
		struct msg ka_m; \
		CHECK(host_recv(&ka_m)); \
		CHECK_EQ(ka_m.cid, (channel)); \
		CHECK_EQ(ka_m.cmd, CTAPHID_KEEPALIVE); \
		CHECK_EQ(ka_m.len, 1); \
		CHECK_EQ(ka_m.data[0], (status)); \
	} while (0)

static void setup(void)
{
	for (size_t i = 0; i < sizeof(pattern); i++)
		pattern[i] = (i * 13 + 5) & 0xff;
	cbor_mode = CBOR_ECHO;
	cbor_calls = u2f_calls = 0;
	hook_req_len = hook_resp_max = 0;
	ctaphid_init();
}

/* Allocates a channel the way a host does */
static uint32_t open_channel(void)
{
	static const uint8_t nonce[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	struct msg m;

	host_send(BROADCAST, CTAPHID_INIT, nonce, sizeof(nonce));
	ctaphid_task();
	if (!host_recv(&m) || m.cmd != CTAPHID_INIT || m.len != 17) {
		CHECK(!"no answer to INIT");
		return 0;
	}
	return be32(m.data + 8);
}

/* Channels */

TEST(init_allocates_a_channel)
{
	static const uint8_t nonce[8] = { 0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4 };
	struct msg m;
	uint32_t first;

	setup();
	CHECK_EQ(ctaphid_capabilities, CTAPHID_CAP_WINK | CTAPHID_CAP_CBOR);

	host_send(BROADCAST, CTAPHID_INIT, nonce, sizeof(nonce));
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, BROADCAST);
	CHECK_EQ(m.cmd, CTAPHID_INIT);
	CHECK_EQ(m.len, 17);
	CHECK_MEM(m.data, nonce, 8);
	first = be32(m.data + 8);
	CHECK(first != 0 && first != BROADCAST);
	CHECK_EQ(m.data[12], 2);
	CHECK_EQ(m.data[13], CTAPHID_DEVICE_VERSION_MAJOR);
	CHECK_EQ(m.data[14], CTAPHID_DEVICE_VERSION_MINOR);
	CHECK_EQ(m.data[15], CTAPHID_DEVICE_VERSION_BUILD);
	CHECK_EQ(m.data[16], ctaphid_capabilities);
	CHECK(host_idle());

	/* Every INIT on the broadcast channel gives another channel */
	for (int i = 0; i < 20; i++) {
		uint32_t cid = open_channel();

		CHECK(cid != 0 && cid != BROADCAST && cid != first);
	}
}

TEST(capabilities_can_be_changed_by_a_feature)
{
	static const uint8_t nonce[8] = { 0 };
	struct msg m;

	setup();
	ctaphid_capabilities = CTAPHID_CAP_CBOR | CTAPHID_CAP_NMSG;
	host_send(BROADCAST, CTAPHID_INIT, nonce, sizeof(nonce));
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.data[16], CTAPHID_CAP_CBOR | CTAPHID_CAP_NMSG);
}

TEST(init_on_a_channel_keeps_the_channel)
{
	static const uint8_t nonce[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	host_send(cid, CTAPHID_INIT, nonce, sizeof(nonce));
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, cid);
	CHECK_EQ(m.cmd, CTAPHID_INIT);
	CHECK_MEM(m.data, nonce, 8);
	CHECK_EQ(be32(m.data + 8), cid);
	CHECK(host_idle());
}

TEST(init_gives_up_the_request_being_received)
{
	static const uint8_t nonce[8] = { 0 };
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	/* The first packet of a request of three */
	host_send_init(cid, CTAPHID_CBOR, 150, pattern, INIT_DATA);
	ctaphid_task();
	CHECK(host_idle());

	host_send(cid, CTAPHID_INIT, nonce, sizeof(nonce));
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, cid);
	CHECK_EQ(m.cmd, CTAPHID_INIT);

	/* What is left of the old request is ignored */
	host_send_cont(cid, 0, pattern, CONT_DATA);
	host_send_cont(cid, 1, pattern, CONT_DATA);
	ctaphid_task();
	CHECK(host_idle());
	CHECK_EQ(cbor_calls, 0);

	/* No timeout is left running */
	mock_time_advance(2 * CTAPHID_TRANSACTION_TIMEOUT_MS);
	ctaphid_task();
	CHECK(host_idle());

	/* And the channel works */
	host_send(cid, CTAPHID_PING, pattern, 10);
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cmd, CTAPHID_PING);
}

TEST(init_from_another_channel_leaves_the_request_alone)
{
	static const uint8_t nonce[8] = { 0 };
	struct msg m;
	uint32_t a, b;

	setup();
	a = open_channel();
	b = open_channel();
	host_send_init(a, CTAPHID_PING, 100, pattern, INIT_DATA);
	host_send(BROADCAST, CTAPHID_INIT, nonce, sizeof(nonce));
	host_send(b, CTAPHID_INIT, nonce, sizeof(nonce));
	host_send_cont(a, 0, pattern + INIT_DATA, 100 - INIT_DATA);
	ctaphid_task();

	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, BROADCAST);
	CHECK_EQ(m.cmd, CTAPHID_INIT);
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, b);
	CHECK_EQ(m.cmd, CTAPHID_INIT);
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, a);
	CHECK_EQ(m.cmd, CTAPHID_PING);
	CHECK_EQ(m.len, 100);
	CHECK_MEM(m.data, pattern, 100);
	CHECK(host_idle());
}

TEST(init_errors)
{
	static const uint8_t nonce[8] = { 0 };
	uint32_t cid;

	setup();
	cid = open_channel();

	host_send(cid, CTAPHID_INIT, nonce, 7);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_LENGTH);

	host_send(BROADCAST, CTAPHID_INIT, pattern, 9);
	ctaphid_task();
	EXPECT_ERROR(BROADCAST, CTAP1_ERR_INVALID_LENGTH);

	/* Channel 0 is reserved, cid + 1 has not been given out */
	host_send(0, CTAPHID_INIT, nonce, sizeof(nonce));
	ctaphid_task();
	EXPECT_ERROR(0, CTAP1_ERR_INVALID_CHANNEL);

	host_send(cid + 1, CTAPHID_INIT, nonce, sizeof(nonce));
	ctaphid_task();
	EXPECT_ERROR(cid + 1, CTAP1_ERR_INVALID_CHANNEL);
	CHECK(host_idle());
}

TEST(invalid_channel)
{
	uint32_t cid;

	setup();
	cid = open_channel();

	host_send(0, CTAPHID_PING, pattern, 4);
	ctaphid_task();
	EXPECT_ERROR(0, CTAP1_ERR_INVALID_CHANNEL);

	/* Only INIT may use the broadcast channel */
	host_send(BROADCAST, CTAPHID_PING, pattern, 4);
	ctaphid_task();
	EXPECT_ERROR(BROADCAST, CTAP1_ERR_INVALID_CHANNEL);

	host_send(cid + 1, CTAPHID_CBOR, pattern, 4);
	ctaphid_task();
	EXPECT_ERROR(cid + 1, CTAP1_ERR_INVALID_CHANNEL);

	host_send(0x12345678, CTAPHID_MSG, pattern, 4);
	ctaphid_task();
	EXPECT_ERROR(0x12345678, CTAP1_ERR_INVALID_CHANNEL);
	CHECK(host_idle());
	CHECK_EQ(cbor_calls + u2f_calls, 0);
}

/* Framing */

TEST(ping_echoes_every_length)
{
	/* Around the packet boundaries: 57, 57 + 59, 57 + 2 * 59 */
	static const uint16_t lengths[] = {
		0, 1, 56, 57, 58, 115, 116, 117, 174, 175, 176, 1000,
		CTAPHID_MAX_MESSAGE - 1, CTAPHID_MAX_MESSAGE,
	};
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
		host_send(cid, CTAPHID_PING, pattern + i, lengths[i]);
		ctaphid_task();
		CHECK(host_recv(&m));
		CHECK_EQ(m.cid, cid);
		CHECK_EQ(m.cmd, CTAPHID_PING);
		CHECK_EQ(m.len, lengths[i]);
		CHECK_MEM(m.data, pattern + i, lengths[i]);
		CHECK(host_idle());
	}
}

TEST(packets_may_come_one_per_pass)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	host_send_init(cid, CTAPHID_PING, 150, pattern, INIT_DATA);
	ctaphid_task();
	mock_time_advance(100);
	ctaphid_task();
	host_send_cont(cid, 0, pattern + INIT_DATA, CONT_DATA);
	ctaphid_task();
	/* The timeout counts from the last packet */
	mock_time_advance(CTAPHID_TRANSACTION_TIMEOUT_MS - 1);
	ctaphid_task();
	CHECK(host_idle());
	host_send_cont(cid, 1, pattern + INIT_DATA + CONT_DATA,
			150 - INIT_DATA - CONT_DATA);
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.len, 150);
	CHECK_MEM(m.data, pattern, 150);
}

TEST(msg_goes_to_the_u2f_hook)
{
	static const uint8_t apdu[] = { 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00 };
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	host_send(cid, CTAPHID_MSG, apdu, sizeof(apdu));
	ctaphid_task();
	CHECK_EQ(u2f_calls, 1);
	CHECK_EQ(cbor_calls, 0);
	CHECK_EQ(hook_req_len, sizeof(apdu));
	CHECK_EQ(hook_resp_max, CTAPHID_MAX_MESSAGE);
	CHECK_MEM(hook_req, apdu, sizeof(apdu));
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, cid);
	CHECK_EQ(m.cmd, CTAPHID_MSG);
	CHECK_EQ(m.len, sizeof(apdu) + 2);
	CHECK_EQ(m.data[0], 0x00);
	CHECK_EQ(m.data[5], 0x03);
	CHECK_EQ(m.data[7], 0x90);
	CHECK_EQ(m.data[8], 0x00);
	CHECK(host_idle());

	/* A long one: 7 header bytes, 64 bytes of data, Le */
	host_send(cid, CTAPHID_MSG, pattern, 73);
	ctaphid_task();
	CHECK_EQ(u2f_calls, 2);
	CHECK_EQ(hook_req_len, 73);
	CHECK_MEM(hook_req, pattern, 73);
	CHECK(host_recv(&m));
	CHECK_EQ(m.len, 75);
	CHECK_EQ(m.data[0], pattern[72]);
}

TEST(cbor_goes_to_the_ctap2_hook)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	host_send(cid, CTAPHID_CBOR, pattern, 300);
	ctaphid_task();
	CHECK_EQ(cbor_calls, 1);
	CHECK_EQ(u2f_calls, 0);
	CHECK_EQ(hook_req_len, 300);
	CHECK_EQ(hook_resp_max, CTAPHID_MAX_MESSAGE);
	CHECK_MEM(hook_req, pattern, 300);
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, cid);
	CHECK_EQ(m.cmd, CTAPHID_CBOR);
	CHECK_EQ(m.len, 301);
	CHECK_EQ(m.data[0], 0x00);
	CHECK_MEM(m.data + 1, pattern, 300);
	CHECK(host_idle());
}

TEST(request_is_wiped_after_the_hook_returned)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	/* The hooks see the request, and afterwards it is gone */
	host_send(cid, CTAPHID_CBOR, pattern, CTAPHID_MAX_MESSAGE);
	ctaphid_task();
	CHECK_EQ(cbor_calls, 1);
	CHECK_MEM(hook_req, pattern, CTAPHID_MAX_MESSAGE);
	for (int i = 0; i < CTAPHID_MAX_MESSAGE; i++)
		CHECK_EQ(hook_req_buf[i], 0);
	/* The answer was built from it before */
	CHECK(host_recv(&m));
	CHECK_EQ(m.len, CTAPHID_MAX_MESSAGE);
	CHECK_MEM(m.data + 1, pattern, CTAPHID_MAX_MESSAGE - 1);

	host_send(cid, CTAPHID_MSG, pattern, 73);
	ctaphid_task();
	CHECK_EQ(u2f_calls, 1);
	CHECK_MEM(hook_req, pattern, 73);
	for (int i = 0; i < 73; i++)
		CHECK_EQ(hook_req_buf[i], 0);
	CHECK(host_recv(&m));
	CHECK_EQ(m.len, 75);

	/* Also when the user did not answer */
	cbor_mode = CBOR_CONFIRM;
	host_send(cid, CTAPHID_CBOR, pattern, 100);
	ctaphid_task();
	CHECK_EQ(cbor_calls, 2);
	for (int i = 0; i < 100; i++)
		CHECK_EQ(hook_req_buf[i], 0);
}

TEST(largest_request_and_response)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	cbor_mode = CBOR_BIG;
	host_send(cid, CTAPHID_CBOR, pattern, CTAPHID_MAX_MESSAGE);
	ctaphid_task();
	CHECK_EQ(hook_req_len, CTAPHID_MAX_MESSAGE);
	CHECK_MEM(hook_req, pattern, CTAPHID_MAX_MESSAGE);
	CHECK(host_recv(&m));
	CHECK_EQ(m.cmd, CTAPHID_CBOR);
	CHECK_EQ(m.len, CTAPHID_MAX_MESSAGE);
	for (int i = 0; i < CTAPHID_MAX_MESSAGE; i++) {
		if (m.data[i] != ((i * 7) & 0xff)) {
			CHECK(!"response data is wrong");
			break;
		}
	}
	CHECK(host_idle());
}

/* Errors */

TEST(invalid_command)
{
	uint32_t cid;

	setup();
	cid = open_channel();

	host_send(cid, CTAPHID_LOCK, pattern, 1);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_COMMAND);

	host_send(cid, 0x80 | 0x40, pattern, 1);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_COMMAND);

	/* Messages only the device sends */
	host_send(cid, CTAPHID_KEEPALIVE, pattern, 1);
	host_send(cid, CTAPHID_ERROR, pattern, 1);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_COMMAND);
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_COMMAND);

	/* Refused at the first packet; the rest is ignored */
	host_send(cid, 0xc1, pattern, 200);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_COMMAND);
	CHECK(host_idle());
}

TEST(invalid_length)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();

	host_send(cid, CTAPHID_PING, pattern, CTAPHID_MAX_MESSAGE + 1);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_LENGTH);
	CHECK(host_idle());

	/* The largest length the protocol knows */
	host_send_init(cid, CTAPHID_CBOR, 7609, pattern, INIT_DATA);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_LENGTH);

	/* CBOR without a command byte */
	host_send(cid, CTAPHID_CBOR, NULL, 0);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_LENGTH);
	CHECK_EQ(cbor_calls, 0);

	/* The channel still works */
	host_send(cid, CTAPHID_PING, pattern, 3);
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cmd, CTAPHID_PING);
}

TEST(invalid_sequence)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();

	/* Packet 1 instead of packet 0 */
	host_send_init(cid, CTAPHID_PING, 200, pattern, INIT_DATA);
	host_send_cont(cid, 1, pattern, CONT_DATA);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_SEQ);
	/* The request is over: its other packets are ignored */
	host_send_cont(cid, 0, pattern, CONT_DATA);
	host_send_cont(cid, 2, pattern, CONT_DATA);
	ctaphid_task();
	mock_time_advance(2 * CTAPHID_TRANSACTION_TIMEOUT_MS);
	ctaphid_task();
	CHECK(host_idle());

	/* A packet sent twice */
	host_send_init(cid, CTAPHID_PING, 200, pattern, INIT_DATA);
	host_send_cont(cid, 0, pattern, CONT_DATA);
	host_send_cont(cid, 0, pattern, CONT_DATA);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_SEQ);

	/* A new request where a continuation is due */
	host_send_init(cid, CTAPHID_PING, 200, pattern, INIT_DATA);
	host_send(cid, CTAPHID_PING, pattern, 5);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_INVALID_SEQ);
	CHECK(host_idle());

	host_send(cid, CTAPHID_PING, pattern, 5);
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cmd, CTAPHID_PING);
	CHECK_EQ(m.len, 5);
}

TEST(stray_continuation_packets_are_ignored)
{
	struct msg m;
	uint32_t a, b;

	setup();
	a = open_channel();
	b = open_channel();

	host_send_cont(a, 0, pattern, CONT_DATA);
	host_send_cont(0, 0, pattern, CONT_DATA);
	host_send_cont(BROADCAST, 5, pattern, CONT_DATA);
	ctaphid_task();
	CHECK(host_idle());

	/* From another channel in the middle of a request */
	host_send_init(a, CTAPHID_PING, 100, pattern, INIT_DATA);
	host_send_cont(b, 0, pattern + 200, CONT_DATA);
	host_send_cont(a, 0, pattern + INIT_DATA, 100 - INIT_DATA);
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, a);
	CHECK_EQ(m.len, 100);
	CHECK_MEM(m.data, pattern, 100);
	CHECK(host_idle());
}

TEST(transaction_timeout)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();

	host_send_init(cid, CTAPHID_CBOR, 100, pattern, INIT_DATA);
	ctaphid_task();
	mock_time_advance(CTAPHID_TRANSACTION_TIMEOUT_MS - 1);
	ctaphid_task();
	CHECK(host_idle());
	mock_time_advance(1);
	ctaphid_task();
	EXPECT_ERROR(cid, CTAP1_ERR_TIMEOUT);

	/* Once only, and the late packet is ignored */
	mock_time_advance(CTAPHID_TRANSACTION_TIMEOUT_MS);
	ctaphid_task();
	host_send_cont(cid, 0, pattern, CONT_DATA);
	ctaphid_task();
	CHECK(host_idle());
	CHECK_EQ(cbor_calls, 0);

	host_send(cid, CTAPHID_PING, pattern, 3);
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cmd, CTAPHID_PING);
}

TEST(busy_while_a_request_is_received)
{
	struct msg m;
	uint32_t a, b;

	setup();
	a = open_channel();
	b = open_channel();

	host_send_init(a, CTAPHID_PING, 100, pattern, INIT_DATA);
	host_send(b, CTAPHID_PING, pattern, 5);
	host_send(b, CTAPHID_CANCEL, NULL, 0);
	ctaphid_task();
	EXPECT_ERROR(b, CTAP1_ERR_CHANNEL_BUSY);
	EXPECT_ERROR(b, CTAP1_ERR_CHANNEL_BUSY);
	CHECK(host_idle());

	/* The request of the first channel is not disturbed */
	host_send_cont(a, 0, pattern + INIT_DATA, 100 - INIT_DATA);
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, a);
	CHECK_EQ(m.len, 100);

	/* Afterwards the other channel gets its turn */
	host_send(b, CTAPHID_PING, pattern, 5);
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, b);
	CHECK_EQ(m.cmd, CTAPHID_PING);
}

TEST(hook_that_returns_nothing)
{
	uint32_t cid;

	setup();
	cid = open_channel();
	cbor_mode = CBOR_NOTHING;
	host_send(cid, CTAPHID_CBOR, pattern, 2);
	ctaphid_task();
	CHECK_EQ(cbor_calls, 1);
	EXPECT_ERROR(cid, CTAP1_ERR_OTHER);
	CHECK(host_idle());
}

/* Keep-alive and cancel */

TEST(keepalive_every_100_ms)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	cbor_mode = CBOR_WORK;
	host_send(cid, CTAPHID_CBOR, pattern, 1);
	ctaphid_task();

	/* At 0, 100, 200, 300 and 400 ms of the 450 ms */
	for (int i = 0; i < 5; i++)
		EXPECT_KEEPALIVE(cid, CTAPHID_STATUS_PROCESSING);
	CHECK(host_recv(&m));
	CHECK_EQ(m.cmd, CTAPHID_CBOR);
	CHECK_EQ(m.len, 1);
	CHECK(host_idle());
}

TEST(keepalive_at_once_when_the_status_changes)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	cbor_mode = CBOR_TWO_PHASES;
	host_send(cid, CTAPHID_CBOR, pattern, 1);
	ctaphid_task();
	EXPECT_KEEPALIVE(cid, CTAPHID_STATUS_PROCESSING);
	EXPECT_KEEPALIVE(cid, CTAPHID_STATUS_UPNEEDED);
	CHECK(host_recv(&m));
	CHECK_EQ(m.cmd, CTAPHID_CBOR);
	CHECK(host_idle());
}

TEST(keepalive_outside_a_request_does_nothing)
{
	uint8_t report[USB_PACKET_SIZE] = { 0 };
	uint32_t cid;

	setup();
	cid = open_channel();
	ctaphid_keepalive_upneeded();
	ctaphid_keepalive_processing();
	ctaphid_keepalive(CTAPHID_STATUS_PROCESSING);
	CHECK(host_idle());

	/* And leaves the reports of the host alone */
	host_send(cid, CTAPHID_PING, pattern, 3);
	ctaphid_keepalive_upneeded();
	CHECK(usb_fido_read(report));
	CHECK(!ctaphid_cancelled());
}

TEST(keepalive_waits_while_the_host_does_not_fetch)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	cbor_mode = CBOR_WORK;
	host_send(cid, CTAPHID_CBOR, pattern, 1);
	/* One report gets out, then the host stops polling */
	mock_usb_set_tx_busy_after(1);
	ctaphid_task();
	mock_usb_set_tx_busy(false);
	EXPECT_KEEPALIVE(cid, CTAPHID_STATUS_PROCESSING);
	/* The answer was given up after the send timeout */
	CHECK(!host_recv(&m));
	CHECK(millis() >= 450 + CTAPHID_SEND_TIMEOUT_MS);
	CHECK(millis() < 450 + 2 * CTAPHID_SEND_TIMEOUT_MS);
}

TEST(user_confirms)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	cbor_mode = CBOR_CONFIRM;
	mock_ui_push_answer(UI_YES);
	host_send(cid, CTAPHID_CBOR, pattern, 1);
	ctaphid_task();
	CHECK_EQ(mock_ui_confirm_count(), 1);
	EXPECT_KEEPALIVE(cid, CTAPHID_STATUS_UPNEEDED);
	CHECK(host_recv(&m));
	CHECK_EQ(m.cmd, CTAPHID_CBOR);
	CHECK_EQ(m.data[0], 0x00);
	CHECK(!ctaphid_cancelled());

	/* Without an answer it is a timeout, not a cancel */
	host_send(cid, CTAPHID_CBOR, pattern, 1);
	ctaphid_task();
	EXPECT_KEEPALIVE(cid, CTAPHID_STATUS_UPNEEDED);
	CHECK(host_recv(&m));
	CHECK_EQ(m.data[0], STATUS_TIMEOUT);
	CHECK(!ctaphid_cancelled());
}

TEST(cancel_ends_the_confirmation)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	cbor_mode = CBOR_CONFIRM;
	/* The user would say yes, but the host is faster */
	mock_ui_push_answer(UI_YES);
	host_send(cid, CTAPHID_CBOR, pattern, 1);
	host_send(cid, CTAPHID_CANCEL, NULL, 0);
	ctaphid_task();

	CHECK_EQ(cbor_calls, 1);
	EXPECT_KEEPALIVE(cid, CTAPHID_STATUS_UPNEEDED);
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, cid);
	CHECK_EQ(m.cmd, CTAPHID_CBOR);
	CHECK_EQ(m.len, 1);
	CHECK_EQ(m.data[0], STATUS_CANCELLED);
	CHECK(host_idle());
	/* No time was spent waiting */
	CHECK_EQ(millis(), 0);

	/* Stays set until the next request starts */
	CHECK(ctaphid_cancelled());
	mock_ui_push_answer(UI_NO);
	host_send(cid, CTAPHID_CBOR, pattern, 1);
	ctaphid_task();
	CHECK(!cancelled_at_start);
	CHECK(!ctaphid_cancelled());
	EXPECT_KEEPALIVE(cid, CTAPHID_STATUS_UPNEEDED);
	CHECK(host_recv(&m));
	CHECK_EQ(m.data[0], STATUS_DENIED);
}

TEST(cancel_without_a_request_is_ignored)
{
	uint32_t cid;

	setup();
	cid = open_channel();
	host_send(cid, CTAPHID_CANCEL, NULL, 0);
	ctaphid_task();
	CHECK(host_idle());
	CHECK(!ctaphid_cancelled());
}

TEST(other_channels_are_busy_while_a_hook_runs)
{
	static const uint8_t nonce[8] = { 4, 4, 4, 4, 4, 4, 4, 4 };
	struct msg m;
	uint32_t a, b;

	setup();
	a = open_channel();
	b = open_channel();
	cbor_mode = CBOR_CONFIRM;
	mock_ui_push_answer(UI_YES);
	host_send(a, CTAPHID_CBOR, pattern, 1);
	/* All of this arrives while the user is asked */
	host_send(b, CTAPHID_PING, pattern, 100);
	host_send(b, CTAPHID_CANCEL, NULL, 0);
	host_send(BROADCAST, CTAPHID_INIT, nonce, sizeof(nonce));
	host_send(a, CTAPHID_PING, pattern, 1);
	host_send(0, CTAPHID_PING, pattern, 1);
	ctaphid_task();

	CHECK_EQ(cbor_calls, 1);
	/* The second packet of the PING is ignored */
	EXPECT_ERROR(b, CTAP1_ERR_CHANNEL_BUSY);
	/* A CANCEL from another channel cancels nothing */
	EXPECT_ERROR(b, CTAP1_ERR_CHANNEL_BUSY);
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, BROADCAST);
	CHECK_EQ(m.cmd, CTAPHID_INIT);
	CHECK_MEM(m.data, nonce, 8);
	CHECK(be32(m.data + 8) != a && be32(m.data + 8) != b);
	EXPECT_ERROR(a, CTAP1_ERR_CHANNEL_BUSY);
	EXPECT_ERROR(0, CTAP1_ERR_INVALID_CHANNEL);
	EXPECT_KEEPALIVE(a, CTAPHID_STATUS_UPNEEDED);
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, a);
	CHECK_EQ(m.cmd, CTAPHID_CBOR);
	CHECK_EQ(m.data[0], 0x00);
	CHECK(host_idle());
	CHECK(!ctaphid_cancelled());
}

TEST(init_on_the_channel_of_a_running_request)
{
	static const uint8_t nonce[8] = { 7, 7, 7, 7, 7, 7, 7, 7 };
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	cbor_mode = CBOR_CONFIRM;
	mock_ui_push_answer(UI_YES);
	host_send(cid, CTAPHID_CBOR, pattern, 1);
	host_send(cid, CTAPHID_INIT, nonce, sizeof(nonce));
	ctaphid_task();

	/* The confirmation ends and INIT is answered, not the request */
	CHECK_EQ(cbor_calls, 1);
	CHECK(ctaphid_cancelled());
	EXPECT_KEEPALIVE(cid, CTAPHID_STATUS_UPNEEDED);
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, cid);
	CHECK_EQ(m.cmd, CTAPHID_INIT);
	CHECK_EQ(m.len, 17);
	CHECK_MEM(m.data, nonce, 8);
	CHECK_EQ(be32(m.data + 8), cid);
	CHECK(host_idle());
}

/* The rest */

TEST(wink_shows_on_the_idle_screen)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	ui_idle();
	host_send(cid, CTAPHID_WINK, NULL, 0);
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cid, cid);
	CHECK_EQ(m.cmd, CTAPHID_WINK);
	CHECK_EQ(m.len, 0);
	CHECK_STR(mock_ui_text(), "WINK");
	CHECK(!ui_is_idle());

	mock_time_advance(CTAPHID_WINK_MS - 1);
	ctaphid_task();
	CHECK(!ui_is_idle());
	mock_time_advance(1);
	ctaphid_task();
	CHECK(ui_is_idle());
	CHECK(host_idle());
}

TEST(wink_leaves_other_texts_alone)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	ui_show("BUSY");
	host_send(cid, CTAPHID_WINK, NULL, 0);
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.cmd, CTAPHID_WINK);
	CHECK_STR(mock_ui_text(), "BUSY");
	mock_time_advance(2 * CTAPHID_WINK_MS);
	ctaphid_task();
	CHECK_STR(mock_ui_text(), "BUSY");
}

TEST(answer_is_given_up_when_the_host_does_not_fetch)
{
	struct msg m;
	uint32_t cid;

	setup();
	cid = open_channel();
	host_send(cid, CTAPHID_PING, pattern, 500);
	mock_usb_set_tx_busy(true);
	ctaphid_task();
	CHECK(millis() >= CTAPHID_SEND_TIMEOUT_MS);
	CHECK(millis() < 2 * CTAPHID_SEND_TIMEOUT_MS);
	mock_usb_set_tx_busy(false);
	CHECK(host_idle());

	/* Nothing is left over for the next request */
	host_send(cid, CTAPHID_PING, pattern, 5);
	ctaphid_task();
	CHECK(host_recv(&m));
	CHECK_EQ(m.len, 5);
	CHECK(host_idle());
}

TEST(nothing_is_sent_while_not_configured)
{
	uint32_t cid;
	uint32_t before;

	setup();
	cid = open_channel();
	mock_usb_set_configured(false);
	before = millis();
	host_send(cid, CTAPHID_PING, pattern, 500);
	ctaphid_task();
	/* Without waiting for the timeout */
	CHECK_EQ(millis(), before);
	mock_usb_set_configured(true);
	CHECK(host_idle());
}

TEST(init_starts_over)
{
	uint32_t cid, again;

	setup();
	cid = open_channel();
	open_channel();
	host_send_init(cid, CTAPHID_PING, 100, pattern, INIT_DATA);
	ctaphid_task();

	ctaphid_init();
	again = open_channel();
	CHECK_EQ(again, cid);
	/* The half request is forgotten */
	mock_time_advance(2 * CTAPHID_TRANSACTION_TIMEOUT_MS);
	ctaphid_task();
	CHECK(host_idle());
	/* And so is the second channel */
	host_send(again + 1, CTAPHID_PING, pattern, 1);
	ctaphid_task();
	EXPECT_ERROR(again + 1, CTAP1_ERR_INVALID_CHANNEL);
}

TEST_MAIN()
