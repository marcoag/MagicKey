/*
 * CCID messages and the ISO 7816-4 dispatcher. The test plays the host.
 * TEST_NO_APPS: the three applets are fakes defined here.
 */
#include "core/time.h"
#include "core/ui.h"
#include "transport/ccid.h"
#include "test.h"

#define HEADER 10

#define ICC_POWER_ON 0x62
#define ICC_POWER_OFF 0x63
#define GET_SLOT_STATUS 0x65
#define XFR_BLOCK 0x6f
#define GET_PARAMETERS 0x6c
#define RESET_PARAMETERS 0x6d
#define SET_PARAMETERS 0x61
#define ABORT 0x72

#define DATA_BLOCK 0x80
#define SLOT_STATUS 0x81
#define PARAMETERS 0x82

/* The fake applets */

enum mode {
	MODE_PLAIN, /* answers with reply_len bytes and reply_sw */
	MODE_CONFIRM, /* asks the user first */
	MODE_ABORTED, /* the same, and the host aborts meanwhile */
	MODE_WORK, /* computes for 2.5 s, keep-alive every 100 ms */
	MODE_EXTEND, /* asks for extend_mult waiting times at once */
	MODE_EXTEND_MIXED, /* keep-alive and ccid_extend() in turn */
	MODE_EXTEND_BUSY, /* ccid_extend() while the host does not fetch */
	MODE_TOO_MUCH, /* claims more response data than fits */
};

struct fake {
	int selects, deselects, calls;
	apdu_t cmd;
	uint8_t data[CCID_DATA_MAX];
	uint16_t resp_max;
	const uint8_t *resp; /* the response buffer of the dispatcher */
};

static struct fake oath, openpgp, piv;
static enum mode mode;
static uint16_t reply_len;
static uint16_t reply_sw;
static ui_answer_t confirm_answer;
static uint8_t extend_mult;
static uint8_t pattern[CCID_DATA_MAX + 64];

static uint8_t reply_byte(uint32_t i)
{
	return (i * 31 + 7) & 0xff;
}

static uint16_t fake_process(struct fake *f, const apdu_t *cmd, uint8_t *resp,
		uint16_t resp_max, uint16_t *resp_len)
{
	f->calls++;
	f->cmd = *cmd;
	f->resp_max = resp_max;
	f->resp = resp;
	if (cmd->lc <= sizeof(f->data))
		memcpy(f->data, cmd->data, cmd->lc);

	switch (mode) {
	case MODE_ABORTED:
		mock_usb_host_ccid_abort(0, 0x44);
		/* fall through */
	case MODE_CONFIRM:
		confirm_answer = ui_confirm("SIGN?", 30000, ccid_keepalive);
		break;
	case MODE_WORK:
		for (int i = 0; i < 25; i++) {
			mock_time_advance(100);
			ccid_keepalive();
		}
		break;
	case MODE_EXTEND:
		ccid_extend(extend_mult);
		break;
	case MODE_EXTEND_MIXED:
		mock_time_advance(1000);
		ccid_keepalive(); /* due: sent */
		mock_time_advance(10);
		ccid_extend(3); /* sent although not due */
		mock_time_advance(990);
		ccid_keepalive(); /* not due: the second started anew */
		mock_time_advance(10);
		ccid_keepalive(); /* due */
		break;
	case MODE_EXTEND_BUSY:
		mock_usb_set_tx_busy(true);
		ccid_extend(2);
		mock_usb_set_tx_busy(false);
		break;
	case MODE_TOO_MUCH:
		*resp_len = resp_max + 1;
		return SW_OK;
	default:
		break;
	}
	for (uint16_t i = 0; i < reply_len; i++)
		resp[i] = reply_byte(i);
	*resp_len = reply_len;
	return reply_sw;
}

#define FAKE_APPLET(name, ...) \
	static void name##_select(void) \
	{ \
		name.selects++; \
	} \
	static void name##_deselect(void) \
	{ \
		name.deselects++; \
	} \
	static uint16_t name##_process(const apdu_t *cmd, uint8_t *resp, \
			uint16_t resp_max, uint16_t *resp_len) \
	{ \
		return fake_process(&name, cmd, resp, resp_max, resp_len); \
	} \
	static const uint8_t name##_aid[] = { __VA_ARGS__ }; \
	const applet_t applet_##name = { \
		.aid = name##_aid, \
		.aid_len = sizeof(name##_aid), \
		.select = name##_select, \
		.deselect = name##_deselect, \
		.process = name##_process, \
	}

FAKE_APPLET(oath, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01);
/* Registers the leading part of its AID */
FAKE_APPLET(openpgp, 0xd2, 0x76, 0x00, 0x01, 0x24, 0x01);
/* Registers its full AID; hosts select it by the first 9 or 5 bytes */
FAKE_APPLET(piv, 0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
		0x01, 0x00);

/* The host side */

struct answer {
	uint8_t type, slot, seq, status, error, param;
	int len; /* of data */
	int packets;
	uint8_t data[CCID_RESP_MAX + 2 + 64];
};

static uint8_t seq_no;

/* Sends the bytes as one transfer of 64-byte packets */
static void host_send_raw(const uint8_t *msg, size_t len, bool zlp)
{
	size_t off = 0;

	while (len - off >= USB_PACKET_SIZE) {
		mock_usb_host_ccid_send(msg + off, USB_PACKET_SIZE);
		off += USB_PACKET_SIZE;
	}
	if (len - off)
		mock_usb_host_ccid_send(msg + off, len - off);
	else if (zlp)
		mock_usb_host_ccid_send(NULL, 0);
}

static uint8_t host_send_zlp(uint8_t type, uint8_t p7, uint8_t p8, uint8_t p9,
		const uint8_t *data, size_t len, bool zlp)
{
	static uint8_t msg[HEADER + 4096];

	memset(msg, 0, HEADER);
	msg[0] = type;
	msg[1] = len & 0xff;
	msg[2] = (len >> 8) & 0xff;
	msg[3] = (len >> 16) & 0xff;
	msg[6] = ++seq_no;
	msg[7] = p7;
	msg[8] = p8;
	msg[9] = p9;
	if (len)
		memcpy(msg + HEADER, data, len);
	host_send_raw(msg, HEADER + len, zlp);
	return seq_no;
}

static uint8_t host_send(uint8_t type, const uint8_t *data, size_t len)
{
	return host_send_zlp(type, 0, 0, 0, data, len, false);
}

/* Puts the next message of the device together; false if there is none */
static bool host_recv(struct answer *a)
{
	static uint8_t msg[sizeof(a->data) + HEADER + 64];
	uint8_t packet[USB_PACKET_SIZE];
	size_t total = 0;
	int n;

	memset(a, 0, sizeof(*a));
	do {
		n = mock_usb_host_ccid_recv(packet);
		if (n < 0) {
			CHECK(total == 0);
			return false;
		}
		if (total + n > sizeof(msg)) {
			CHECK(!"message too long");
			return false;
		}
		memcpy(msg + total, packet, n);
		total += n;
		a->packets++;
	} while (n == USB_PACKET_SIZE);

	CHECK(total >= HEADER);
	if (total < HEADER)
		return false;
	a->type = msg[0];
	a->len = msg[1] | (msg[2] << 8) | (msg[3] << 16) | (msg[4] << 24);
	a->slot = msg[5];
	a->seq = msg[6];
	a->status = msg[7];
	a->error = msg[8];
	a->param = msg[9];
	CHECK_EQ(a->len, total - HEADER);
	if (a->len != (int)(total - HEADER))
		return false;
	memcpy(a->data, msg + HEADER, a->len);
	return true;
}

static bool host_idle(void)
{
	uint8_t packet[USB_PACKET_SIZE];

	return mock_usb_host_ccid_recv(packet) < 0;
}

/* Sends a message and returns the answer after checking its frame */
static bool exchange(uint8_t type, const uint8_t *data, size_t len,
		uint8_t answer_type, struct answer *a)
{
	uint8_t seq = host_send(type, data, len);

	ccid_task();
	if (!host_recv(a)) {
		CHECK(!"no answer");
		return false;
	}
	CHECK_EQ(a->type, answer_type);
	CHECK_EQ(a->slot, 0);
	CHECK_EQ(a->seq, seq);
	return true;
}

static struct answer ans;
static int resp_len; /* response data of the last APDU, without SW */

/* Sends a command APDU; returns the status word, 0 if that failed */
static uint16_t apdu(const uint8_t *cmd, size_t len)
{
	resp_len = 0;
	if (!exchange(XFR_BLOCK, cmd, len, DATA_BLOCK, &ans))
		return 0;
	CHECK_EQ(ans.status, 0x00);
	CHECK_EQ(ans.error, 0);
	CHECK_EQ(ans.param, 0);
	CHECK(ans.len >= 2);
	if (ans.status != 0 || ans.len < 2)
		return 0;
	resp_len = ans.len - 2;
	return (ans.data[resp_len] << 8) | ans.data[resp_len + 1];
}

/* True if the response data is n bytes of the applet's reply from off */
static bool reply_is(int off, int n)
{
	if (resp_len != n)
		return false;
	for (int i = 0; i < n; i++) {
		if (ans.data[i] != reply_byte(off + i))
			return false;
	}
	return true;
}

static uint16_t select_aid(const uint8_t *aid, uint8_t len, uint8_t p2)
{
	uint8_t cmd[5 + 16] = { 0x00, 0xa4, 0x04, p2, len };

	memcpy(cmd + 5, aid, len);
	return apdu(cmd, 5 + len);
}

static void power_on(void)
{
	exchange(ICC_POWER_ON, NULL, 0, DATA_BLOCK, &ans);
}

static void setup(void)
{
	uint8_t notify[USB_CCID_NOTIFY_SIZE];

	for (size_t i = 0; i < sizeof(pattern); i++)
		pattern[i] = (i * 11 + 3) & 0xff;
	memset(&oath, 0, sizeof(oath));
	memset(&openpgp, 0, sizeof(openpgp));
	memset(&piv, 0, sizeof(piv));
	mode = MODE_PLAIN;
	reply_len = 0;
	reply_sw = SW_OK;
	seq_no = 0;
	ccid_init();
	ccid_task();
	(void)mock_usb_host_ccid_recv_notify(notify);
}

/* Powered on, with the OATH applet selected */
static void setup_selected(void)
{
	setup();
	power_on();
	CHECK_EQ(select_aid(oath_aid, sizeof(oath_aid), 0), SW_OK);
	oath.calls = 0;
}

/* CCID messages */

TEST(slot_change_is_announced_once_configured)
{
	uint8_t notify[USB_CCID_NOTIFY_SIZE];

	mock_usb_set_configured(false);
	ccid_init();
	ccid_task();
	CHECK_EQ(mock_usb_host_ccid_recv_notify(notify), -1);

	mock_usb_set_configured(true);
	ccid_task();
	CHECK_EQ(mock_usb_host_ccid_recv_notify(notify), 2);
	CHECK_EQ(notify[0], 0x50);
	CHECK_EQ(notify[1], 0x03);
	ccid_task();
	CHECK_EQ(mock_usb_host_ccid_recv_notify(notify), -1);
	CHECK(host_idle());
}

TEST(power_on_returns_the_atr)
{
	uint8_t x = 0;

	setup();
	CHECK(exchange(GET_SLOT_STATUS, NULL, 0, SLOT_STATUS, &ans));
	CHECK_EQ(ans.status, 0x01); /* present, not active */
	CHECK_EQ(ans.error, 0);
	CHECK_EQ(ans.len, 0);

	CHECK(exchange(ICC_POWER_ON, NULL, 0, DATA_BLOCK, &ans));
	CHECK_EQ(ans.status, 0x00);
	CHECK_EQ(ans.error, 0);
	CHECK_EQ(ans.len, CCID_ATR_SIZE);
	CHECK_MEM(ans.data, ccid_atr, CCID_ATR_SIZE);

	/* Direct convention, T=1, and a correct check byte */
	CHECK_EQ(ccid_atr[0], 0x3b);
	CHECK_EQ(ccid_atr[1] & 0x0f, CCID_ATR_SIZE - 7);
	CHECK_EQ(ccid_atr[2] & 0x0f, 1);
	for (int i = 1; i < CCID_ATR_SIZE; i++)
		x ^= ccid_atr[i];
	CHECK_EQ(x, 0);
	/* IFSC 254; BWI 7, a block waiting time of 11.4 s, and CWI 5 */
	CHECK_EQ(ccid_atr[4], 0xfe);
	CHECK_EQ(ccid_atr[5], 0x75);
	CHECK_EQ(ccid_atr[CCID_ATR_SIZE - 1], 0xbe);
	/* Historical bytes: chaining and extended length are announced */
	CHECK_EQ(ccid_atr[9], 0x73);
	CHECK_EQ(ccid_atr[12] & 0xc0, 0xc0);

	CHECK(exchange(GET_SLOT_STATUS, NULL, 0, SLOT_STATUS, &ans));
	CHECK_EQ(ans.status, 0x00);

	CHECK(exchange(ICC_POWER_OFF, NULL, 0, SLOT_STATUS, &ans));
	CHECK_EQ(ans.status, 0x01);
	CHECK(exchange(GET_SLOT_STATUS, NULL, 0, SLOT_STATUS, &ans));
	CHECK_EQ(ans.status, 0x01);
	CHECK(host_idle());
}

TEST(power_cycle_deselects_the_applet)
{
	static const uint8_t cmd[] = { 0x00, 0x01, 0x00, 0x00 };

	setup_selected();
	CHECK_EQ(oath.selects, 1);
	CHECK_EQ(oath.deselects, 0);

	/* Power on again is a reset */
	power_on();
	CHECK_EQ(oath.deselects, 1);
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_INS_NOT_SUPPORTED);
	CHECK_EQ(oath.calls, 0);

	CHECK_EQ(select_aid(oath_aid, sizeof(oath_aid), 0), SW_OK);
	CHECK(exchange(ICC_POWER_OFF, NULL, 0, SLOT_STATUS, &ans));
	CHECK_EQ(oath.selects, 2);
	CHECK_EQ(oath.deselects, 2);

	/* Off twice deselects once */
	CHECK(exchange(ICC_POWER_OFF, NULL, 0, SLOT_STATUS, &ans));
	CHECK_EQ(oath.deselects, 2);
}

TEST(no_apdu_while_powered_off)
{
	static const uint8_t cmd[] = { 0x00, 0xa4, 0x04, 0x00 };

	setup();
	CHECK(exchange(XFR_BLOCK, cmd, sizeof(cmd), DATA_BLOCK, &ans));
	CHECK_EQ(ans.status, 0x41); /* failed, not active */
	CHECK_EQ(ans.error, 0xfe);
	CHECK_EQ(ans.len, 0);
}

TEST(wrong_slot)
{
	uint8_t msg[HEADER] = { GET_SLOT_STATUS, 0, 0, 0, 0, 1, 9 };

	setup();
	host_send_raw(msg, sizeof(msg), false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, SLOT_STATUS);
	CHECK_EQ(ans.seq, 9);
	CHECK_EQ(ans.status, 0x42); /* failed, no card */
	CHECK_EQ(ans.error, 5);

	msg[0] = ICC_POWER_ON;
	host_send_raw(msg, sizeof(msg), false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, DATA_BLOCK);
	CHECK_EQ(ans.status, 0x42);
	CHECK_EQ(ans.error, 5);
	CHECK_EQ(ans.len, 0);
}

TEST(unsupported_messages)
{
	static const struct {
		uint8_t type, answer;
	} cases[] = {
		{ 0x6b, 0x83 }, /* Escape */
		{ 0x6e, 0x81 }, /* IccClock */
		{ 0x6a, 0x81 }, /* T0APDU */
		{ 0x69, 0x80 }, /* Secure */
		{ 0x71, 0x81 }, /* Mechanical */
		{ 0x73, 0x84 }, /* SetDataRateAndClockFrequency */
		{ 0x00, 0x81 },
		{ 0xff, 0x81 },
	};

	setup();
	power_on();
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		CHECK(exchange(cases[i].type, pattern, 8, cases[i].answer,
					&ans));
		CHECK_EQ(ans.status, 0x40);
		CHECK_EQ(ans.error, 0); /* command not supported */
		CHECK_EQ(ans.len, 0);
	}
	CHECK(host_idle());
}

TEST(parameters)
{
	static const uint8_t t1[7] = { 0x11, 0x10, 0x00, 0x75, 0x00, 0xfe, 0x00 };
	static const uint8_t other[7] = { 0x96, 0x10, 0x00, 0x4d, 0x00, 0x20, 0x00 };
	static const uint8_t t0[5] = { 0x11, 0x00, 0x00, 0x0a, 0x00 };
	uint8_t seq;

	setup();
	power_on();
	CHECK(exchange(GET_PARAMETERS, NULL, 0, PARAMETERS, &ans));
	CHECK_EQ(ans.status, 0x00);
	CHECK_EQ(ans.param, 1); /* T=1 */
	CHECK_EQ(ans.len, 7);
	CHECK_MEM(ans.data, t1, 7);
	/* The same waiting times as in the ATR */
	CHECK_EQ(ans.data[3], ccid_atr[5]);
	CHECK_EQ(ans.data[5], ccid_atr[4]);

	CHECK(exchange(RESET_PARAMETERS, NULL, 0, PARAMETERS, &ans));
	CHECK_EQ(ans.param, 1);
	CHECK_MEM(ans.data, t1, 7);

	/* SetParameters for T=1 is accepted, the answer says what is used */
	seq = host_send_zlp(SET_PARAMETERS, 1, 0, 0, other, 7, false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, PARAMETERS);
	CHECK_EQ(ans.seq, seq);
	CHECK_EQ(ans.status, 0x00);
	CHECK_EQ(ans.param, 1);
	CHECK_EQ(ans.len, 7);
	CHECK_MEM(ans.data, t1, 7);

	/* T=0 is refused: the error points at bProtocolNum */
	host_send_zlp(SET_PARAMETERS, 0, 0, 0, t0, 5, false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, PARAMETERS);
	CHECK_EQ(ans.status, 0x40);
	CHECK_EQ(ans.error, 7);
	CHECK_EQ(ans.len, 0);

	host_send_zlp(SET_PARAMETERS, 1, 0, 0, t0, 5, false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.status, 0x40);
	CHECK_EQ(ans.error, 1);
}

TEST(apdu_must_come_in_one_message)
{
	static const uint8_t cmd[] = { 0x00, 0x01, 0x00, 0x00 };

	setup_selected();
	/* wLevelParameter 1: the APDU begins here and continues */
	host_send_zlp(XFR_BLOCK, 0, 1, 0, cmd, sizeof(cmd), false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, DATA_BLOCK);
	CHECK_EQ(ans.status, 0x40);
	CHECK_EQ(ans.error, 8);
	CHECK_EQ(oath.calls, 0);
}

/* Packets */

/* An XfrBlock whose message is total bytes long: a case 3 APDU */
static void send_sized(size_t total, bool extended, bool zlp)
{
	static uint8_t cmd[CCID_APDU_MAX];
	size_t apdu_len = total - HEADER;
	size_t lc = apdu_len - (extended ? 7 : 5);

	cmd[0] = 0x00;
	cmd[1] = 0x55;
	cmd[2] = 0x01;
	cmd[3] = 0x02;
	if (extended) {
		cmd[4] = 0;
		cmd[5] = lc >> 8;
		cmd[6] = lc & 0xff;
		memcpy(cmd + 7, pattern, lc);
	} else {
		cmd[4] = lc;
		memcpy(cmd + 5, pattern, lc);
	}
	host_send_zlp(XFR_BLOCK, 0, 0, 0, cmd, apdu_len, zlp);
}

TEST(messages_of_any_length_are_put_together)
{
	static const struct {
		uint16_t total;
		bool extended;
	} cases[] = {
		{ 16, false }, { 63, false }, { 64, false }, { 65, false },
		{ 127, false }, { 128, false }, { 129, false },
		{ 192, false }, { 256, false }, { 270, false },
		{ 320, true }, { 1000, true }, { 1024, true }, { 2047, true },
		{ 2048, true }, { 2049, true }, { 2065, true },
	};

	setup_selected();
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		size_t lc = cases[i].total - HEADER -
			(cases[i].extended ? 7 : 5);

		/* With and without an empty packet after a full last one */
		for (int zlp = 0; zlp < 2; zlp++) {
			oath.calls = 0;
			send_sized(cases[i].total, cases[i].extended, zlp);
			ccid_task();
			CHECK(host_recv(&ans));
			CHECK_EQ(ans.type, DATA_BLOCK);
			CHECK_EQ(ans.status, 0);
			CHECK_EQ(ans.len, 2);
			CHECK_EQ(ans.data[0], 0x90);
			CHECK_EQ(oath.calls, 1);
			CHECK_EQ(oath.cmd.ins, 0x55);
			CHECK_EQ(oath.cmd.lc, lc);
			CHECK_MEM(oath.data, pattern, lc);
			CHECK(host_idle());
		}
	}
}

TEST(largest_command)
{
	uint8_t tail[2] = { 0x12, 0x34 };

	setup_selected();
	/* Case 4 extended with 2048 bytes: 2067 bytes with the header */
	{
		static uint8_t cmd[CCID_APDU_MAX];

		cmd[1] = 0x56;
		cmd[5] = CCID_DATA_MAX >> 8;
		cmd[6] = CCID_DATA_MAX & 0xff;
		memcpy(cmd + 7, pattern, CCID_DATA_MAX);
		memcpy(cmd + 7 + CCID_DATA_MAX, tail, 2);
		CHECK_EQ(HEADER + sizeof(cmd), USB_CCID_MAX_MESSAGE);
		CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	}
	CHECK_EQ(oath.calls, 1);
	CHECK_EQ(oath.cmd.lc, CCID_DATA_MAX);
	CHECK_EQ(oath.cmd.le, 0x1234);
	CHECK_MEM(oath.data, pattern, CCID_DATA_MAX);
}

TEST(too_long_message_is_refused)
{
	static const uint8_t cmd[] = { 0x00, 0x01, 0x00, 0x00 };
	static uint8_t big[4000];
	uint8_t seq;

	setup_selected();
	memset(big, 0x5a, sizeof(big));
	/* One byte more than fits */
	seq = host_send(XFR_BLOCK, big, CCID_APDU_MAX + 1);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, DATA_BLOCK);
	CHECK_EQ(ans.seq, seq);
	CHECK_EQ(ans.status, 0x40);
	CHECK_EQ(ans.error, 1);
	CHECK(host_idle());

	/* Much more, ending on a packet boundary */
	seq = host_send_zlp(XFR_BLOCK, 0, 0, 0, big, 64 * 60 - HEADER, true);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.seq, seq);
	CHECK_EQ(ans.status, 0x40);
	CHECK_EQ(ans.error, 1);
	CHECK(host_idle());
	CHECK_EQ(oath.calls, 0);

	/* The next message is understood */
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.calls, 1);
}

TEST(message_cut_short_is_refused)
{
	static const uint8_t cmd[] = { 0x00, 0x01, 0x00, 0x00 };
	uint8_t msg[100] = { XFR_BLOCK, 200, 0, 0, 0, 0, 77 };

	setup_selected();
	/* The header promises 200 bytes, the transfer ends after 90 */
	host_send_raw(msg, sizeof(msg), false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, DATA_BLOCK);
	CHECK_EQ(ans.seq, 77);
	CHECK_EQ(ans.status, 0x40);
	CHECK_EQ(ans.error, 1);
	CHECK_EQ(oath.calls, 0);

	/* Less than a header is no message at all */
	host_send_raw(msg, 9, false);
	mock_usb_host_ccid_send(NULL, 0);
	ccid_task();
	CHECK(host_idle());

	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.calls, 1);
}

TEST(packets_may_come_one_per_pass)
{
	static uint8_t msg[HEADER + 5 + 150] = {
		XFR_BLOCK, 155, 0, 0, 0, 0, 5, 0, 0, 0,
		0x00, 0x57, 0x00, 0x00, 150,
	};

	setup_selected();
	memcpy(msg + HEADER + 5, pattern, 150);
	mock_usb_host_ccid_send(msg, 64);
	ccid_task();
	ccid_task();
	CHECK(host_idle());
	mock_usb_host_ccid_send(msg + 64, 64);
	ccid_task();
	CHECK(host_idle());
	mock_usb_host_ccid_send(msg + 128, sizeof(msg) - 128);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.seq, 5);
	CHECK_EQ(oath.calls, 1);
	CHECK_EQ(oath.cmd.lc, 150);
	CHECK_MEM(oath.data, pattern, 150);
}

TEST(answers_of_any_length_are_cut_into_packets)
{
	/* Response data; the message has 12 bytes more */
	static const uint16_t lengths[] = {
		0, 1, 51, 52, 53, 115, 116, 117, 180, 244, 245, 1000, 2035,
		2036, 2037, CCID_RESP_MAX - 1, CCID_RESP_MAX,
	};
	/* Case 2 extended, Le 65536 */
	static const uint8_t cmd[] = { 0x00, 0x58, 0x00, 0x00, 0x00, 0x00, 0x00 };

	setup_selected();
	for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
		int total = HEADER + lengths[i] + 2;

		reply_len = lengths[i];
		CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
		CHECK(reply_is(0, lengths[i]));
		/* A full last packet is followed by an empty one */
		CHECK_EQ(ans.packets, total / 64 + 1);
		CHECK(host_idle());
	}
	CHECK_EQ(oath.resp_max, CCID_RESP_MAX);
}

/* APDU cases */

TEST(apdu_cases)
{
	uint8_t cmd[300] = { 0x00, 0x20, 0x11, 0x22 };

	setup_selected();

	/* Case 1 */
	CHECK_EQ(apdu(cmd, 4), SW_OK);
	CHECK_EQ(oath.cmd.cla, 0x00);
	CHECK_EQ(oath.cmd.ins, 0x20);
	CHECK_EQ(oath.cmd.p1, 0x11);
	CHECK_EQ(oath.cmd.p2, 0x22);
	CHECK_EQ(oath.cmd.lc, 0);
	CHECK_EQ(oath.cmd.le, 0);

	/* Case 2 short */
	cmd[4] = 0x10;
	CHECK_EQ(apdu(cmd, 5), SW_OK);
	CHECK_EQ(oath.cmd.lc, 0);
	CHECK_EQ(oath.cmd.le, 16);
	cmd[4] = 0x00;
	CHECK_EQ(apdu(cmd, 5), SW_OK);
	CHECK_EQ(oath.cmd.le, 256);

	/* Case 3 short */
	cmd[4] = 3;
	memcpy(cmd + 5, pattern, 3);
	CHECK_EQ(apdu(cmd, 8), SW_OK);
	CHECK_EQ(oath.cmd.lc, 3);
	CHECK_EQ(oath.cmd.le, 0);
	CHECK_MEM(oath.data, pattern, 3);
	cmd[4] = 255;
	memcpy(cmd + 5, pattern, 255);
	CHECK_EQ(apdu(cmd, 260), SW_OK);
	CHECK_EQ(oath.cmd.lc, 255);
	CHECK_MEM(oath.data, pattern, 255);

	/* Case 4 short */
	cmd[4] = 3;
	cmd[8] = 0x20;
	CHECK_EQ(apdu(cmd, 9), SW_OK);
	CHECK_EQ(oath.cmd.lc, 3);
	CHECK_EQ(oath.cmd.le, 32);
	cmd[8] = 0x00;
	CHECK_EQ(apdu(cmd, 9), SW_OK);
	CHECK_EQ(oath.cmd.le, 256);
	CHECK_EQ(oath.calls, 7);
}

TEST(extended_apdu_cases)
{
	static uint8_t cmd[7 + 600 + 2] = { 0x00, 0x21, 0x33, 0x44, 0x00 };

	setup_selected();

	/* Case 2 extended */
	cmd[5] = 0x01;
	cmd[6] = 0x02;
	CHECK_EQ(apdu(cmd, 7), SW_OK);
	CHECK_EQ(oath.cmd.lc, 0);
	CHECK_EQ(oath.cmd.le, 0x0102);
	cmd[5] = cmd[6] = 0;
	CHECK_EQ(apdu(cmd, 7), SW_OK);
	CHECK_EQ(oath.cmd.le, 65536);

	/* Case 3 extended */
	cmd[5] = 600 >> 8;
	cmd[6] = 600 & 0xff;
	memcpy(cmd + 7, pattern, 600);
	CHECK_EQ(apdu(cmd, 7 + 600), SW_OK);
	CHECK_EQ(oath.cmd.ins, 0x21);
	CHECK_EQ(oath.cmd.p1, 0x33);
	CHECK_EQ(oath.cmd.p2, 0x44);
	CHECK_EQ(oath.cmd.lc, 600);
	CHECK_EQ(oath.cmd.le, 0);
	CHECK_MEM(oath.data, pattern, 600);

	/* Case 4 extended */
	cmd[7 + 600] = 0x08;
	cmd[7 + 601] = 0x00;
	CHECK_EQ(apdu(cmd, 7 + 600 + 2), SW_OK);
	CHECK_EQ(oath.cmd.lc, 600);
	CHECK_EQ(oath.cmd.le, 0x0800);
	cmd[7 + 600] = 0x00;
	CHECK_EQ(apdu(cmd, 7 + 600 + 2), SW_OK);
	CHECK_EQ(oath.cmd.le, 65536);

	/* Extended coding of a short length */
	cmd[5] = 0;
	cmd[6] = 1;
	cmd[7] = 0xab;
	cmd[8] = 0x00;
	cmd[9] = 0x05;
	CHECK_EQ(apdu(cmd, 10), SW_OK);
	CHECK_EQ(oath.cmd.lc, 1);
	CHECK_EQ(oath.data[0], 0xab);
	CHECK_EQ(oath.cmd.le, 5);
	CHECK_EQ(oath.calls, 6);
}

TEST(malformed_apdus)
{
	uint8_t cmd[300] = { 0x00, 0x20, 0x00, 0x00 };

	setup_selected();

	/* Shorter than a header */
	CHECK_EQ(apdu(cmd, 0), SW_WRONG_LENGTH);
	CHECK_EQ(apdu(cmd, 3), SW_WRONG_LENGTH);

	/* Lc says 5, but 4 or 7 bytes follow */
	cmd[4] = 5;
	CHECK_EQ(apdu(cmd, 9), SW_WRONG_LENGTH);
	CHECK_EQ(apdu(cmd, 12), SW_WRONG_LENGTH);

	/* An extended header cut short */
	cmd[4] = 0;
	CHECK_EQ(apdu(cmd, 6), SW_WRONG_LENGTH);

	/* Extended Lc of 0 with data behind it */
	cmd[5] = cmd[6] = 0;
	CHECK_EQ(apdu(cmd, 10), SW_WRONG_LENGTH);

	/* Extended Lc says 16, but 15 or 17 bytes follow */
	cmd[6] = 16;
	CHECK_EQ(apdu(cmd, 7 + 15), SW_WRONG_LENGTH);
	CHECK_EQ(apdu(cmd, 7 + 17), SW_WRONG_LENGTH);
	CHECK_EQ(apdu(cmd, 7 + 19), SW_WRONG_LENGTH);

	CHECK_EQ(oath.calls, 0);
	CHECK(host_idle());
}

/* Applet selection */

TEST(nothing_selected)
{
	static const uint8_t get_data[] = { 0x00, 0xca, 0x00, 0x6e, 0x00 };
	static const uint8_t select_mf[] = { 0x00, 0xa4, 0x00, 0x00, 0x02, 0x3f, 0x00 };
	static const uint8_t unknown[] = { 0xa0, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00 };

	setup();
	power_on();
	CHECK_EQ(apdu(get_data, sizeof(get_data)), SW_INS_NOT_SUPPORTED);
	CHECK_EQ(resp_len, 0);
	CHECK_EQ(apdu(select_mf, sizeof(select_mf)), SW_FILE_NOT_FOUND);
	CHECK_EQ(select_aid(unknown, sizeof(unknown), 0), SW_FILE_NOT_FOUND);
	/* SELECT by name without a name */
	CHECK_EQ(select_aid(unknown, 0, 0), SW_FILE_NOT_FOUND);
	CHECK_EQ(oath.calls + openpgp.calls + piv.calls, 0);
	CHECK_EQ(oath.selects + openpgp.selects + piv.selects, 0);
}

TEST(select_by_full_aid)
{
	static const uint8_t cmd[] = { 0x00, 0x01, 0x00, 0x00 };

	setup();
	power_on();
	reply_len = 4;
	CHECK_EQ(select_aid(oath_aid, sizeof(oath_aid), 0), SW_OK);
	/* The applet sees the SELECT itself, after select() */
	CHECK_EQ(oath.selects, 1);
	CHECK_EQ(oath.calls, 1);
	CHECK_EQ(oath.cmd.ins, 0xa4);
	CHECK_EQ(oath.cmd.p1, 0x04);
	CHECK_EQ(oath.cmd.lc, sizeof(oath_aid));
	CHECK_MEM(oath.data, oath_aid, sizeof(oath_aid));
	/* Its select response comes back although Le was absent */
	CHECK(reply_is(0, 4));

	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.calls, 2);
	CHECK_EQ(oath.cmd.ins, 0x01);

	/* Another applet: the first is deselected */
	CHECK_EQ(select_aid(piv_aid, sizeof(piv_aid), 0), SW_OK);
	CHECK_EQ(oath.deselects, 1);
	CHECK_EQ(piv.selects, 1);
	CHECK_EQ(piv.calls, 1);
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(piv.calls, 2);
	CHECK_EQ(oath.calls, 2);
}

TEST(select_with_a_longer_aid)
{
	/* The application id of an OpenPGP card: version, vendor, serial */
	static const uint8_t full[] = {
		0xd2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04,
		0xff, 0xfe, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00,
	};

	setup();
	power_on();
	CHECK_EQ(select_aid(full, sizeof(full), 0), SW_OK);
	CHECK_EQ(openpgp.selects, 1);
	CHECK_EQ(openpgp.calls, 1);
	CHECK_EQ(openpgp.cmd.lc, sizeof(full));
	/* And with exactly what it registered */
	CHECK_EQ(select_aid(full, 6, 0), SW_OK);
	CHECK_EQ(openpgp.calls, 2);
}

TEST(select_by_partial_aid)
{
	setup();
	power_on();
	/* PIV as the tools select it: 9 bytes, or the 5 of the RID */
	CHECK_EQ(select_aid(piv_aid, 9, 0), SW_OK);
	CHECK_EQ(piv.selects, 1);
	CHECK_EQ(piv.calls, 1);
	CHECK_EQ(piv.cmd.lc, 9);
	CHECK_EQ(select_aid(piv_aid, 5, 0), SW_OK);
	CHECK_EQ(piv.calls, 2);

	/* A0 00 00 is the start of two AIDs: the first applet wins */
	CHECK_EQ(select_aid(piv_aid, 3, 0), SW_OK);
	CHECK_EQ(oath.selects, 1);
	CHECK_EQ(piv.deselects, 2);
	/* P2 02: the next one with that name */
	CHECK_EQ(select_aid(piv_aid, 3, 0x02), SW_OK);
	CHECK_EQ(piv.selects, 3);
	CHECK_EQ(oath.deselects, 1);
	/* There is no third; PIV stays selected */
	CHECK_EQ(select_aid(piv_aid, 3, 0x02), SW_FILE_NOT_FOUND);
	CHECK_EQ(piv.deselects, 2);
	CHECK_EQ(piv.calls, 3);

	/* P2 0C (no response data wanted) selects as well */
	CHECK_EQ(select_aid(oath_aid, sizeof(oath_aid), 0x0c), SW_OK);
	CHECK_EQ(oath.selects, 2);
}

TEST(select_of_an_unknown_aid_keeps_the_selection)
{
	static const uint8_t unknown[] = { 0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01 };
	static const uint8_t longer[17] = { 0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01 };
	static const uint8_t cmd[] = { 0x00, 0x01, 0x00, 0x00 };
	uint8_t sel[5 + 17] = { 0x00, 0xa4, 0x04, 0x00, 17 };

	setup_selected();
	CHECK_EQ(select_aid(unknown, sizeof(unknown), 0), SW_FILE_NOT_FOUND);
	/* An AID has 16 bytes at most */
	memcpy(sel + 5, longer, 17);
	CHECK_EQ(apdu(sel, sizeof(sel)), SW_FILE_NOT_FOUND);
	CHECK_EQ(oath.calls, 0);
	CHECK_EQ(oath.deselects, 0);
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.calls, 1);
}

TEST(selecting_again_starts_the_applet_over)
{
	setup_selected();
	CHECK_EQ(select_aid(oath_aid, sizeof(oath_aid), 0), SW_OK);
	CHECK_EQ(oath.deselects, 1);
	CHECK_EQ(oath.selects, 2);
}

TEST(other_selects_go_to_the_applet)
{
	static const uint8_t select_ef[] = { 0x00, 0xa4, 0x02, 0x00, 0x02, 0x2f, 0x00 };
	/* A proprietary class with the same INS and P1 */
	static const uint8_t prop[] = { 0x80, 0xa4, 0x04, 0x00, 0x06, 0xd2, 0x76, 0x00, 0x01, 0x24, 0x01 };

	setup_selected();
	CHECK_EQ(apdu(select_ef, sizeof(select_ef)), SW_OK);
	CHECK_EQ(oath.calls, 1);
	CHECK_EQ(oath.cmd.p1, 0x02);
	CHECK_EQ(apdu(prop, sizeof(prop)), SW_OK);
	CHECK_EQ(oath.calls, 2);
	CHECK_EQ(oath.cmd.cla, 0x80);
	CHECK_EQ(openpgp.selects, 0);
}

/* Class byte */

TEST(class_byte)
{
	uint8_t cmd[] = { 0x00, 0x30, 0x00, 0x00, 0x01, 0xaa };
	static const uint8_t manage_channel[] = { 0x00, 0x70, 0x00, 0x00, 0x01 };

	setup_selected();

	cmd[0] = 0xff;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_CLA_NOT_SUPPORTED);

	/* Logical channels 1 to 3 and 4 to 19 */
	cmd[0] = 0x01;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_LOGICAL_CHANNEL);
	cmd[0] = 0x03;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_LOGICAL_CHANNEL);
	cmd[0] = 0x40;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_LOGICAL_CHANNEL);
	cmd[0] = 0x6f;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_LOGICAL_CHANNEL);
	CHECK_EQ(apdu(manage_channel, sizeof(manage_channel)),
			SW_LOGICAL_CHANNEL);
	CHECK_EQ(oath.calls, 0);

	/* Secure messaging bits are the business of the applet */
	cmd[0] = 0x0c;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.cmd.cla, 0x0c);

	/* Proprietary classes pass unchanged, bit 0x10 included */
	cmd[0] = 0x80;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.cmd.cla, 0x80);
	cmd[0] = 0x90;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.cmd.cla, 0x90);
	CHECK_EQ(oath.cmd.lc, 1);
	cmd[0] = 0x84;
	cmd[1] = 0x70;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.cmd.ins, 0x70);
	CHECK_EQ(oath.calls, 4);
}

/* Command chaining */

TEST(chained_commands_are_joined)
{
	uint8_t cmd[5 + 255 + 1] = { 0x10, 0xdb, 0x3f, 0xff, 255 };

	setup_selected();
	reply_len = 3;

	memcpy(cmd + 5, pattern, 255);
	CHECK_EQ(apdu(cmd, 5 + 255), SW_OK);
	CHECK_EQ(resp_len, 0);
	memcpy(cmd + 5, pattern + 255, 255);
	CHECK_EQ(apdu(cmd, 5 + 255), SW_OK);
	CHECK_EQ(resp_len, 0);
	CHECK_EQ(oath.calls, 0);

	/* The last one, with Le */
	cmd[0] = 0x00;
	cmd[4] = 90;
	memcpy(cmd + 5, pattern + 510, 90);
	cmd[5 + 90] = 0x40;
	CHECK_EQ(apdu(cmd, 5 + 90 + 1), SW_OK);
	CHECK(reply_is(0, 3));
	CHECK_EQ(oath.calls, 1);
	CHECK_EQ(oath.cmd.cla, 0x00);
	CHECK_EQ(oath.cmd.ins, 0xdb);
	CHECK_EQ(oath.cmd.p1, 0x3f);
	CHECK_EQ(oath.cmd.p2, 0xff);
	CHECK_EQ(oath.cmd.lc, 600);
	CHECK_EQ(oath.cmd.le, 0x40);
	CHECK_MEM(oath.data, pattern, 600);

	/* The command after it stands alone */
	cmd[4] = 2;
	CHECK_EQ(apdu(cmd, 5 + 2), SW_OK);
	CHECK_EQ(oath.cmd.lc, 2);
	CHECK_EQ(oath.calls, 2);
}

TEST(chain_with_secure_messaging_bits)
{
	uint8_t cmd[] = { 0x1c, 0x2a, 0x00, 0x00, 0x02, 0x01, 0x02 };

	setup_selected();
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	cmd[0] = 0x0c;
	cmd[5] = 0x03;
	cmd[6] = 0x04;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.calls, 1);
	CHECK_EQ(oath.cmd.cla, 0x0c);
	CHECK_EQ(oath.cmd.lc, 4);
	CHECK_EQ(oath.data[0], 1);
	CHECK_EQ(oath.data[3], 4);
}

TEST(chain_up_to_the_largest_command)
{
	static uint8_t cmd[7 + 1024] = { 0x10, 0xdb, 0x00, 0x00, 0x00, 0x04, 0x00 };
	uint8_t one[] = { 0x10, 0xdb, 0x00, 0x00, 0x01, 0xee };

	setup_selected();

	/* Extended parts: 1024 + 1023, then the 2048th byte */
	memcpy(cmd + 7, pattern, 1024);
	CHECK_EQ(apdu(cmd, 7 + 1024), SW_OK);
	cmd[5] = 1023 >> 8;
	cmd[6] = 1023 & 0xff;
	memcpy(cmd + 7, pattern + 1024, 1023);
	CHECK_EQ(apdu(cmd, 7 + 1023), SW_OK);
	one[0] = 0x00;
	one[5] = pattern[2047];
	CHECK_EQ(apdu(one, sizeof(one)), SW_OK);
	CHECK_EQ(oath.calls, 1);
	CHECK_EQ(oath.cmd.lc, CCID_DATA_MAX);
	CHECK_MEM(oath.data, pattern, CCID_DATA_MAX);

	/* One byte more is too much, and the chain is dropped */
	cmd[5] = 1024 >> 8;
	cmd[6] = 1024 & 0xff;
	CHECK_EQ(apdu(cmd, 7 + 1024), SW_OK);
	CHECK_EQ(apdu(cmd, 7 + 1024), SW_OK);
	one[0] = 0x10;
	CHECK_EQ(apdu(one, sizeof(one)), SW_WRONG_LENGTH);
	CHECK_EQ(oath.calls, 1);
	one[0] = 0x00;
	CHECK_EQ(apdu(one, sizeof(one)), SW_OK);
	CHECK_EQ(oath.calls, 2);
	CHECK_EQ(oath.cmd.lc, 1);
}

TEST(chain_must_stay_one_command)
{
	uint8_t cmd[] = { 0x10, 0xdb, 0x00, 0x00, 0x02, 0x01, 0x02 };

	setup_selected();
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	/* Another instruction where the chain should go on */
	cmd[0] = 0x00;
	cmd[1] = 0xda;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_LAST_COMMAND_EXPECTED);
	CHECK_EQ(oath.calls, 0);
	/* The chain is gone: the same command now stands alone */
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.calls, 1);
	CHECK_EQ(oath.cmd.ins, 0xda);
	CHECK_EQ(oath.cmd.lc, 2);

	/* Other parameters */
	cmd[0] = 0x10;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	cmd[3] = 0x01;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_LAST_COMMAND_EXPECTED);
	CHECK_EQ(oath.calls, 1);
}

TEST(chain_is_dropped_on_reset_and_bad_commands)
{
	uint8_t cmd[] = { 0x10, 0xdb, 0x00, 0x00, 0x02, 0x01, 0x02 };
	uint8_t last[] = { 0x00, 0xdb, 0x00, 0x00, 0x01, 0x09 };

	setup_selected();
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	/* Other messages in between do no harm */
	CHECK(exchange(GET_SLOT_STATUS, NULL, 0, SLOT_STATUS, &ans));
	CHECK(exchange(GET_PARAMETERS, NULL, 0, PARAMETERS, &ans));
	CHECK_EQ(apdu(last, sizeof(last)), SW_OK);
	CHECK_EQ(oath.cmd.lc, 3);
	CHECK_EQ(oath.data[0], 1);
	CHECK_EQ(oath.data[2], 9);

	/* A malformed command ends the chain */
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(apdu(cmd, 3), SW_WRONG_LENGTH);
	CHECK_EQ(apdu(last, sizeof(last)), SW_OK);
	CHECK_EQ(oath.cmd.lc, 1);

	/* So does a reset */
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	power_on();
	CHECK_EQ(select_aid(oath_aid, sizeof(oath_aid), 0), SW_OK);
	CHECK_EQ(apdu(last, sizeof(last)), SW_OK);
	CHECK_EQ(oath.cmd.lc, 1);
}

TEST(select_can_be_chained)
{
	uint8_t first[] = { 0x10, 0xa4, 0x04, 0x00, 0x03, 0xd2, 0x76, 0x00 };
	uint8_t last[] = { 0x00, 0xa4, 0x04, 0x00, 0x03, 0x01, 0x24, 0x01 };

	setup_selected();
	CHECK_EQ(apdu(first, sizeof(first)), SW_OK);
	CHECK_EQ(openpgp.selects, 0);
	CHECK_EQ(apdu(last, sizeof(last)), SW_OK);
	CHECK_EQ(openpgp.selects, 1);
	CHECK_EQ(openpgp.cmd.lc, 6);
}

/* GET RESPONSE */

static uint16_t get_response(uint8_t le)
{
	uint8_t cmd[] = { 0x00, 0xc0, 0x00, 0x00, le };

	return apdu(cmd, sizeof(cmd));
}

TEST(long_response_to_a_short_apdu)
{
	static const uint8_t cmd[] = { 0x00, 0xcb, 0x3f, 0xff, 0x00 };

	setup_selected();
	reply_len = 600;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), 0x6100);
	CHECK(reply_is(0, 256));
	CHECK_EQ(oath.calls, 1);

	CHECK_EQ(get_response(0), 0x6158);
	CHECK(reply_is(256, 256));
	CHECK_EQ(get_response(0x58), SW_OK);
	CHECK(reply_is(512, 88));
	/* The applet was asked once */
	CHECK_EQ(oath.calls, 1);

	/* Nothing is left */
	CHECK_EQ(get_response(0), SW_CONDITIONS_NOT_SATISFIED);
	CHECK_EQ(resp_len, 0);
	CHECK_EQ(oath.calls, 1);
}

TEST(response_in_small_pieces)
{
	static const uint8_t cmd[] = { 0x00, 0xcb, 0x00, 0x00, 0x0a };

	setup_selected();
	reply_len = 25;
	reply_sw = 0x6282; /* a warning travels with the last piece */
	CHECK_EQ(apdu(cmd, sizeof(cmd)), 0x610f);
	CHECK(reply_is(0, 10));
	CHECK_EQ(get_response(10), 0x6105);
	CHECK(reply_is(10, 10));
	/* More asked for than there is */
	CHECK_EQ(get_response(200), 0x6282);
	CHECK(reply_is(20, 5));
}

TEST(largest_response_to_a_short_apdu)
{
	static const uint8_t cmd[] = { 0x00, 0xcb, 0x00, 0x00, 0x00 };
	int off = 256;

	setup_selected();
	reply_len = CCID_RESP_MAX;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), 0x6100);
	CHECK(reply_is(0, 256));
	while (off < CCID_RESP_MAX - 256) {
		uint16_t left = CCID_RESP_MAX - off - 256;

		CHECK_EQ(get_response(0), 0x6100 | (left < 256 ? left : 0));
		CHECK(reply_is(off, 256));
		off += 256;
	}
	CHECK_EQ(get_response(0), SW_OK);
	CHECK(reply_is(off, 256));
	CHECK_EQ(off, CCID_RESP_MAX - 256);
}

TEST(response_that_fits_is_not_held_back)
{
	static const uint8_t case2[] = { 0x00, 0xcb, 0x00, 0x00, 0x00 };
	static const uint8_t case1[] = { 0x00, 0xcb, 0x00, 0x00 };
	static const uint8_t case3[] = { 0x00, 0xcb, 0x00, 0x00, 0x01, 0x55 };
	static const uint8_t case4[] = { 0x00, 0xcb, 0x00, 0x00, 0x01, 0x55, 0x14 };
	static const uint8_t ext2[] = { 0x00, 0xcb, 0x00, 0x00, 0x00, 0x00, 0x00 };
	static const uint8_t ext3[] = { 0x00, 0xcb, 0x00, 0x00, 0x00, 0x00, 0x01, 0x55 };
	static const uint8_t ext4[] = { 0x00, 0xcb, 0x00, 0x00, 0x00, 0x00, 0x01, 0x55, 0x01, 0x00 };

	setup_selected();
	reply_len = 256;
	CHECK_EQ(apdu(case2, sizeof(case2)), SW_OK);
	CHECK(reply_is(0, 256));
	/* Without Le, a short APDU still gets up to 256 bytes */
	CHECK_EQ(apdu(case1, sizeof(case1)), SW_OK);
	CHECK(reply_is(0, 256));
	CHECK_EQ(apdu(case3, sizeof(case3)), SW_OK);
	CHECK(reply_is(0, 256));
	reply_len = 257;
	CHECK_EQ(apdu(case3, sizeof(case3)), 0x6101);
	CHECK(reply_is(0, 256));

	reply_len = 20;
	CHECK_EQ(apdu(case4, sizeof(case4)), SW_OK);
	CHECK(reply_is(0, 20));
	reply_len = 21;
	CHECK_EQ(apdu(case4, sizeof(case4)), 0x6101);
	CHECK(reply_is(0, 20));

	/* Extended: everything at once */
	reply_len = CCID_RESP_MAX;
	CHECK_EQ(apdu(ext2, sizeof(ext2)), SW_OK);
	CHECK(reply_is(0, CCID_RESP_MAX));
	CHECK_EQ(apdu(ext3, sizeof(ext3)), SW_OK);
	CHECK(reply_is(0, CCID_RESP_MAX));
	/* Unless Le asks for less */
	CHECK_EQ(apdu(ext4, sizeof(ext4)), 0x6100);
	CHECK(reply_is(0, 256));
	CHECK_EQ(get_response(0), 0x6100);
	CHECK(reply_is(256, 256));
}

TEST(another_command_drops_the_rest_of_a_response)
{
	static const uint8_t cmd[] = { 0x00, 0xcb, 0x00, 0x00, 0x00 };
	static const uint8_t bad_class[] = { 0x01, 0xcb, 0x00, 0x00, 0x00 };

	setup_selected();
	reply_len = 300;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), 0x612c);
	reply_len = 2;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK(reply_is(0, 2));
	CHECK_EQ(get_response(0), SW_CONDITIONS_NOT_SATISFIED);

	/* A refused command does not take it away */
	reply_len = 300;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), 0x612c);
	CHECK_EQ(apdu(bad_class, sizeof(bad_class)), SW_LOGICAL_CHANNEL);
	CHECK_EQ(get_response(0), SW_OK);
	CHECK(reply_is(256, 44));

	/* A reset does */
	CHECK_EQ(apdu(cmd, sizeof(cmd)), 0x612c);
	power_on();
	CHECK_EQ(get_response(0), SW_CONDITIONS_NOT_SATISFIED);
}

TEST(applet_status_words_pass_through)
{
	static const uint8_t cmd[] = { 0x00, 0x20, 0x00, 0x81, 0x00 };

	setup_selected();
	reply_sw = SW_SECURITY_STATUS;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_SECURITY_STATUS);
	CHECK_EQ(resp_len, 0);
	reply_sw = 0x63c2;
	reply_len = 1;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), 0x63c2);
	CHECK(reply_is(0, 1));
	/* The applet may hand out pieces itself */
	reply_sw = 0x6110;
	reply_len = 200;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), 0x6110);
	CHECK(reply_is(0, 200));
}

TEST(applet_that_returns_too_much)
{
	static const uint8_t cmd[] = { 0x00, 0x20, 0x00, 0x00, 0x00 };

	setup_selected();
	mode = MODE_TOO_MUCH;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_UNKNOWN);
	CHECK_EQ(resp_len, 0);
}

/* What is left in the buffers */

static bool all_zero(const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		if (p[i])
			return false;
	}
	return true;
}

/*
 * The buffers of the dispatcher, found through what an applet was handed
 * for a short command without chaining: the message with its 10 bytes of
 * header and 5 of the APDU before the data, and the response buffer.
 */
static const uint8_t *msg_start, *resp_start;

static void find_buffers(void)
{
	static const uint8_t cmd[] = { 0x00, 0x20, 0x00, 0x81, 0x01, 0x31 };

	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	msg_start = oath.cmd.data - 5 - HEADER;
	resp_start = oath.resp;
}

TEST(command_is_wiped_after_the_applet_returned)
{
	static const uint8_t pin[] = {
		0x00, 0x20, 0x00, 0x81, 0x08,
		'8', '6', '4', '2', '9', '7', '5', '3',
	};
	static uint8_t ext[7 + CCID_DATA_MAX + 2] = { 0x00, 0xdb, 0x3f, 0xff, 0 };

	setup_selected();
	find_buffers();
	reply_len = 0;
	CHECK_EQ(apdu(pin, sizeof(pin)), SW_OK);
	/* The applet saw it */
	CHECK_EQ(oath.cmd.lc, 8);
	CHECK_MEM(oath.data, pin + 5, 8);
	CHECK(oath.cmd.data == msg_start + HEADER + 5);
	/* And it is gone, with its header */
	CHECK(all_zero(msg_start + HEADER, sizeof(pin)));

	/* The largest command, as a key import would be */
	ext[5] = CCID_DATA_MAX >> 8;
	ext[6] = CCID_DATA_MAX & 0xff;
	memcpy(ext + 7, pattern, CCID_DATA_MAX);
	CHECK_EQ(apdu(ext, sizeof(ext)), SW_OK);
	CHECK_EQ(oath.cmd.lc, CCID_DATA_MAX);
	CHECK_MEM(oath.data, pattern, CCID_DATA_MAX);
	CHECK(all_zero(msg_start + HEADER, sizeof(ext)));

	/* Also when the applet refuses it, and when nobody handles it */
	reply_sw = SW_SECURITY_STATUS;
	CHECK_EQ(apdu(pin, sizeof(pin)), SW_SECURITY_STATUS);
	CHECK(all_zero(msg_start + HEADER, sizeof(pin)));
	exchange(ICC_POWER_ON, NULL, 0, DATA_BLOCK, &ans);
	CHECK_EQ(apdu(pin, sizeof(pin)), SW_INS_NOT_SUPPORTED);
	CHECK(all_zero(msg_start + HEADER, sizeof(pin)));
	/* A malformed one */
	CHECK_EQ(apdu(pin, sizeof(pin) - 1), SW_WRONG_LENGTH);
	CHECK(all_zero(msg_start + HEADER, sizeof(pin)));
}

TEST(chain_is_kept_until_its_end_and_then_wiped)
{
	uint8_t cmd[5 + 255] = { 0x10, 0xdb, 0x3f, 0xff, 255 };

	setup_selected();
	find_buffers();

	/* Two parts: their data is collected at the start of the buffer */
	memcpy(cmd + 5, pattern, 255);
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_MEM(msg_start, pattern, 255);
	CHECK(all_zero(msg_start + 255, HEADER + 5));
	memcpy(cmd + 5, pattern + 255, 255);
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_MEM(msg_start, pattern, 510);
	CHECK(all_zero(msg_start + 510, HEADER + 5));
	CHECK_EQ(oath.calls, 1);

	/* The last part: the applet gets all of it, then nothing is left */
	cmd[0] = 0x00;
	cmd[4] = 90;
	memcpy(cmd + 5, pattern + 510, 90);
	CHECK_EQ(apdu(cmd, 5 + 90), SW_OK);
	CHECK_EQ(oath.calls, 2);
	CHECK_EQ(oath.cmd.lc, 600);
	CHECK_MEM(oath.data, pattern, 600);
	CHECK(all_zero(msg_start, 510 + HEADER + 5 + 90));

	/* A chain that is given up: by another command */
	cmd[0] = 0x10;
	cmd[4] = 255;
	memcpy(cmd + 5, pattern, 255);
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_MEM(msg_start, pattern, 255);
	cmd[1] = 0xda;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_LAST_COMMAND_EXPECTED);
	CHECK(all_zero(msg_start, 255 + HEADER + sizeof(cmd)));
	/* By switching the card off */
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_MEM(msg_start, pattern, 255);
	CHECK(exchange(ICC_POWER_OFF, NULL, 0, SLOT_STATUS, &ans));
	CHECK(all_zero(msg_start, 255));
}

TEST(half_received_message_is_wiped)
{
	static uint8_t ext[7 + 600] = { 0x00, 0xdb, 0x3f, 0xff, 0, 0x02, 0x58 };
	uint8_t msg[HEADER + sizeof(ext)] = { XFR_BLOCK, 0x5f, 0x02 };

	setup_selected();
	find_buffers();
	memcpy(ext + 7, pattern, 600);
	memcpy(msg + HEADER, ext, sizeof(ext));

	/* The transfer ends early */
	msg[6] = ++seq_no;
	host_send_raw(msg, 300, false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.status, 0x40);
	CHECK(all_zero(msg_start, 300));

	/* The host aborts in the middle */
	msg[6] = ++seq_no;
	host_send_raw(msg, 256, false);
	ccid_task();
	CHECK(!all_zero(msg_start, 256));
	mock_usb_host_ccid_abort(0, 0x21);
	ccid_task();
	CHECK(all_zero(msg_start, 256));
	CHECK(host_idle());
}

TEST(response_is_wiped_once_it_has_been_fetched)
{
	static const uint8_t cmd[] = { 0x00, 0xcb, 0x3f, 0xff, 0x00 };

	setup_selected();
	find_buffers();

	reply_len = 200;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK(reply_is(0, 200));
	CHECK(all_zero(resp_start, CCID_RESP_MAX));

	/* A response that is fetched in parts stays until the last one */
	reply_len = 600;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), 0x6100);
	CHECK(reply_is(0, 256));
	CHECK(!all_zero(resp_start + 256, 344));
	CHECK_EQ(get_response(0), 0x6158);
	CHECK(reply_is(256, 256));
	CHECK(!all_zero(resp_start + 512, 88));
	CHECK_EQ(get_response(0x58), SW_OK);
	CHECK(reply_is(512, 88));
	CHECK(all_zero(resp_start, CCID_RESP_MAX));

	/* Or until the host turns to something else, or switches off */
	CHECK_EQ(apdu(cmd, sizeof(cmd)), 0x6100);
	reply_len = 0;
	CHECK_EQ(apdu(cmd, 4), SW_OK);
	CHECK(all_zero(resp_start, CCID_RESP_MAX));
	reply_len = 600;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), 0x6100);
	CHECK(!all_zero(resp_start, CCID_RESP_MAX));
	CHECK(exchange(ICC_POWER_OFF, NULL, 0, SLOT_STATUS, &ans));
	CHECK(all_zero(resp_start, CCID_RESP_MAX));
}

/* Time extension and abort */

TEST(time_extension_once_per_second)
{
	static const uint8_t cmd[] = { 0x00, 0x47, 0x80, 0x00, 0x00 };
	uint8_t seq;

	setup_selected();
	mode = MODE_WORK;
	reply_len = 5;
	seq = host_send(XFR_BLOCK, cmd, sizeof(cmd));
	ccid_task();

	/* After 1 s and 2 s of the 2.5 s */
	for (int i = 0; i < 2; i++) {
		CHECK(host_recv(&ans));
		CHECK_EQ(ans.type, DATA_BLOCK);
		CHECK_EQ(ans.seq, seq);
		CHECK_EQ(ans.status, 0x80);
		CHECK_EQ(ans.error, 1);
		CHECK_EQ(ans.len, 0);
		CHECK_EQ(ans.packets, 1);
	}
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.seq, seq);
	CHECK_EQ(ans.status, 0x00);
	CHECK_EQ(ans.len, 7);
	CHECK(host_idle());
}

/* The next message is a time extension request with this multiplier */
static void expect_extension(uint8_t seq, uint8_t multiplier)
{
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, DATA_BLOCK);
	CHECK_EQ(ans.seq, seq);
	CHECK_EQ(ans.status, 0x80);
	CHECK_EQ(ans.error, multiplier);
	CHECK_EQ(ans.param, 0);
	CHECK_EQ(ans.len, 0);
	CHECK_EQ(ans.packets, 1);
}

TEST(extend_sends_at_once_with_the_multiplier)
{
	static const uint8_t cmd[] = { 0x00, 0x2a, 0x9e, 0x9a, 0x00 };
	static const uint8_t mult[] = { 1, 2, 4, 255, 0 };
	uint8_t seq;

	setup_selected();
	mode = MODE_EXTEND;
	reply_len = 5;
	for (size_t i = 0; i < sizeof(mult); i++) {
		uint32_t before = millis();

		extend_mult = mult[i];
		seq = host_send(XFR_BLOCK, cmd, sizeof(cmd));
		ccid_task();
		/* No time has passed since the command arrived; 0 means 1 */
		CHECK_EQ(millis(), before);
		expect_extension(seq, mult[i] ? mult[i] : 1);
		CHECK(host_recv(&ans));
		CHECK_EQ(ans.seq, seq);
		CHECK_EQ(ans.status, 0x00);
		CHECK_EQ(ans.len, 7);
		CHECK(host_idle());
	}
}

TEST(extend_starts_the_second_of_keepalive_anew)
{
	static const uint8_t cmd[] = { 0x00, 0x2a, 0x9e, 0x9a, 0x00 };
	uint8_t seq;

	setup_selected();
	mode = MODE_EXTEND_MIXED;
	reply_len = 5;
	seq = host_send(XFR_BLOCK, cmd, sizeof(cmd));
	ccid_task();
	expect_extension(seq, 1);
	expect_extension(seq, 3);
	expect_extension(seq, 1);
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.status, 0x00);
	CHECK_EQ(ans.len, 7);
	CHECK(host_idle());
}

TEST(extend_gives_up_when_the_host_does_not_fetch)
{
	static const uint8_t cmd[] = { 0x00, 0x2a, 0x9e, 0x9a, 0x00 };
	uint32_t before;

	setup_selected();
	mode = MODE_EXTEND_BUSY;
	reply_len = 5;
	before = millis();
	host_send(XFR_BLOCK, cmd, sizeof(cmd));
	ccid_task();
	CHECK_EQ(millis() - before, CCID_SEND_TIMEOUT_MS);
	/* Only the answer */
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.status, 0x00);
	CHECK_EQ(ans.len, 7);
	CHECK(host_idle());
}

TEST(keepalive_outside_a_command_does_nothing)
{
	setup_selected();
	mock_time_advance(5000);
	ccid_keepalive();
	ccid_keepalive();
	ccid_extend(2);
	CHECK(host_idle());

	/* And does not take an abort away from the main loop */
	mock_usb_host_ccid_abort(0, 3);
	ccid_keepalive();
	CHECK(exchange(GET_SLOT_STATUS, NULL, 0, SLOT_STATUS, &ans));
	CHECK_EQ(ans.status, 0x40);
	CHECK_EQ(ans.error, 0xff);
}

TEST(user_confirms)
{
	static const uint8_t cmd[] = { 0x00, 0x2a, 0x9e, 0x9a, 0x00 };

	setup_selected();
	mode = MODE_CONFIRM;
	reply_len = 8;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK(reply_is(0, 8));
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_EQ(confirm_answer, UI_YES);
}

TEST(abort_sequence)
{
	static const uint8_t cmd[] = { 0x00, 0x01, 0x00, 0x00 };
	uint8_t msg[HEADER] = { ABORT, 0, 0, 0, 0, 0, 0x33 };

	setup_selected();

	/* The message alone has nothing to abort */
	CHECK(exchange(ABORT, NULL, 0, SLOT_STATUS, &ans));
	CHECK_EQ(ans.status, 0x00);

	/* After the control request everything fails ... */
	mock_usb_host_ccid_abort(0, 0x33);
	CHECK(exchange(XFR_BLOCK, cmd, sizeof(cmd), DATA_BLOCK, &ans));
	CHECK_EQ(ans.status, 0x40);
	CHECK_EQ(ans.error, 0xff);
	CHECK(exchange(GET_SLOT_STATUS, NULL, 0, SLOT_STATUS, &ans));
	CHECK_EQ(ans.status, 0x40);
	CHECK_EQ(ans.error, 0xff);
	/* ... also an Abort with another number ... */
	msg[6] = 0x34;
	host_send_raw(msg, sizeof(msg), false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.status, 0x40);
	CHECK_EQ(ans.error, 0xff);
	CHECK_EQ(oath.calls, 0);

	/* ... until the Abort with the number of the request */
	msg[6] = 0x33;
	host_send_raw(msg, sizeof(msg), false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, SLOT_STATUS);
	CHECK_EQ(ans.seq, 0x33);
	CHECK_EQ(ans.status, 0x00);
	CHECK_EQ(ans.error, 0);

	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.calls, 1);
	CHECK(host_idle());
}

TEST(abort_drops_a_half_received_message)
{
	static const uint8_t cmd[] = { 0x00, 0x01, 0x00, 0x00 };
	uint8_t msg[64] = { XFR_BLOCK, 200, 0, 0, 0, 0, 1 };
	uint8_t abort_msg[HEADER] = { ABORT, 0, 0, 0, 0, 0, 2 };

	setup_selected();
	mock_usb_host_ccid_send(msg, sizeof(msg));
	ccid_task();
	mock_usb_host_ccid_abort(0, 2);
	host_send_raw(abort_msg, sizeof(abort_msg), false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, SLOT_STATUS);
	CHECK_EQ(ans.seq, 2);
	CHECK_EQ(ans.status, 0x00);
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK_EQ(oath.calls, 1);
}

TEST(abort_ends_the_confirmation)
{
	static const uint8_t cmd[] = { 0x00, 0x2a, 0x9e, 0x9a, 0x00 };
	uint8_t abort_msg[HEADER] = { ABORT, 0, 0, 0, 0, 0, 0x44 };
	uint8_t seq;

	setup_selected();
	/* The user would say yes, but the host is faster */
	mode = MODE_ABORTED;
	reply_len = 300;
	mock_ui_push_answer(UI_YES);
	seq = host_send(XFR_BLOCK, cmd, sizeof(cmd));
	ccid_task();
	CHECK_EQ(oath.calls, 1);
	CHECK_EQ(confirm_answer, UI_TIMEOUT);
	CHECK_EQ(millis(), 0);

	/* The command fails instead of being answered */
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, DATA_BLOCK);
	CHECK_EQ(ans.seq, seq);
	CHECK_EQ(ans.status, 0x40);
	CHECK_EQ(ans.error, 0xff);
	CHECK_EQ(ans.len, 0);
	CHECK(host_idle());

	mode = MODE_PLAIN;
	CHECK(exchange(GET_SLOT_STATUS, NULL, 0, SLOT_STATUS, &ans));
	CHECK_EQ(ans.error, 0xff);
	host_send_raw(abort_msg, sizeof(abort_msg), false);
	ccid_task();
	CHECK(host_recv(&ans));
	CHECK_EQ(ans.type, SLOT_STATUS);
	CHECK_EQ(ans.status, 0x00);

	/* Nothing of the response is handed out later */
	CHECK_EQ(get_response(0), SW_CONDITIONS_NOT_SATISFIED);
}

TEST(answer_is_given_up_when_the_host_does_not_fetch)
{
	static const uint8_t cmd[] = { 0x00, 0x01, 0x00, 0x00, 0x00 };
	uint8_t packet[USB_PACKET_SIZE];

	setup_selected();
	reply_len = 200;
	host_send(XFR_BLOCK, cmd, sizeof(cmd));
	/* The first packet gets out, then the host stops reading */
	mock_usb_set_tx_busy_after(1);
	ccid_task();
	CHECK(millis() >= CCID_SEND_TIMEOUT_MS);
	CHECK(millis() < 2 * CCID_SEND_TIMEOUT_MS);
	mock_usb_set_tx_busy(false);
	CHECK_EQ(mock_usb_host_ccid_recv(packet), USB_PACKET_SIZE);
	CHECK(host_idle());

	/* The next command is answered in full */
	reply_len = 3;
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_OK);
	CHECK(reply_is(0, 3));
}

TEST(reconfiguration_resets_the_card)
{
	static const uint8_t cmd[] = { 0x00, 0x01, 0x00, 0x00 };
	uint8_t notify[USB_CCID_NOTIFY_SIZE];

	setup_selected();
	mock_usb_set_configured(false);
	ccid_task();
	CHECK_EQ(oath.deselects, 1);
	mock_usb_set_configured(true);
	ccid_task();
	CHECK_EQ(mock_usb_host_ccid_recv_notify(notify), 2);

	CHECK(exchange(GET_SLOT_STATUS, NULL, 0, SLOT_STATUS, &ans));
	CHECK_EQ(ans.status, 0x01);
	power_on();
	CHECK_EQ(apdu(cmd, sizeof(cmd)), SW_INS_NOT_SUPPORTED);
}

TEST_MAIN()
