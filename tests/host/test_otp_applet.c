/*
 * The management applet of the OTP slots: every command byte by byte,
 * through process() and, for the registration, through the CCID
 * transport.
 */
#include <stdlib.h>

#include "bearssl.h"

#include "apps/otp/otp.h"
#include "core/app.h"
#include "core/pin.h"
#include "core/store.h"
#include "core/time.h"
#include "transport/ccid.h"
#include "transport/kbd.h"
#include "test.h"

#define INS_PROGRAM 0x01
#define INS_DELETE 0x02
#define INS_SWAP 0x03
#define INS_SET_CODE 0x04
#define INS_STATUS 0x10
#define INS_VERIFY 0x20
#define INS_CALCULATE 0x30

static const uint8_t aid[] = { 0xf0, 0x4d, 0x4b, 0x45, 0x59, 0x4f, 0x54, 0x50 };

static uint8_t resp[CCID_RESP_MAX];
static uint16_t resp_len;

static uint16_t apdu(uint8_t ins, uint8_t p1, uint8_t p2, const void *data,
		uint16_t lc)
{
	/* A copy on the heap, so that reading past the data is caught */
	uint8_t *copy = malloc(lc ? lc : 1);
	apdu_t cmd = { 0x00, ins, p1, p2, copy, lc, 256 };
	uint16_t sw;

	if (lc)
		memcpy(copy, data, lc);
	memset(resp, 0xcc, sizeof(resp));
	resp_len = 0xffff;
	sw = applet_otp.process(&cmd, resp, sizeof(resp), &resp_len);
	free(copy);
	return sw;
}

static void start(void)
{
	otp_init();
	applet_otp.select();
}

/* A slot description as the PROGRAM command takes it */
static uint16_t wire(uint8_t *out, uint8_t type, uint8_t flags, uint8_t digits,
		uint64_t counter, const void *prefix, uint8_t prefix_len,
		const void *secret, uint8_t secret_len)
{
	out[0] = type;
	out[1] = flags;
	out[2] = digits;
	out[3] = prefix_len;
	out[4] = secret_len;
	for (int i = 0; i < 8; i++)
		out[5 + i] = (counter >> (8 * (7 - i))) & 0xff;
	memcpy(out + 13, prefix, prefix_len);
	memcpy(out + 13 + prefix_len, secret, secret_len);
	return 13 + prefix_len + secret_len;
}

static const char rfc_key[] = "12345678901234567890";

/* PROGRAM of a HOTP slot with the RFC 4226 key, answered with yes */
static uint16_t program_hotp(uint8_t slot, uint64_t counter)
{
	uint8_t d[OTP_WIRE_MAX];
	uint16_t n = wire(d, OTP_TYPE_HOTP, 0, 6, counter, "", 0, rfc_key, 20);

	mock_ui_push_answer(UI_YES);
	return apdu(INS_PROGRAM, slot, 0, d, n);
}

/* The same without an answer waiting: for when nobody may be asked */
static uint16_t program_unasked(uint8_t slot)
{
	uint8_t d[OTP_WIRE_MAX];
	uint16_t n = wire(d, OTP_TYPE_HOTP, 0, 6, 0, "", 0, rfc_key, 20);
	int asked = mock_ui_confirm_count();
	uint16_t sw = apdu(INS_PROGRAM, slot, 0, d, n);

	CHECK_EQ(mock_ui_confirm_count(), asked);
	return sw;
}

static uint16_t program_static(uint8_t slot, const char *pw)
{
	uint8_t d[OTP_WIRE_MAX];
	uint16_t n = wire(d, OTP_TYPE_STATIC, 0, 0, 0, "", 0, pw, strlen(pw));

	mock_ui_push_answer(UI_YES);
	return apdu(INS_PROGRAM, slot, 0, d, n);
}

/* What a long press types, as text of a US keyboard (letters, digits) */
static const char *press(uint8_t slot)
{
	static char text[128];
	uint8_t r[USB_KBD_REPORT_SIZE], prev = 0;
	int n = 0;

	mock_time_advance(2000);
	otp_tick();
	otp_button_event(slot);
	while (mock_usb_host_kbd_recv(r) && n < 127) {
		if (r[2] && r[2] != prev) {
			if (r[2] >= 0x04 && r[2] <= 0x1d)
				text[n++] = 'a' + (r[2] - 0x04);
			else if (r[2] >= 0x1e && r[2] <= 0x27)
				text[n++] = "1234567890"[r[2] - 0x1e];
			else
				text[n++] = '?';
		}
		prev = r[2];
	}
	text[n] = '\0';
	return text;
}

static void check_resp(const void *expect, uint16_t len)
{
	CHECK_EQ(resp_len, len);
	if (resp_len == len)
		CHECK_MEM(resp, expect, len);
}

/* Selection and status */

TEST(applet_is_registered)
{
	CHECK(ccid_applet_find(aid, sizeof(aid)) == &applet_otp);
	CHECK_EQ(applet_otp.aid_len, 8);
	CHECK_MEM(applet_otp.aid, aid, 8);
	/* A proprietary, unregistered RID */
	CHECK_EQ(applet_otp.aid[0] & 0xf0, 0xf0);
}

TEST(select_and_status_through_ccid)
{
	static const uint8_t power_on[10] = { 0x62, 0, 0, 0, 0, 0, 1 };
	static const uint8_t select[] = {
		0x6f, 13, 0, 0, 0, 0, 2, 0, 0, 0,
		0x00, 0xa4, 0x04, 0x00, 0x08,
		0xf0, 0x4d, 0x4b, 0x45, 0x59, 0x4f, 0x54, 0x50,
	};
	static const uint8_t status[] = {
		0x6f, 5, 0, 0, 0, 0, 3, 0, 0, 0,
		0x00, 0x10, 0x00, 0x00, 0x00,
	};
	static const uint8_t expect[] = {
		0x80, 14, 0, 0, 0, 0, 0, 0, 0, 0,
		0x01, 0x00, 0x00, 0x02,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x90, 0x00,
	};
	uint8_t packet[USB_PACKET_SIZE];

	otp_init();
	ccid_init();
	ccid_task();
	while (mock_usb_host_ccid_recv_notify(packet) >= 0)
		;
	mock_usb_host_ccid_send(power_on, sizeof(power_on));
	ccid_task();
	CHECK(mock_usb_host_ccid_recv(packet) > 0);

	mock_usb_host_ccid_send(select, sizeof(select));
	ccid_task();
	CHECK_EQ(mock_usb_host_ccid_recv(packet), sizeof(expect));
	packet[6] = 0;
	CHECK_MEM(packet, expect, sizeof(expect));

	mock_usb_host_ccid_send(status, sizeof(status));
	ccid_task();
	CHECK_EQ(mock_usb_host_ccid_recv(packet), sizeof(expect));
	packet[6] = 0;
	CHECK_MEM(packet, expect, sizeof(expect));
}

TEST(status_of_empty_slots)
{
	static const uint8_t expect[] = {
		0x01, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0,
	};

	start();
	CHECK_EQ(apdu(INS_STATUS, 0, 0, NULL, 0), SW_OK);
	check_resp(expect, sizeof(expect));
	CHECK_EQ(apdu(0xa4, 0x04, 0, aid, sizeof(aid)), SW_OK);
	check_resp(expect, sizeof(expect));
	CHECK_EQ(mock_ui_confirm_count(), 0);
}

TEST(status_shows_type_flags_and_prefix_but_no_secret)
{
	static const uint8_t pub[6] = { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 };
	static const uint8_t secret[22] = {
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
		0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
		0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
	};
	static const uint8_t expect[] = {
		0x01, 0x00, 0x00, 0x02,
		OTP_TYPE_HOTP, OTP_FLAG_ENTER | OTP_FLAG_KEYPAD, 8, 3,
		'a', 'b', 'c',
		OTP_TYPE_AES, OTP_FLAG_ENTER, 0, 6,
		0xde, 0xad, 0xbe, 0xef, 0x00, 0x01,
	};
	uint8_t d[OTP_WIRE_MAX];
	uint16_t n;

	start();
	n = wire(d, OTP_TYPE_HOTP, OTP_FLAG_ENTER | OTP_FLAG_KEYPAD, 8,
			0x0102030405060708ULL, "abc", 3, rfc_key, 20);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, n), SW_OK);
	CHECK_EQ(resp_len, 0);
	n = wire(d, OTP_TYPE_AES, OTP_FLAG_ENTER, 0, 0x1234, pub, 6, secret,
			22);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_PROGRAM, 2, 0, d, n), SW_OK);

	CHECK_EQ(apdu(INS_STATUS, 0, 0, NULL, 0), SW_OK);
	check_resp(expect, sizeof(expect));
	/* Nothing behind the answer either */
	CHECK_EQ(resp[sizeof(expect)], 0xcc);
}

TEST(status_marks_a_damaged_record)
{
	static const uint8_t expect[] = {
		0x01, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0xff, 0, 0, 0,
	};

	start();
	CHECK_EQ(store_write(OTP_ID_SLOT(1), "\x07junk", 5), 0);
	CHECK_EQ(apdu(INS_STATUS, 0, 0, NULL, 0), SW_OK);
	check_resp(expect, sizeof(expect));
}

TEST(status_parameters)
{
	start();
	CHECK_EQ(apdu(INS_STATUS, 1, 0, NULL, 0), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_STATUS, 0, 1, NULL, 0), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_STATUS, 0, 0, "x", 1), SW_WRONG_LENGTH);
	CHECK_EQ(apdu(0xa4, 0x00, 0, aid, sizeof(aid)), SW_WRONG_P1P2);
	CHECK_EQ(resp_len, 0);
}

TEST(unknown_instruction_and_class)
{
	apdu_t cmd = { 0x80, INS_STATUS, 0, 0, NULL, 0, 0 };

	start();
	CHECK_EQ(apdu(0x05, 0, 0, NULL, 0), SW_INS_NOT_SUPPORTED);
	CHECK_EQ(apdu(0xff, 0, 0, NULL, 0), SW_INS_NOT_SUPPORTED);
	CHECK_EQ(resp_len, 0);
	CHECK_EQ(applet_otp.process(&cmd, resp, sizeof(resp), &resp_len),
			SW_CLA_NOT_SUPPORTED);
	CHECK_EQ(resp_len, 0);
}

/* Programming */

TEST(program_asks_and_then_types)
{
	start();
	CHECK_EQ(program_hotp(1, 0), SW_OK);
	CHECK_EQ(resp_len, 0);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_STR(mock_ui_last_confirm(), "PROGRAM OTP 1?");
	CHECK_STR(press(1), "755224");
	CHECK_STR(press(1), "287082");

	CHECK_EQ(program_static(2, "hello"), SW_OK);
	CHECK_STR(mock_ui_last_confirm(), "PROGRAM OTP 2?");
	CHECK_STR(press(2), "hello");
}

TEST(program_declined_changes_nothing)
{
	uint8_t d[OTP_WIRE_MAX];
	uint16_t n = wire(d, OTP_TYPE_STATIC, 0, 0, 0, "", 0, "newpw", 5);

	start();
	CHECK_EQ(program_static(1, "oldpw"), SW_OK);

	mock_ui_push_answer(UI_NO);
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, n), 0x6985);
	CHECK_EQ(resp_len, 0);
	CHECK_STR(press(1), "oldpw");
	CHECK(!mock_flash_contains("newpw", 5));

	/* The same into an empty slot */
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(apdu(INS_PROGRAM, 2, 0, d, n), 0x6985);
	CHECK_EQ(store_read(OTP_ID_SLOT(1), NULL, 0), STORE_ERR_NOT_FOUND);
}

TEST(program_timeout_changes_nothing)
{
	uint8_t d[OTP_WIRE_MAX];
	uint16_t n = wire(d, OTP_TYPE_STATIC, 0, 0, 0, "", 0, "newpw", 5);
	uint32_t before;

	start();
	CHECK_EQ(program_static(1, "oldpw"), SW_OK);
	before = millis();
	/* No answer queued: the question times out after 30 s */
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, n), 0x6600);
	CHECK_EQ(millis() - before, 30000);
	CHECK_STR(press(1), "oldpw");
}

TEST(program_replaces_and_wipes_the_old_secret)
{
	start();
	CHECK_EQ(program_static(1, "firstpassword"), SW_OK);
	CHECK(mock_flash_contains("firstpassword", 13));
	CHECK_EQ(program_static(1, "second"), SW_OK);
	CHECK(!mock_flash_contains("firstpassword", 13));
	CHECK_STR(press(1), "second");
}

TEST(program_rejects_bad_requests_without_asking)
{
	uint8_t d[OTP_WIRE_MAX + 8];
	uint16_t n = wire(d, OTP_TYPE_HOTP, 0, 6, 0, "", 0, rfc_key, 20);

	start();
	CHECK_EQ(apdu(INS_PROGRAM, 0, 0, d, n), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_PROGRAM, 3, 0, d, n), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_PROGRAM, 1, 1, d, n), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, n - 1), SW_WRONG_DATA);
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, n + 1), SW_WRONG_DATA);
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, 0), SW_WRONG_DATA);
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, 12), SW_WRONG_DATA);
	d[2] = 7;
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, n), SW_WRONG_DATA);
	d[2] = 6;
	d[0] = 9;
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, n), SW_WRONG_DATA);
	d[0] = OTP_TYPE_EMPTY;
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, n), SW_WRONG_DATA);
	CHECK_EQ(mock_ui_confirm_count(), 0);
	CHECK_EQ(store_read(OTP_ID_SLOT(0), NULL, 0), STORE_ERR_NOT_FOUND);
}

TEST(program_reports_a_failing_store)
{
	uint8_t d[OTP_WIRE_MAX];
	uint16_t n = wire(d, OTP_TYPE_STATIC, 0, 0, 0, "", 0, "pw", 2);

	start();
	mock_ui_push_answer(UI_YES);
	mock_flash_fail_next(1000);
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, n), 0x6581);
	mock_flash_fail_next(0);
}

TEST(program_all_types)
{
	uint8_t d[OTP_WIRE_MAX];
	uint8_t secret[64];
	uint16_t n;

	memset(secret, 'k', sizeof(secret));
	start();

	n = wire(d, OTP_TYPE_STATIC, OTP_FLAG_ENTER, 0, 0, "", 0, secret, 64);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, n), SW_OK);
	n = wire(d, OTP_TYPE_HOTP, OTP_FLAG_KEYPAD, 8, 5, "0123456789abcdef",
			16, secret, 64);
	CHECK_EQ(n, OTP_WIRE_MAX);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_PROGRAM, 1, 0, d, n), SW_OK);
	n = wire(d, OTP_TYPE_AES, 0, 0, 0, secret, 16, secret, 22);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_PROGRAM, 2, 0, d, n), SW_OK);
	n = wire(d, OTP_TYPE_HMAC, OTP_FLAG_BUTTON, 0, 0, "", 0, secret, 20);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_PROGRAM, 2, 0, d, n), SW_OK);
	CHECK_EQ(mock_ui_confirm_count(), 4);
}

/* Deleting */

TEST(delete_slot)
{
	static const uint8_t expect[] = {
		0x01, 0x00, 0x00, 0x02, 0, 0, 0, 0,
		OTP_TYPE_STATIC, 0, 0, 0,
	};

	start();
	CHECK_EQ(program_hotp(1, 0), SW_OK);
	CHECK_EQ(program_static(2, "keepme"), SW_OK);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_DELETE, 1, 0, NULL, 0), SW_OK);
	CHECK_EQ(resp_len, 0);
	CHECK_STR(mock_ui_last_confirm(), "DELETE OTP 1?");
	CHECK(!mock_flash_contains(rfc_key, 20));
	CHECK_EQ(apdu(INS_STATUS, 0, 0, NULL, 0), SW_OK);
	check_resp(expect, sizeof(expect));
	CHECK_STR(press(1), "");
	CHECK_STR(mock_ui_text(), "EMPTY");
	CHECK_STR(press(2), "keepme");
}

TEST(delete_declined_or_timed_out)
{
	start();
	CHECK_EQ(program_hotp(1, 0), SW_OK);
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(apdu(INS_DELETE, 1, 0, NULL, 0), 0x6985);
	CHECK_EQ(apdu(INS_DELETE, 1, 0, NULL, 0), 0x6600);
	CHECK_STR(press(1), "755224");
}

TEST(delete_parameters)
{
	int asked;

	start();
	CHECK_EQ(program_hotp(1, 0), SW_OK);
	asked = mock_ui_confirm_count();
	/* An empty slot: nothing to ask */
	CHECK_EQ(apdu(INS_DELETE, 2, 0, NULL, 0), 0x6a88);
	CHECK_EQ(apdu(INS_DELETE, 0, 0, NULL, 0), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_DELETE, 3, 0, NULL, 0), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_DELETE, 1, 2, NULL, 0), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_DELETE, 1, 0, "x", 1), SW_WRONG_LENGTH);
	CHECK_EQ(mock_ui_confirm_count(), asked);
}

/* Swapping */

TEST(swap_slots)
{
	static const uint8_t before[] = {
		0x01, 0x00, 0x00, 0x02,
		OTP_TYPE_HOTP, 0, 6, 0, OTP_TYPE_STATIC, 0, 0, 0,
	};
	static const uint8_t after[] = {
		0x01, 0x00, 0x00, 0x02,
		OTP_TYPE_STATIC, 0, 0, 0, OTP_TYPE_HOTP, 0, 6, 0,
	};

	start();
	CHECK_EQ(program_hotp(1, 0), SW_OK);
	CHECK_EQ(program_static(2, "static"), SW_OK);
	CHECK_EQ(apdu(INS_STATUS, 0, 0, NULL, 0), SW_OK);
	check_resp(before, sizeof(before));
	CHECK_STR(press(1), "755224");

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_SWAP, 0, 0, NULL, 0), SW_OK);
	CHECK_EQ(resp_len, 0);
	CHECK_STR(mock_ui_last_confirm(), "SWAP OTP 1 AND 2?");
	CHECK_EQ(apdu(INS_STATUS, 0, 0, NULL, 0), SW_OK);
	check_resp(after, sizeof(after));
	CHECK_STR(press(1), "static");
	/* The counter came along */
	CHECK_STR(press(2), "287082");

	/* Programming and deleting act on the slot as it is numbered now */
	CHECK_EQ(program_static(1, "other"), SW_OK);
	CHECK_STR(press(1), "other");
	CHECK_STR(press(2), "359152");
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_DELETE, 2, 0, NULL, 0), SW_OK);
	CHECK_STR(press(1), "other");
	CHECK_STR(press(2), "");

	/* And back */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_SWAP, 0, 0, NULL, 0), SW_OK);
	CHECK_STR(press(2), "other");
}

TEST(swap_declined_or_timed_out)
{
	start();
	CHECK_EQ(program_hotp(1, 0), SW_OK);
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(apdu(INS_SWAP, 0, 0, NULL, 0), 0x6985);
	CHECK_EQ(apdu(INS_SWAP, 0, 0, NULL, 0), 0x6600);
	CHECK_STR(press(1), "755224");
}

TEST(swap_parameters)
{
	start();
	CHECK_EQ(apdu(INS_SWAP, 1, 0, NULL, 0), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_SWAP, 0, 1, NULL, 0), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_SWAP, 0, 0, "x", 1), SW_WRONG_LENGTH);
	CHECK_EQ(mock_ui_confirm_count(), 0);
}

/* The access code */

static void set_code(const char *code)
{
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_SET_CODE, 0, 0, code, strlen(code)), SW_OK);
}

TEST(access_code_protects_every_write)
{
	static const uint8_t locked[] = {
		0x01, 0x01, 0x08, 0x02, OTP_TYPE_HOTP, 0, 6, 0, 0, 0, 0, 0,
	};
	static const uint8_t open[] = {
		0x01, 0x02, 0x08, 0x02, OTP_TYPE_HOTP, 0, 6, 0, 0, 0, 0, 0,
	};
	int asked;

	start();
	CHECK_EQ(program_hotp(1, 0), SW_OK);
	set_code("sesame");
	CHECK_STR(mock_ui_last_confirm(), "SET OTP CODE?");
	CHECK_EQ(resp_len, 0);
	/* The code itself is not in flash */
	CHECK(!mock_flash_contains("sesame", 6));
	asked = mock_ui_confirm_count();

	CHECK_EQ(apdu(INS_STATUS, 0, 0, NULL, 0), SW_OK);
	check_resp(locked, sizeof(locked));

	/* Setting it does not count as presenting it */
	CHECK_EQ(program_unasked(2), SW_SECURITY_STATUS);
	CHECK_EQ(apdu(INS_DELETE, 1, 0, NULL, 0), SW_SECURITY_STATUS);
	CHECK_EQ(apdu(INS_SWAP, 0, 0, NULL, 0), SW_SECURITY_STATUS);
	CHECK_EQ(apdu(INS_SET_CODE, 0, 0, "other1", 6), SW_SECURITY_STATUS);
	CHECK_EQ(apdu(INS_SET_CODE, 0, 0, NULL, 0), SW_SECURITY_STATUS);
	/* And nobody was asked */
	CHECK_EQ(mock_ui_confirm_count(), asked);
	CHECK_EQ(store_read(OTP_ID_SLOT(1), NULL, 0), STORE_ERR_NOT_FOUND);

	/* Typing needs no code */
	CHECK_STR(press(1), "755224");

	CHECK_EQ(apdu(INS_VERIFY, 0, 0, NULL, 0), 0x63c8);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "sesame", 6), SW_OK);
	CHECK_EQ(resp_len, 0);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, NULL, 0), SW_OK);
	CHECK_EQ(apdu(INS_STATUS, 0, 0, NULL, 0), SW_OK);
	check_resp(open, sizeof(open));

	/* Still asked on the badge for every write */
	CHECK_EQ(program_static(2, "two"), SW_OK);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_SWAP, 0, 0, NULL, 0), SW_OK);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_DELETE, 1, 0, NULL, 0), SW_OK);
	CHECK_EQ(mock_ui_confirm_count(), asked + 3);
	CHECK_EQ(apdu(INS_SWAP, 0, 0, NULL, 0), 0x6600);
}

TEST(access_code_is_forgotten_on_deselect)
{
	start();
	set_code("sesame");
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "sesame", 6), SW_OK);
	applet_otp.deselect();
	applet_otp.select();
	CHECK_EQ(program_unasked(1), SW_SECURITY_STATUS);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "sesame", 6), SW_OK);
	CHECK_EQ(program_hotp(1, 0), SW_OK);
}

TEST(wrong_access_code_counts_down_and_blocks)
{
	static const uint8_t blocked[] = {
		0x01, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0,
	};

	start();
	set_code("sesame");
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "sesamf", 6), 0x63c7);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "Sesame", 6), 0x63c6);
	/* A right one gives all tries back */
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "sesame", 6), SW_OK);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "wrong!", 6), 0x63c7);
	/* A wrong one also ends the session */
	CHECK_EQ(program_unasked(1), SW_SECURITY_STATUS);
	/* Lengths that cannot be right cost nothing */
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "abc", 3), 0x63c7);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0,
			"123456789012345678901234567890123", 33), 0x63c7);
	for (int left = 6; left >= 1; left--)
		CHECK_EQ(apdu(INS_VERIFY, 0, 0, "wrong!", 6), 0x63c0 | left);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "wrong!", 6), 0x6983);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "sesame", 6), 0x6983);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, NULL, 0), 0x6983);
	CHECK_EQ(program_unasked(1), SW_SECURITY_STATUS);
	CHECK_EQ(apdu(INS_STATUS, 0, 0, NULL, 0), SW_OK);
	check_resp(blocked, sizeof(blocked));
}

TEST(access_code_survives_a_reset)
{
	start();
	set_code("sesame");
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "sesame", 6), SW_OK);
	store_init();
	otp_init();
	applet_otp.deselect();
	applet_otp.select();
	CHECK_EQ(program_unasked(1), SW_SECURITY_STATUS);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "nope!!", 6), 0x63c7);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "sesame", 6), SW_OK);
	CHECK_EQ(program_hotp(1, 0), SW_OK);
}

TEST(access_code_change_and_removal)
{
	start();
	set_code("first1");
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "first1", 6), SW_OK);
	set_code("second-code");
	/* The new code has to be presented before the next write */
	CHECK_EQ(program_unasked(1), SW_SECURITY_STATUS);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "first1", 6), 0x63c7);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "second-code", 11), SW_OK);

	/* Declined: stays */
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(apdu(INS_SET_CODE, 0, 0, NULL, 0), 0x6985);
	CHECK_EQ(apdu(INS_SET_CODE, 0, 0, "third3", 6), 0x6600);
	applet_otp.deselect();
	applet_otp.select();
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "second-code", 11), SW_OK);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_SET_CODE, 0, 0, NULL, 0), SW_OK);
	CHECK_STR(mock_ui_last_confirm(), "REMOVE OTP CODE?");
	CHECK_EQ(store_read(OTP_ID_ACCESS, NULL, 0), STORE_ERR_NOT_FOUND);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, NULL, 0), SW_OK);
	CHECK_EQ(program_hotp(1, 0), SW_OK);
	/* Nothing to present any more */
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, "second-code", 11), 0x6985);
}

TEST(access_code_length_limits)
{
	char code[40];

	memset(code, 'c', sizeof(code));
	start();
	CHECK_EQ(apdu(INS_SET_CODE, 0, 0, code, 3), SW_WRONG_LENGTH);
	CHECK_EQ(apdu(INS_SET_CODE, 0, 0, code, 33), SW_WRONG_LENGTH);
	CHECK_EQ(apdu(INS_SET_CODE, 1, 0, code, 6), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_SET_CODE, 0, 1, code, 6), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_VERIFY, 1, 0, code, 6), SW_WRONG_P1P2);
	CHECK_EQ(mock_ui_confirm_count(), 0);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_SET_CODE, 0, 0, code, 4), SW_OK);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, code, 4), SW_OK);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_SET_CODE, 0, 0, code, 32), SW_OK);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, code, 32), SW_OK);
	CHECK_EQ(apdu(INS_VERIFY, 0, 0, code, 31), 0x63c7);
}

/* Challenge-response */

static void program_hmac(uint8_t slot, uint8_t flags)
{
	uint8_t d[OTP_WIRE_MAX];
	uint16_t n = wire(d, OTP_TYPE_HMAC, flags, 0, 0, "", 0, rfc_key, 20);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_PROGRAM, slot, 0, d, n), SW_OK);
}

TEST(calculate_hmac_sha1)
{
	/* HMAC-SHA1("12345678901234567890", counter 0): RFC 4226 */
	static const uint8_t challenge[8] = { 0 };
	static const uint8_t expect[20] = {
		0xcc, 0x93, 0xcf, 0x18, 0x50, 0x8d, 0x94, 0x93, 0x4c, 0x64,
		0xb6, 0x5d, 0x8b, 0xa7, 0x66, 0x7f, 0xb7, 0xcd, 0xe4, 0xb0,
	};
	uint8_t long_challenge[64], mac[20];
	br_hmac_key_context kc;
	br_hmac_context hc;
	int asked;

	start();
	program_hmac(2, 0);
	asked = mock_ui_confirm_count();
	CHECK_EQ(apdu(INS_CALCULATE, 2, 0, challenge, 8), SW_OK);
	check_resp(expect, 20);
	CHECK_EQ(resp[20], 0xcc);
	CHECK_EQ(mock_ui_confirm_count(), asked);

	for (int i = 0; i < 64; i++)
		long_challenge[i] = i * 3;
	br_hmac_key_init(&kc, &br_sha1_vtable, rfc_key, 20);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, long_challenge, 64);
	br_hmac_out(&hc, mac);
	CHECK_EQ(apdu(INS_CALCULATE, 2, 0, long_challenge, 64), SW_OK);
	check_resp(mac, 20);
}

TEST(calculate_with_button)
{
	static const uint8_t challenge[8] = { 0 };
	static const uint8_t first[4] = { 0xcc, 0x93, 0xcf, 0x18 };

	start();
	program_hmac(1, OTP_FLAG_BUTTON);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(INS_CALCULATE, 1, 0, challenge, 8), SW_OK);
	CHECK_STR(mock_ui_last_confirm(), "OTP 1 RESPONSE?");
	CHECK_EQ(resp_len, 20);
	CHECK_MEM(resp, first, 4);

	mock_ui_push_answer(UI_NO);
	CHECK_EQ(apdu(INS_CALCULATE, 1, 0, challenge, 8), 0x6985);
	CHECK_EQ(resp_len, 0);
	CHECK_EQ(resp[0], 0xcc);
	CHECK_EQ(resp[1], 0xcc);
	CHECK_EQ(apdu(INS_CALCULATE, 1, 0, challenge, 8), 0x6600);
	CHECK_EQ(resp_len, 0);
}

TEST(calculate_needs_a_challenge_response_slot)
{
	uint8_t challenge[65] = { 0 };

	start();
	CHECK_EQ(apdu(INS_CALCULATE, 1, 0, challenge, 8), 0x6a88);
	CHECK_EQ(program_hotp(1, 0), SW_OK);
	/* The secret of another slot type cannot be used this way */
	CHECK_EQ(apdu(INS_CALCULATE, 1, 0, challenge, 8), 0x6985);
	CHECK_EQ(resp_len, 0);
	CHECK_EQ(program_static(2, "password"), SW_OK);
	CHECK_EQ(apdu(INS_CALCULATE, 2, 0, challenge, 8), 0x6985);
	CHECK_EQ(resp_len, 0);

	program_hmac(1, 0);
	CHECK_EQ(apdu(INS_CALCULATE, 1, 0, challenge, 0), SW_WRONG_LENGTH);
	CHECK_EQ(apdu(INS_CALCULATE, 1, 0, challenge, 65), SW_WRONG_LENGTH);
	CHECK_EQ(apdu(INS_CALCULATE, 0, 0, challenge, 8), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_CALCULATE, 3, 0, challenge, 8), SW_WRONG_P1P2);
	CHECK_EQ(apdu(INS_CALCULATE, 1, 1, challenge, 8), SW_WRONG_P1P2);
}

TEST(calculate_works_with_the_access_code_set)
{
	static const uint8_t challenge[8] = { 0 };

	start();
	program_hmac(1, 0);
	set_code("sesame");
	CHECK_EQ(apdu(INS_CALCULATE, 1, 0, challenge, 8), SW_OK);
	CHECK_EQ(resp_len, 20);
}

/* A write through the transport */

TEST(program_through_ccid)
{
	static const uint8_t power_on[10] = { 0x62, 0, 0, 0, 0, 0, 1 };
	static const uint8_t select[] = {
		0x6f, 13, 0, 0, 0, 0, 2, 0, 0, 0,
		0x00, 0xa4, 0x04, 0x00, 0x08,
		0xf0, 0x4d, 0x4b, 0x45, 0x59, 0x4f, 0x54, 0x50,
	};
	static const uint8_t declined[] = {
		0x80, 2, 0, 0, 0, 0, 3, 0, 0, 0, 0x69, 0x85,
	};
	static const uint8_t done[] = {
		0x80, 2, 0, 0, 0, 0, 3, 0, 0, 0, 0x90, 0x00,
	};
	uint8_t msg[10 + 5 + OTP_WIRE_MAX] = {
		0x6f, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0x00, INS_PROGRAM, 0x01, 0x00,
	};
	uint8_t packet[USB_PACKET_SIZE];
	uint16_t n;

	otp_init();
	ccid_init();
	ccid_task();
	mock_usb_host_ccid_send(power_on, sizeof(power_on));
	ccid_task();
	CHECK(mock_usb_host_ccid_recv(packet) > 0);
	mock_usb_host_ccid_send(select, sizeof(select));
	ccid_task();
	CHECK(mock_usb_host_ccid_recv(packet) > 0);

	n = wire(msg + 15, OTP_TYPE_STATIC, 0, 0, 0, "", 0, "pw", 2);
	msg[14] = n;
	msg[1] = 5 + n;

	mock_ui_push_answer(UI_NO);
	mock_usb_host_ccid_send(msg, 10 + 5 + n);
	ccid_task();
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_EQ(mock_usb_host_ccid_recv(packet), sizeof(declined));
	CHECK_MEM(packet, declined, sizeof(declined));
	CHECK_EQ(store_read(OTP_ID_SLOT(0), NULL, 0), STORE_ERR_NOT_FOUND);

	mock_ui_push_answer(UI_YES);
	mock_usb_host_ccid_send(msg, 10 + 5 + n);
	ccid_task();
	CHECK_EQ(mock_usb_host_ccid_recv(packet), sizeof(done));
	CHECK_MEM(packet, done, sizeof(done));
	CHECK_STR(press(1), "pw");
}

TEST_MAIN()
