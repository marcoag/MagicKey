/*
 * Typed one-time passwords: the buttons, the three formats and their
 * counters. The test plays a host with US layout and decodes the keyboard
 * reports back to text.
 */
#include "bearssl.h"

#include "apps/otp/otp.h"
#include "core/app.h"
#include "core/store.h"
#include "core/time.h"
#include "transport/kbd.h"
#include "test.h"

#define MAX_REPORTS 250

static uint8_t reports[MAX_REPORTS][USB_KBD_REPORT_SIZE];
static int report_count;

static void collect(void)
{
	report_count = 0;
	while (report_count < MAX_REPORTS &&
			mock_usb_host_kbd_recv(reports[report_count]))
		report_count++;
}

/* The character a key gives on a US keyboard with Num Lock on, 0 if none */
static char us_layout(uint8_t usage, bool shift)
{
	static const char plain[] = "1234567890\n\033\b\t -=[]\\\0;'`,./";
	static const char shifted[] = "!@#$%^&*()\n\033\b\t _+{}|\0:\"~<>?";

	if (usage >= 0x04 && usage <= 0x1d)
		return (shift ? 'A' : 'a') + (usage - 0x04);
	if (usage >= 0x1e && usage <= 0x38)
		return (shift ? shifted : plain)[usage - 0x1e];
	if (usage >= 0x59 && usage <= 0x62 && !shift)
		return "1234567890"[usage - 0x59];
	return 0;
}

/* What the host makes of everything typed since the last call */
static const char *typed(void)
{
	static char text[MAX_REPORTS + 1];
	uint8_t prev = 0;
	int n = 0;

	collect();
	for (int i = 0; i < report_count; i++) {
		const uint8_t *r = reports[i];

		CHECK_EQ(r[0] & ~KBD_MOD_LSHIFT, 0);
		CHECK_EQ(r[1], 0);
		for (int k = 3; k < USB_KBD_REPORT_SIZE; k++)
			CHECK_EQ(r[k], 0);
		if (r[2] && r[2] != prev) {
			char c = us_layout(r[2], r[0] & KBD_MOD_LSHIFT);

			CHECK(c != 0);
			text[n++] = c;
		}
		prev = r[2];
	}
	if (report_count) {
		static const uint8_t released[USB_KBD_REPORT_SIZE];

		CHECK_MEM(reports[report_count - 1], released,
				sizeof(released));
	}
	text[n] = '\0';
	return text;
}

/* Lets the text of the last press leave the display */
static void settle(void)
{
	mock_time_advance(2000);
	otp_tick();
}

/* A long press: the text typed by it */
static const char *press(uint8_t slot)
{
	settle();
	otp_button_event(slot);
	return typed();
}

/* Reset of the badge */
static void power_cycle(void)
{
	mock_flash_power_on();
	store_init();
	otp_init();
}

static void program(uint8_t slot, uint8_t type, uint8_t flags, uint8_t digits,
		uint64_t counter, const void *prefix, size_t prefix_len,
		const void *secret, size_t secret_len)
{
	struct otp_slot s;

	memset(&s, 0, sizeof(s));
	s.type = type;
	s.flags = flags;
	s.digits = digits;
	s.counter = counter;
	s.prefix_len = prefix_len;
	memcpy(s.prefix, prefix, prefix_len);
	s.secret_len = secret_len;
	memcpy(s.secret, secret, secret_len);
	CHECK_EQ(otp_slot_save(slot, &s), OTP_OK);
	otp_session_reset(otp_slot_phys(slot));
}

static uint64_t slot_counter(uint8_t slot)
{
	struct otp_slot s;

	CHECK_EQ(otp_slot_load(slot, &s), OTP_OK);
	return s.counter;
}

/* RFC 4226, appendix D */
static const char rfc_key[] = "12345678901234567890";
static const char *const rfc_hotp6[10] = {
	"755224", "287082", "359152", "969429", "338314",
	"254676", "287922", "162583", "399871", "520489",
};
static const char *const rfc_hotp8[10] = {
	"84755224", "94287082", "37359152", "26969429", "40338314",
	"68254676", "18287922", "82162583", "73399871", "45520489",
};

static void program_hotp(uint8_t slot, uint8_t flags, uint8_t digits,
		uint64_t counter)
{
	program(slot, OTP_TYPE_HOTP, flags, digits, counter, "", 0, rfc_key,
			20);
}

/* The modhex format, decoded by the test's own code */

struct token {
	uint8_t uid[6];
	unsigned use, session, rnd;
	uint32_t ts;
	bool crc_ok;
};

static bool modhex_decode(const char *text, uint8_t *out, size_t len)
{
	static const char alphabet[] = "cbdefghijklnrtuv";

	for (size_t i = 0; i < 2 * len; i++) {
		const char *p = text[i] ? strchr(alphabet, text[i]) : NULL;

		if (!p)
			return false;
		if (i & 1)
			out[i / 2] |= p - alphabet;
		else
			out[i / 2] = (p - alphabet) << 4;
	}
	return true;
}

/* CRC-16 of ISO 13239, bit by bit from the polynomial x^16+x^12+x^5+1 */
static unsigned crc_check(const uint8_t *p, size_t len)
{
	unsigned crc = 0xffff;

	for (size_t i = 0; i < len; i++) {
		for (int bit = 0; bit < 8; bit++) {
			unsigned in = (p[i] >> bit) & 1;
			unsigned fb = (crc ^ in) & 1;

			crc >>= 1;
			if (fb)
				crc ^= 0x8408;
		}
	}
	return crc;
}

static bool token_decode(const char *modhex32, const uint8_t key[16],
		struct token *t)
{
	br_aes_ct_cbcdec_keys ctx;
	_Alignas(uint32_t) uint8_t b[16], iv[16] = { 0 }, k[16];

	memset(t, 0, sizeof(*t));
	if (strlen(modhex32) != 32 || !modhex_decode(modhex32, b, 16))
		return false;
	memcpy(k, key, 16);
	br_aes_ct_cbcdec_init(&ctx, k, 16);
	br_aes_ct_cbcdec_run(&ctx, iv, b, 16);
	memcpy(t->uid, b, 6);
	t->use = b[6] | (b[7] << 8);
	t->ts = b[8] | (b[9] << 8) | ((uint32_t)b[10] << 16);
	t->session = b[11];
	t->rnd = b[12] | (b[13] << 8);
	t->crc_ok = crc_check(b, 16) == 0xf0b8;
	return true;
}

static const uint8_t aes_key[16] = {
	0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
	0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
};
static const uint8_t aes_uid[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
static const uint8_t aes_public[6] = { 0xff, 0x00, 0x12, 0x34, 0x56, 0x78 };
#define AES_PUBLIC_MODHEX "vvccbdefghij"

static void program_aes(uint8_t slot, uint8_t flags, uint16_t counter)
{
	uint8_t secret[OTP_AES_SECRET_LEN];

	memcpy(secret, aes_uid, 6);
	memcpy(secret + 6, aes_key, 16);
	program(slot, OTP_TYPE_AES, flags, 0, counter, aes_public,
			sizeof(aes_public), secret, sizeof(secret));
}

/* Presses, checks the frame of the 44 characters and decodes the rest */
static bool press_aes(uint8_t slot, struct token *t)
{
	const char *text = press(slot);
	bool ok;

	memset(t, 0, sizeof(*t));
	CHECK_EQ(strlen(text), 44);
	if (strlen(text) != 44)
		return false;
	CHECK(memcmp(text, AES_PUBLIC_MODHEX, 12) == 0);
	ok = token_decode(text + 12, aes_key, t);
	CHECK(ok);
	CHECK(t->crc_ok);
	CHECK_MEM(t->uid, aes_uid, 6);
	return ok && t->crc_ok;
}

/* The formats */

TEST(hotp_function_matches_rfc4226)
{
	char out[9];

	for (int i = 0; i < 10; i++) {
		otp_hotp((const uint8_t *)rfc_key, 20, i, 6, out);
		CHECK_STR(out, rfc_hotp6[i]);
		otp_hotp((const uint8_t *)rfc_key, 20, i, 8, out);
		CHECK_STR(out, rfc_hotp8[i]);
	}
}

TEST(hotp_keeps_leading_zeros)
{
	/* Counter 3 of this key gives the value 1042 */
	char out[9];
	int found = 0;

	for (uint64_t c = 0; c < 200 && !found; c++) {
		otp_hotp((const uint8_t *)rfc_key, 20, c, 6, out);
		CHECK_EQ(strlen(out), 6);
		if (out[0] == '0')
			found = 1;
	}
	CHECK(found);
}

TEST(crc16_of_known_data)
{
	/* From the self-test of the reference library of the format */
	static const uint8_t d1[] = { 0, 1, 2, 3, 4 };
	static const uint8_t d2[] = { 0xfe };
	static const uint8_t d3[] = { 0x55, 0xaa, 0, 0xff };
	static const uint8_t d4[] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x30,
		0x75, 0x00, 0x09, 0x3d, 0xfa, 0x60, 0xea,
	};

	CHECK_EQ(otp_crc16(d1, sizeof(d1)), 62919);
	CHECK_EQ(otp_crc16(d2, sizeof(d2)), 4470);
	CHECK_EQ(otp_crc16(d3, sizeof(d3)), 52149);
	CHECK_EQ(otp_crc16(d4, sizeof(d4)), 35339);
	/* The check value of CRC-16/X-25 is the inverted result */
	CHECK_EQ((uint16_t)~otp_crc16((const uint8_t *)"123456789", 9), 0x906e);
	CHECK_EQ(otp_crc16(NULL, 0), 0xffff);
}

TEST(modhex_alphabet)
{
	static const uint8_t in[8] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	};
	char out[17] = { 0 };

	otp_modhex(in, sizeof(in), out);
	CHECK_STR(out, "cbdefghijklnrtuv");
}

TEST(aes_token_matches_the_reference_vectors)
{
	/* From the self-test of the reference library of the format */
	static const struct {
		uint8_t uid[6];
		uint16_t use;
		uint32_t ts;
		uint8_t session;
		uint16_t rnd;
		uint8_t key[16];
		const char *otp;
	} v[] = {
		{ { 1, 2, 3, 4, 5, 6 }, 1, 0x010001, 1, 0,
			{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
				15 },
			"dvgtiblfkbgturecfllberrvkinnctnn" },
		{ { 1, 2, 3, 4, 5, 6 }, 1, 0x010001, 2, 0,
			{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
				15 },
			"rnibcnfhdninbrdebccrndfhjgnhftee" },
		{ { 1, 2, 3, 4, 5, 6 }, 0xfff, 0x010001, 1, 0,
			{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
				15 },
			"iikkijbdknrrdhfdrjltvgrbkkjblcbh" },
		{ { 0x88, 0x88, 0x88, 0x88, 0x88, 0x88 }, 0x8888, 0x888888,
			0x88, 0x8888,
			{ 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88,
				0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88,
				0x88 },
			"dcihgvrhjeucvrinhdfddbjhfjftjdei" },
		{ { 0 }, 0, 0, 0, 0, { 0 },
			"kkkncjnvcnenkjvjgncjihljiibgbhbh" },
		{ { 0x33, 0xc6, 0x9e, 0x7f, 0x24, 0x9e }, 1, 0x2413a7, 0,
			0xc63c,
			{ 0xc4, 0x42, 0x28, 0x90, 0x65, 0x30, 0x76, 0xcd,
				0xe7, 0x3d, 0x44, 0x9b, 0x19, 0x1b, 0x41,
				0x6a },
			"iucvrkjiegbhidrcicvlgrcgkgurhjnj" },
	};

	for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
		char out[33] = { 0 };
		struct token t;

		otp_aes_token(v[i].key, v[i].uid, v[i].use, v[i].ts,
				v[i].session, v[i].rnd, out);
		CHECK_STR(out, v[i].otp);

		/* And the decoder of this test reads it the same way */
		CHECK(token_decode(v[i].otp, v[i].key, &t));
		CHECK(t.crc_ok);
		CHECK_MEM(t.uid, v[i].uid, 6);
		CHECK_EQ(t.use, v[i].use);
		CHECK_EQ(t.ts, v[i].ts);
		CHECK_EQ(t.session, v[i].session);
		CHECK_EQ(t.rnd, v[i].rnd);
	}
}

/* HOTP */

TEST(hotp_types_the_rfc4226_codes)
{
	otp_init();
	program_hotp(1, 0, 6, 0);
	for (int i = 0; i < 10; i++)
		CHECK_STR(press(1), rfc_hotp6[i]);
}

TEST(hotp_exact_reports)
{
	/* 755224 and Enter: a release only before a repeated key */
	static const uint8_t expect[][USB_KBD_REPORT_SIZE] = {
		{ 0, 0, 0x24 }, { 0, 0, 0x22 }, { 0 }, { 0, 0, 0x22 },
		{ 0, 0, 0x1f }, { 0 }, { 0, 0, 0x1f }, { 0, 0, 0x21 },
		{ 0, 0, 0x28 }, { 0 },
	};

	otp_init();
	program_hotp(1, OTP_FLAG_ENTER, 6, 0);
	otp_button_event(1);
	collect();
	CHECK_EQ(report_count, 10);
	if (report_count == 10)
		CHECK_MEM(reports, expect, sizeof(expect));
}

TEST(hotp_eight_digits)
{
	otp_init();
	program_hotp(2, 0, 8, 0);
	for (int i = 0; i < 10; i++)
		CHECK_STR(press(2), rfc_hotp8[i]);
}

TEST(hotp_starts_at_the_programmed_counter)
{
	otp_init();
	program_hotp(1, 0, 6, 7);
	CHECK_STR(press(1), rfc_hotp6[7]);
	CHECK_STR(press(1), rfc_hotp6[8]);
}

TEST(hotp_counter_above_32_bits)
{
	char expect[9];

	otp_init();
	program_hotp(1, 0, 6, 0x123456789aULL);
	otp_hotp((const uint8_t *)rfc_key, 20, 0x123456789aULL, 6, expect);
	CHECK_STR(press(1), expect);
	CHECK(slot_counter(1) == 0x123456789bULL);
}

TEST(hotp_token_identifier_and_enter)
{
	otp_init();
	program(1, OTP_TYPE_HOTP, OTP_FLAG_ENTER, 6, 0, "ubbc12345678", 12,
			rfc_key, 20);
	CHECK_STR(press(1), "ubbc12345678755224\n");
	CHECK_STR(press(1), "ubbc12345678287082\n");
}

TEST(hotp_on_the_keypad)
{
	otp_init();
	program(1, OTP_TYPE_HOTP, OTP_FLAG_KEYPAD | OTP_FLAG_ENTER, 6, 9,
			"id", 2, rfc_key, 20);
	otp_button_event(1);
	collect();
	/* i d 5 2 0 4 8 9 Enter, release: the digits are keypad keys */
	CHECK_EQ(report_count, 11);
	CHECK_EQ(reports[0][2], 0x0c);
	CHECK_EQ(reports[1][2], 0x07);
	CHECK_EQ(reports[2][2], 0x00);
	CHECK_EQ(reports[3][2], 0x5d);
	CHECK_EQ(reports[4][2], 0x5a);
	CHECK_EQ(reports[5][2], 0x62);
	CHECK_EQ(reports[6][2], 0x5c);
	CHECK_EQ(reports[7][2], 0x60);
	CHECK_EQ(reports[8][2], 0x61);
	CHECK_EQ(reports[9][2], 0x28);
	CHECK_EQ(reports[10][2], 0x00);
	for (int i = 0; i < report_count; i++)
		CHECK_EQ(reports[i][0], 0);
}

TEST(hotp_counter_is_stored_before_typing)
{
	otp_init();
	program_hotp(1, 0, 6, 0);

	/* The host stops taking reports: the counter has moved already */
	mock_usb_set_tx_busy_after(2);
	otp_button_event(1);
	mock_usb_set_tx_busy_after(-1);
	collect();
	CHECK_EQ(report_count, 2);
	CHECK(slot_counter(1) == 1);
	kbd_task();

	CHECK_STR(press(1), rfc_hotp6[1]);
	CHECK(slot_counter(1) == 2);
}

TEST(hotp_counter_survives_a_reset)
{
	otp_init();
	program_hotp(1, 0, 6, 0);
	CHECK_STR(press(1), rfc_hotp6[0]);
	CHECK_STR(press(1), rfc_hotp6[1]);
	power_cycle();
	CHECK_STR(press(1), rfc_hotp6[2]);
	power_cycle();
	power_cycle();
	CHECK_STR(press(1), rfc_hotp6[3]);
}

TEST(hotp_types_nothing_when_the_store_fails)
{
	otp_init();
	program_hotp(1, 0, 6, 0);
	mock_flash_fail_next(100);
	CHECK_STR(press(1), "");
	CHECK_STR(mock_ui_text(), "ERROR");
	mock_flash_fail_next(0);
	power_cycle();
	CHECK_STR(press(1), rfc_hotp6[0]);
}

TEST(hotp_never_repeats_across_power_cuts)
{
	char codes[64][7];
	int last = -1, cuts = 0, typed_count = 0;

	for (int i = 0; i < 64; i++)
		otp_hotp((const uint8_t *)rfc_key, 20, i, 6, codes[i]);

	otp_init();
	program_hotp(1, 0, 6, 0);
	for (unsigned cut = 0; cut < 12; cut++) {
		for (unsigned tear = 0; tear < 3; tear++) {
			const char *text;
			int index = -1;

			mock_flash_cut_after(cut, tear * 7 + cut);
			text = press(1);
			if (mock_flash_is_off())
				cuts++;
			power_cycle();
			if (!text[0])
				continue;
			for (int i = 0; i < 64; i++) {
				if (strcmp(text, codes[i]) == 0)
					index = i;
			}
			/* A code, and one that was never typed before */
			CHECK(index >= 0);
			CHECK(index > last);
			last = index;
			typed_count++;
		}
	}
	CHECK(cuts >= 6);
	CHECK(typed_count >= 6);
	/* Nothing is skipped without need: one counter value per press */
	CHECK(last < 36);
	CHECK(slot_counter(1) == (uint64_t)last + 1);
}

/* Static passwords */

TEST(static_password_with_shifted_characters)
{
	static const char pw[] = "aB3$ xY_z{}|~\"'<>?/\\`";

	otp_init();
	program(1, OTP_TYPE_STATIC, 0, 0, 0, "", 0, pw, strlen(pw));
	CHECK_STR(press(1), pw);
	/* The same again: nothing counts */
	CHECK_STR(press(1), pw);
}

TEST(static_password_exact_reports)
{
	static const uint8_t expect[][USB_KBD_REPORT_SIZE] = {
		{ 0, 0, 0x04 }, { 0 }, { 0x02, 0, 0x04 }, { 0 },
		{ 0, 0, 0x1e }, { 0 }, { 0x02, 0, 0x1e }, { 0 },
		{ 0, 0, 0x28 }, { 0 },
	};

	otp_init();
	program(2, OTP_TYPE_STATIC, OTP_FLAG_ENTER, 0, 0, "", 0, "aA1!", 4);
	otp_button_event(2);
	collect();
	CHECK_EQ(report_count, 10);
	if (report_count == 10)
		CHECK_MEM(reports, expect, sizeof(expect));
}

TEST(static_password_of_full_length)
{
	char pw[OTP_SECRET_MAX + 2];

	for (int i = 0; i < OTP_SECRET_MAX; i++)
		pw[i] = 0x21 + (i * 7) % 94;
	pw[OTP_SECRET_MAX] = '\0';

	otp_init();
	program(1, OTP_TYPE_STATIC, OTP_FLAG_ENTER, 0, 0, "", 0, pw,
			OTP_SECRET_MAX);
	strcat(pw, "\n");
	CHECK_STR(press(1), pw);
}

TEST(static_password_with_tab)
{
	otp_init();
	program(1, OTP_TYPE_STATIC, 0, 0, 0, "", 0, "user\tpass", 9);
	CHECK_STR(press(1), "user\tpass");
}

/* The modhex format */

TEST(aes_first_code_has_every_field)
{
	struct token t;
	const char *text;

	otp_init();
	program_aes(1, OTP_FLAG_ENTER, 0);
	settle();
	otp_button_event(1);
	text = typed();
	CHECK_EQ(strlen(text), 45);
	CHECK(memcmp(text, AES_PUBLIC_MODHEX, 12) == 0);
	CHECK_EQ(text[44], '\n');
	for (int i = 0; i < 44; i++)
		CHECK(strchr("cbdefghijklnrtuv", text[i]) != NULL);

	if (strlen(text) == 45) {
		char block[33];

		memcpy(block, text + 12, 32);
		block[32] = '\0';
		CHECK(token_decode(block, aes_key, &t));
		CHECK(t.crc_ok);
		CHECK_MEM(t.uid, aes_uid, 6);
		CHECK_EQ(t.use, 1);
		CHECK_EQ(t.session, 0);
		CHECK(t.ts <= 0xffffff);
	}
	/* The usage counter is in the store */
	CHECK(slot_counter(1) == 1);
}

TEST(aes_only_lower_case_letters_are_typed)
{
	otp_init();
	program_aes(1, 0, 0);
	otp_button_event(1);
	collect();
	CHECK(report_count >= 45);
	for (int i = 0; i < report_count; i++) {
		CHECK_EQ(reports[i][0], 0);
		CHECK(reports[i][2] == 0 ||
				(reports[i][2] >= 0x04 && reports[i][2] <= 0x1d));
	}
}

TEST(aes_counters_increase)
{
	struct token t, prev;

	otp_init();
	program_aes(1, 0, 0);
	CHECK(press_aes(1, &prev));
	CHECK_EQ(prev.use, 1);
	CHECK_EQ(prev.session, 0);
	for (int i = 1; i <= 5; i++) {
		CHECK(press_aes(1, &t));
		CHECK_EQ(t.use, 1);
		CHECK_EQ(t.session, i);
		CHECK(t.ts > prev.ts || t.ts < 0x100);
		prev = t;
	}
	/* One write for the session, none per code */
	CHECK(slot_counter(1) == 1);

	/* After a reset: the next usage counter, sessions from 0 */
	power_cycle();
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.use, 2);
	CHECK_EQ(t.session, 0);
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.use, 2);
	CHECK_EQ(t.session, 1);
	power_cycle();
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.use, 3);
	CHECK_EQ(t.session, 0);
	CHECK(slot_counter(1) == 3);
}

TEST(aes_usage_counter_is_stored_before_typing)
{
	struct token t;

	otp_init();
	program_aes(1, 0, 4);
	mock_usb_set_tx_busy_after(2);
	otp_button_event(1);
	mock_usb_set_tx_busy_after(-1);
	collect();
	CHECK_EQ(report_count, 2);
	CHECK(slot_counter(1) == 5);
	kbd_task();
	collect();
	power_cycle();
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.use, 6);
}

TEST(aes_session_counter_wraps_into_the_usage_counter)
{
	struct token t;

	otp_init();
	program_aes(1, 0, 0);
	for (int i = 0; i < 256; i++) {
		CHECK(press_aes(1, &t));
		CHECK_EQ(t.use, 1);
		CHECK_EQ(t.session, i);
	}
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.use, 2);
	CHECK_EQ(t.session, 0);
	CHECK(slot_counter(1) == 2);
}

TEST(aes_timestamp_counts_eight_per_second)
{
	struct token a, b;
	uint32_t diff;

	otp_init();
	program_aes(1, 0, 0);
	CHECK(press_aes(1, &a));
	/* press() lets 2 s pass; 10 s more */
	mock_time_advance(10000);
	CHECK(press_aes(1, &b));
	diff = (b.ts - a.ts) & 0xffffff;
	CHECK(diff >= 96 && diff <= 97);
}

TEST(aes_timestamp_survives_the_wrap_of_millis)
{
	struct token a, b;
	uint32_t diff;

	otp_init();
	mock_time_advance(0xffffff00u);
	program_aes(1, 0, 0);
	CHECK(press_aes(1, &a));
	otp_tick();
	mock_time_advance(0x200);
	otp_tick();
	CHECK(millis() < 0x10000);
	CHECK(press_aes(1, &b));
	/* 0x200 ms and the 2 s of press() */
	diff = (b.ts - a.ts) & 0xffffff;
	CHECK(diff >= 20 && diff <= 21);
}

TEST(aes_timestamp_starts_at_random)
{
	struct token t;
	uint32_t first[4];
	int different = 0;

	for (int i = 0; i < 4; i++) {
		otp_init();
		program_aes(1, 0, 0);
		CHECK(press_aes(1, &t));
		first[i] = t.ts;
	}
	for (int i = 1; i < 4; i++)
		different += first[i] != first[0];
	CHECK(different > 0);
}

TEST(aes_random_field_changes)
{
	struct token t;
	unsigned rnd[8];
	int different = 0;

	otp_init();
	program_aes(1, 0, 0);
	for (int i = 0; i < 8; i++) {
		CHECK(press_aes(1, &t));
		rnd[i] = t.rnd;
	}
	for (int i = 1; i < 8; i++)
		different += rnd[i] != rnd[0];
	CHECK(different > 0);
}

TEST(aes_public_id_may_be_absent_or_long)
{
	static const uint8_t pub[16] = {
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	};
	uint8_t secret[OTP_AES_SECRET_LEN];
	struct token t;
	const char *text;

	memcpy(secret, aes_uid, 6);
	memcpy(secret + 6, aes_key, 16);

	otp_init();
	program(1, OTP_TYPE_AES, 0, 0, 0, "", 0, secret, sizeof(secret));
	text = press(1);
	CHECK_EQ(strlen(text), 32);
	CHECK(token_decode(text, aes_key, &t));
	CHECK(t.crc_ok);

	program(2, OTP_TYPE_AES, 0, 0, 0, pub, 16, secret, sizeof(secret));
	text = press(2);
	CHECK_EQ(strlen(text), 64);
	CHECK(memcmp(text, "ccbbddeeffgghhiijjkkllnnrrttuuvv", 32) == 0);
	CHECK(token_decode(text + 32, aes_key, &t));
	CHECK(t.crc_ok);
}

TEST(aes_used_up)
{
	struct token t;

	otp_init();
	program_aes(1, 0, OTP_AES_USE_MAX - 1);
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.use, OTP_AES_USE_MAX);
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.session, 1);
	power_cycle();
	CHECK_STR(press(1), "");
	CHECK_STR(mock_ui_text(), "USED UP");
	CHECK(slot_counter(1) == OTP_AES_USE_MAX);
}

TEST(aes_never_repeats_across_power_cuts)
{
	struct token t;
	long last = -1;
	int cuts = 0, typed_count = 0;

	otp_init();
	program_aes(1, 0, 0);
	for (unsigned cut = 0; cut < 12; cut++) {
		for (unsigned tear = 0; tear < 3; tear++) {
			const char *text;
			char block[33];
			long order;

			mock_flash_cut_after(cut, tear * 5 + cut);
			text = press(1);
			if (mock_flash_is_off())
				cuts++;
			if (text[0]) {
				CHECK_EQ(strlen(text), 44);
				memcpy(block, text + 12, 32);
				block[32] = '\0';
				CHECK(token_decode(block, aes_key, &t));
				CHECK(t.crc_ok);
				order = t.use * 256L + t.session;
				CHECK(order > last);
				last = order;
				typed_count++;
			}
			power_cycle();
		}
	}
	CHECK(cuts >= 6);
	CHECK(typed_count >= 6);
}

TEST(aes_two_slots_count_separately)
{
	struct token t;

	otp_init();
	program_aes(1, 0, 0);
	program_aes(2, 0, 100);
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.use, 1);
	CHECK(press_aes(2, &t));
	CHECK_EQ(t.use, 101);
	CHECK_EQ(t.session, 0);
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.use, 1);
	CHECK_EQ(t.session, 1);
	CHECK(press_aes(2, &t));
	CHECK_EQ(t.use, 101);
	CHECK_EQ(t.session, 1);
}

TEST(aes_programming_again_starts_a_new_session)
{
	struct token t;

	otp_init();
	program_aes(1, 0, 0);
	CHECK(press_aes(1, &t));
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.session, 1);
	program_aes(1, 0, 50);
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.use, 51);
	CHECK_EQ(t.session, 0);
}

/* The buttons and the display */

TEST(empty_slot)
{
	otp_init();
	otp_button_event(1);
	CHECK_STR(mock_ui_text(), "EMPTY");
	CHECK_STR(typed(), "");
	CHECK(!ui_is_idle());

	/* The text goes away by itself */
	mock_time_advance(1000);
	otp_tick();
	CHECK_STR(mock_ui_text(), "EMPTY");
	mock_time_advance(600);
	otp_tick();
	CHECK(ui_is_idle());

	otp_button_event(2);
	CHECK_STR(mock_ui_text(), "EMPTY");
}

TEST(shows_the_slot_while_typing)
{
	otp_init();
	program_hotp(1, 0, 6, 0);
	program_hotp(2, 0, 6, 5);
	otp_button_event(1);
	CHECK_STR(mock_ui_text(), "OTP 1");
	CHECK_STR(typed(), rfc_hotp6[0]);
	mock_time_advance(700);
	otp_tick();
	CHECK_STR(mock_ui_text(), "OTP 1");
	mock_time_advance(200);
	otp_tick();
	CHECK(ui_is_idle());

	otp_button_event(2);
	CHECK_STR(mock_ui_text(), "OTP 2");
	CHECK_STR(typed(), rfc_hotp6[5]);
}

TEST(one_code_per_press)
{
	otp_init();
	program_hotp(1, 0, 6, 0);
	otp_button_event(1);
	/* A second event before the text is gone does nothing */
	otp_button_event(1);
	otp_button_event(1);
	CHECK_STR(typed(), rfc_hotp6[0]);
	CHECK(slot_counter(1) == 1);
	mock_time_advance(799);
	otp_tick();
	otp_button_event(1);
	CHECK_STR(typed(), "");
	mock_time_advance(1);
	otp_tick();
	otp_button_event(1);
	CHECK_STR(typed(), rfc_hotp6[1]);
}

TEST(keyboard_not_ready)
{
	otp_init();
	program_hotp(1, 0, 6, 0);
	program_aes(2, 0, 0);

	mock_usb_set_configured(false);
	otp_button_event(1);
	CHECK_STR(mock_ui_text(), "NO USB");
	CHECK_STR(typed(), "");
	settle();
	otp_button_event(2);
	CHECK_STR(mock_ui_text(), "NO USB");
	CHECK_STR(typed(), "");
	/* No code was used up */
	CHECK(slot_counter(1) == 0);
	CHECK(slot_counter(2) == 0);

	mock_usb_set_configured(true);
	mock_usb_set_tx_busy(true);
	settle();
	otp_button_event(1);
	CHECK_STR(mock_ui_text(), "NO USB");
	CHECK(slot_counter(1) == 0);

	mock_usb_set_tx_busy(false);
	CHECK_STR(press(1), rfc_hotp6[0]);
}

TEST(typing_that_was_given_up_is_reported)
{
	otp_init();
	program_hotp(1, 0, 6, 0);
	program(2, OTP_TYPE_HOTP, OTP_FLAG_KEYPAD | OTP_FLAG_ENTER, 6, 9,
			"id", 2, rfc_key, 20);

	/* The host takes two keys and then no more */
	mock_usb_set_tx_busy_after(2);
	otp_button_event(1);
	CHECK_STR(mock_ui_text(), "NO USB");
	mock_usb_set_tx_busy_after(-1);
	kbd_task();
	collect();
	/* The code is used up all the same */
	CHECK(slot_counter(1) == 1);
	/* The text stays as long as the other errors */
	mock_time_advance(1400);
	otp_tick();
	CHECK_STR(mock_ui_text(), "NO USB");
	mock_time_advance(100);
	otp_tick();
	CHECK(ui_is_idle());

	/* It takes everything but does not fetch the release of the last key */
	mock_usb_set_tx_busy_after(7);
	otp_button_event(1);
	CHECK_STR(mock_ui_text(), "NO USB");
	mock_usb_set_tx_busy_after(-1);
	collect();
	CHECK_EQ(report_count, 7);

	/* The two parts of a code on the keypad: the first fails */
	settle();
	mock_usb_set_tx_busy_after(1);
	otp_button_event(2);
	CHECK_STR(mock_ui_text(), "NO USB");
	mock_usb_set_tx_busy_after(-1);
	kbd_task();
	collect();
	/* One key and its release: nothing of the second part after it */
	CHECK_EQ(report_count, 2);
	CHECK_EQ(reports[0][2], 0x0c);
	CHECK_EQ(reports[1][2], 0x00);
	/* The second fails */
	settle();
	mock_usb_set_tx_busy_after(5);
	otp_button_event(2);
	CHECK_STR(mock_ui_text(), "NO USB");
	mock_usb_set_tx_busy_after(-1);
	kbd_task();
	collect();

	/* And when the host is back */
	CHECK_STR(press(1), rfc_hotp6[2]);
	CHECK_STR(mock_ui_text(), "OTP 1");
	settle();
	otp_button_event(2);
	CHECK_STR(mock_ui_text(), "OTP 2");
	collect();
	CHECK_EQ(report_count, 11);
}

TEST(other_slot_numbers_are_ignored)
{
	otp_init();
	program_hotp(1, 0, 6, 0);
	otp_button_event(0);
	otp_button_event(3);
	otp_button_event(255);
	CHECK_STR(typed(), "");
	CHECK_STR(mock_ui_text(), "");
}

TEST(challenge_response_slot_types_nothing)
{
	otp_init();
	program(1, OTP_TYPE_HMAC, 0, 0, 0, "", 0, rfc_key, 20);
	otp_button_event(1);
	CHECK_STR(mock_ui_text(), "CR ONLY");
	CHECK_STR(typed(), "");
}

TEST(damaged_record)
{
	static const uint8_t junk[] = { 0x01, 0x02, 0x00, 0x09, 0x00, 0x14 };

	otp_init();
	CHECK_EQ(store_write(OTP_ID_SLOT(0), junk, sizeof(junk)), 0);
	otp_button_event(1);
	CHECK_STR(mock_ui_text(), "ERROR");
	CHECK_STR(typed(), "");
}

TEST(record_of_another_version)
{
	uint8_t rec[OTP_RECORD_MAX];
	int n;

	otp_init();
	program_hotp(1, 0, 6, 0);
	n = store_read(OTP_ID_SLOT(0), rec, sizeof(rec));
	CHECK_EQ(n, 1 + OTP_WIRE_HEADER + 20);
	CHECK_EQ(rec[0], 0x01);
	rec[0] = 0x02;
	CHECK_EQ(store_write(OTP_ID_SLOT(0), rec, n), 0);
	otp_button_event(1);
	CHECK_STR(mock_ui_text(), "ERROR");
	CHECK_STR(typed(), "");
}

TEST(hooks_are_linked)
{
	/* The main loop reaches the feature through these */
	otp_init();
	program_hotp(1, 0, 6, 0);
	app_init_all();
	app_tick_all();
	otp_button_event(1);
	CHECK_STR(typed(), rfc_hotp6[0]);
	mock_time_advance(800);
	app_tick_all();
	CHECK(ui_is_idle());
}

/* Slots in the store */

TEST(swap_exchanges_the_slots)
{
	struct token t;

	otp_init();
	program_hotp(1, 0, 6, 0);
	program_aes(2, 0, 0);
	CHECK_STR(press(1), rfc_hotp6[0]);
	CHECK(press_aes(2, &t));
	CHECK_EQ(t.session, 0);

	CHECK_EQ(otp_slot_swap(), OTP_OK);
	/* Counters and sessions go with their slot */
	CHECK(press_aes(1, &t));
	CHECK_EQ(t.use, 1);
	CHECK_EQ(t.session, 1);
	CHECK_STR(press(2), rfc_hotp6[1]);

	power_cycle();
	CHECK_STR(press(2), rfc_hotp6[2]);
	CHECK_EQ(otp_slot_swap(), OTP_OK);
	CHECK_STR(press(1), rfc_hotp6[3]);
}

TEST(swap_with_an_empty_slot)
{
	otp_init();
	program_hotp(1, 0, 6, 0);
	CHECK_EQ(otp_slot_swap(), OTP_OK);
	otp_button_event(1);
	CHECK_STR(mock_ui_text(), "EMPTY");
	CHECK_STR(press(2), rfc_hotp6[0]);
}

TEST(swap_is_atomic_under_power_cuts)
{
	int swapped = 0, kept = 0;

	for (unsigned cut = 0; cut < 10; cut++) {
		mock_reset();
		otp_init();
		program_hotp(1, 0, 6, 0);
		program(2, OTP_TYPE_STATIC, 0, 0, 0, "", 0, "pw", 2);
		mock_flash_cut_after(cut, cut);
		(void)otp_slot_swap();
		power_cycle();
		/* Either both moved or neither */
		if (strcmp(press(1), "pw") == 0) {
			CHECK_STR(press(2), rfc_hotp6[0]);
			swapped++;
		} else {
			CHECK_STR(press(2), "pw");
			CHECK_STR(press(1), rfc_hotp6[1]);
			kept++;
		}
	}
	CHECK(swapped > 0);
	CHECK(kept > 0);
}

TEST(parse_rejects_what_makes_no_sense)
{
	struct otp_slot s;
	uint8_t d[OTP_WIRE_MAX + 1];

#define SET(type, flags, digits, plen, slen) \
	do { \
		memset(d, 'x', sizeof(d)); \
		d[0] = type; d[1] = flags; d[2] = digits; d[3] = plen; \
		d[4] = slen; memset(d + 5, 0, 8); \
	} while (0)
#define LEN(plen, slen) (OTP_WIRE_HEADER + (plen) + (slen))

	SET(OTP_TYPE_STATIC, OTP_FLAG_ENTER, 0, 0, 10);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 10)), OTP_OK);
	CHECK_EQ(s.secret_len, 10);
	/* Length does not match */
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 10) + 1), OTP_ERR_DATA);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 10) - 1), OTP_ERR_DATA);
	CHECK_EQ(otp_slot_parse(&s, d, 5), OTP_ERR_DATA);
	CHECK_EQ(otp_slot_parse(&s, d, 0), OTP_ERR_DATA);
	/* Character that cannot be typed */
	d[OTP_WIRE_HEADER + 3] = 0x7f;
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 10)), OTP_ERR_DATA);
	d[OTP_WIRE_HEADER + 3] = '\n';
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 10)), OTP_ERR_DATA);
	/* Wrong flag, a counter, a prefix, digits, no or too much secret */
	SET(OTP_TYPE_STATIC, OTP_FLAG_KEYPAD, 0, 0, 10);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 10)), OTP_ERR_DATA);
	SET(OTP_TYPE_STATIC, 0x80, 0, 0, 10);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 10)), OTP_ERR_DATA);
	SET(OTP_TYPE_STATIC, 0, 0, 0, 10);
	d[12] = 1;
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 10)), OTP_ERR_DATA);
	SET(OTP_TYPE_STATIC, 0, 0, 1, 10);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(1, 10)), OTP_ERR_DATA);
	SET(OTP_TYPE_STATIC, 0, 6, 0, 10);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 10)), OTP_ERR_DATA);
	SET(OTP_TYPE_STATIC, 0, 0, 0, 0);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 0)), OTP_ERR_DATA);
	SET(OTP_TYPE_STATIC, 0, 0, 0, OTP_SECRET_MAX);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, OTP_SECRET_MAX)), OTP_OK);
	SET(OTP_TYPE_STATIC, 0, 0, 0, OTP_SECRET_MAX + 1);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, OTP_SECRET_MAX + 1)),
			OTP_ERR_DATA);

	SET(OTP_TYPE_HOTP, OTP_FLAG_ENTER | OTP_FLAG_KEYPAD, 6, 16, 20);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(16, 20)), OTP_OK);
	SET(OTP_TYPE_HOTP, 0, 8, 0, 20);
	memset(d + 5, 0xee, 8);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 20)), OTP_OK);
	CHECK(s.counter == 0xeeeeeeeeeeeeeeeeULL);
	SET(OTP_TYPE_HOTP, 0, 7, 0, 20);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 20)), OTP_ERR_DATA);
	SET(OTP_TYPE_HOTP, 0, 0, 0, 20);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 20)), OTP_ERR_DATA);
	SET(OTP_TYPE_HOTP, 0, 6, 17, 20);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(17, 20)), OTP_ERR_DATA);
	SET(OTP_TYPE_HOTP, OTP_FLAG_BUTTON, 6, 0, 20);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 20)), OTP_ERR_DATA);
	SET(OTP_TYPE_HOTP, 0, 6, 2, 20);
	d[OTP_WIRE_HEADER] = '\t';
	CHECK_EQ(otp_slot_parse(&s, d, LEN(2, 20)), OTP_ERR_DATA);

	SET(OTP_TYPE_AES, OTP_FLAG_ENTER, 0, 6, 22);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(6, 22)), OTP_OK);
	SET(OTP_TYPE_AES, 0, 0, 6, 21);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(6, 21)), OTP_ERR_DATA);
	SET(OTP_TYPE_AES, 0, 0, 6, 23);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(6, 23)), OTP_ERR_DATA);
	SET(OTP_TYPE_AES, OTP_FLAG_KEYPAD, 0, 6, 22);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(6, 22)), OTP_ERR_DATA);
	SET(OTP_TYPE_AES, 0, 0, 6, 22);
	d[11] = 0x80;
	CHECK_EQ(otp_slot_parse(&s, d, LEN(6, 22)), OTP_ERR_DATA);
	d[11] = 0x7f;
	d[12] = 0xff;
	CHECK_EQ(otp_slot_parse(&s, d, LEN(6, 22)), OTP_OK);

	SET(OTP_TYPE_HMAC, OTP_FLAG_BUTTON, 0, 0, 20);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 20)), OTP_OK);
	SET(OTP_TYPE_HMAC, OTP_FLAG_ENTER, 0, 0, 20);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 20)), OTP_ERR_DATA);

	SET(OTP_TYPE_EMPTY, 0, 0, 0, 20);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 20)), OTP_ERR_DATA);
	SET(5, 0, 0, 0, 20);
	CHECK_EQ(otp_slot_parse(&s, d, LEN(0, 20)), OTP_ERR_DATA);
#undef SET
#undef LEN
}

TEST(records_are_removed_from_flash)
{
	static const char secret[] = "S3cr3t-K3y-0f-Twenty";

	otp_init();
	program(1, OTP_TYPE_HOTP, 0, 6, 0, "", 0, secret, 20);
	CHECK(mock_flash_contains(secret, 20));
	/* Counting rewrites the record; one copy stays */
	CHECK_STR(press(1), press(1));
	CHECK(mock_flash_contains(secret, 20));
	CHECK_EQ(otp_slot_delete(1), OTP_OK);
	CHECK(!mock_flash_contains(secret, 20));
	CHECK_EQ(otp_slot_delete(1), OTP_ERR_EMPTY);
}

TEST_MAIN()
