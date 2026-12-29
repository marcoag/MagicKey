/*
 * OATH applet, driven through the CCID dispatcher: the test plays the
 * host and sends command APDUs in XfrBlock messages.
 */
#include "apps/oath/oath.h"
#include "bearssl.h"
#include "core/store.h"
#include "core/time.h"
#include "transport/ccid.h"
#include "mock_ui_ext.h"
#include "test.h"

#define HEADER 10
#define ICC_POWER_ON 0x62
#define XFR_BLOCK 0x6f

static uint8_t rsp[4096]; /* response data of the last APDU */
static int rsp_len;
static uint8_t seq_no;

/* One CCID message to the device and its answer; returns the data length */
static int ccid_exchange(uint8_t type, const uint8_t *data, size_t len,
		uint8_t *out, size_t out_max)
{
	static uint8_t msg[HEADER + 4096];
	uint8_t packet[USB_PACKET_SIZE];
	size_t off = 0, total = 0;
	int n;

	memset(msg, 0, HEADER);
	msg[0] = type;
	msg[1] = len & 0xff;
	msg[2] = (len >> 8) & 0xff;
	msg[6] = ++seq_no;
	if (len)
		memcpy(msg + HEADER, data, len);
	len += HEADER;
	while (len - off >= USB_PACKET_SIZE) {
		mock_usb_host_ccid_send(msg + off, USB_PACKET_SIZE);
		off += USB_PACKET_SIZE;
	}
	if (len - off)
		mock_usb_host_ccid_send(msg + off, len - off);
	ccid_task();

	/* Time extensions come first; the last message is the answer */
	for (;;) {
		total = 0;
		do {
			n = mock_usb_host_ccid_recv(packet);
			if (n < 0)
				break;
			memcpy(msg + total, packet, n);
			total += n;
		} while (n == USB_PACKET_SIZE);
		if (total < HEADER) {
			CHECK(!"no answer");
			return -1;
		}
		if (!(msg[7] & 0x80))
			break;
	}
	CHECK_EQ(msg[0], 0x80);
	CHECK_EQ(msg[6], seq_no);
	CHECK_EQ(msg[7], 0);
	total -= HEADER;
	CHECK(total <= out_max);
	memcpy(out, msg + HEADER, total);
	return (int)total;
}

/* Sends raw APDU bytes; returns the status word */
static uint16_t apdu_raw(const uint8_t *cmd, size_t len)
{
	static uint8_t buf[sizeof(rsp) + 2];
	int n = ccid_exchange(XFR_BLOCK, cmd, len, buf, sizeof(buf));

	rsp_len = 0;
	if (n < 2)
		return 0;
	rsp_len = n - 2;
	memcpy(rsp, buf, rsp_len);
	return (uint16_t)((buf[n - 2] << 8) | buf[n - 1]);
}

/* A short APDU. le: -1 for none, else the Le byte (0 means 256) */
static uint16_t apdu_le(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
		const uint8_t *data, size_t len, int le)
{
	uint8_t cmd[5 + 255 + 1];
	size_t n = 4;

	cmd[0] = cla;
	cmd[1] = ins;
	cmd[2] = p1;
	cmd[3] = p2;
	if (len) {
		cmd[n++] = (uint8_t)len;
		memcpy(cmd + n, data, len);
		n += len;
	}
	if (le >= 0)
		cmd[n++] = (uint8_t)le;
	return apdu_raw(cmd, n);
}

static uint16_t apdu(uint8_t ins, uint8_t p1, uint8_t p2,
		const uint8_t *data, size_t len)
{
	return apdu_le(0x00, ins, p1, p2, data, len, -1);
}

static const uint8_t oath_aid[] = { 0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01 };

static uint16_t select_oath(void)
{
	return apdu(0xa4, 0x04, 0x00, oath_aid, sizeof(oath_aid));
}

/* What a reset of the badge does, the flash aside */
static void power_cycle(void)
{
	uint8_t atr[64];

	store_init();
	ccid_init();
	oath_init();
	ccid_exchange(ICC_POWER_ON, NULL, 0, atr, sizeof(atr));
}

static void start(void)
{
	power_cycle();
	CHECK_EQ(select_oath(), 0x9000);
}

/* Building command data */

static uint8_t dat[512];
static size_t dat_len;

static void d_reset(void)
{
	dat_len = 0;
}

static void d_tlv(uint8_t tag, const void *val, size_t len)
{
	dat[dat_len++] = tag;
	if (len >= 0x80)
		dat[dat_len++] = 0x81;
	dat[dat_len++] = (uint8_t)len;
	if (len)
		memcpy(dat + dat_len, val, len);
	dat_len += len;
}

static void d_name(const char *name)
{
	d_tlv(0x71, name, strlen(name));
}

static void d_key(uint8_t type_algo, uint8_t digits, const void *key,
		size_t len)
{
	uint8_t val[2 + 255];

	val[0] = type_algo;
	val[1] = digits;
	memcpy(val + 2, key, len);
	d_tlv(0x73, val, len + 2);
}

static void d_prop(uint8_t prop)
{
	dat[dat_len++] = 0x78;
	dat[dat_len++] = prop;
}

static void d_step(uint32_t step)
{
	uint8_t c[8] = { 0, 0, 0, 0, step >> 24, step >> 16, step >> 8, step };

	d_tlv(0x74, c, 8);
}

static uint16_t send(uint8_t ins, uint8_t p1, uint8_t p2)
{
	return apdu(ins, p1, p2, dat, dat_len);
}

#define TOTP 0x20
#define HOTP 0x10
#define SHA1 0x01
#define SHA256 0x02
#define SHA512 0x03

/* The keys of RFC 6238 appendix B; the SHA-1 one is that of RFC 4226 */
static const char key_sha1[] = "12345678901234567890";
static const char key_sha256[] = "12345678901234567890123456789012";
static const char key_sha512[] =
	"1234567890123456789012345678901234567890123456789012345678901234";

static uint16_t put(const char *name, uint8_t type_algo, uint8_t digits,
		const char *key, int prop)
{
	d_reset();
	d_name(name);
	d_key(type_algo, digits, key, strlen(key));
	if (prop >= 0)
		d_prop((uint8_t)prop);
	return send(0x01, 0, 0);
}

static uint16_t calculate(const char *name, uint32_t step, uint8_t p2)
{
	d_reset();
	d_name(name);
	d_step(step);
	return send(0xa2, 0, p2);
}

static uint16_t calculate_hotp(const char *name)
{
	d_reset();
	d_name(name);
	d_tlv(0x74, NULL, 0);
	return send(0xa2, 0, 0x01);
}

static bool rsp_is(const uint8_t *want, int len)
{
	return rsp_len == len && memcmp(rsp, want, len) == 0;
}

#define CHECK_RSP(...) \
	do { \
		const uint8_t want_[] = { __VA_ARGS__ }; \
		CHECK(rsp_is(want_, sizeof(want_))); \
	} while (0)

/* The code in a truncated response "76 05 digits xx xx xx xx" at p */
static uint32_t code_at(const uint8_t *p, uint32_t modulus)
{
	uint32_t v = ((uint32_t)p[3] << 24) | ((uint32_t)p[4] << 16) |
		((uint32_t)p[5] << 8) | p[6];

	return v % modulus;
}

static uint32_t rsp_code(uint8_t digits)
{
	uint32_t mod = 1;

	CHECK_EQ(rsp_len, 7);
	CHECK_EQ(rsp[0], 0x76);
	CHECK_EQ(rsp[1], 5);
	CHECK_EQ(rsp[2], digits);
	for (int i = 0; i < digits; i++)
		mod *= 10;
	return rsp_len == 7 ? code_at(rsp, mod) : 0xffffffff;
}

static void hmac(const br_hash_class *h, const void *key, size_t key_len,
		const void *msg, size_t msg_len, uint8_t *out)
{
	br_hmac_key_context kc;
	br_hmac_context hc;

	br_hmac_key_init(&kc, h, key, key_len);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, msg, msg_len);
	br_hmac_out(&hc, out);
}

/* Collects a paged response: the first APDU is sent, the rest fetched */
static uint8_t all[8192];
static int all_len;
static int pages;
static int total; /* if not 0: the length to expect, for the status words */

static uint16_t collect(uint16_t sw, int page_max)
{
	all_len = 0;
	pages = 0;
	for (;;) {
		pages++;
		CHECK(rsp_len <= page_max);
		memcpy(all + all_len, rsp, rsp_len);
		all_len += rsp_len;
		if ((sw >> 8) != 0x61)
			return sw;
		/* The low byte is what is left, as far as a byte can tell */
		if (total) {
			int left = total - all_len;

			CHECK_EQ(sw & 0xff, left < 255 ? left : 255);
		}
		/* A part that announces more is full */
		CHECK_EQ(rsp_len, page_max);
		sw = apdu_le(0x00, 0xa5, 0, 0, NULL, 0,
				page_max == 256 ? 0 : page_max);
	}
}

/* SELECT */

TEST(select_reports_version_and_name)
{
	uint8_t salt[8];

	start();
	CHECK_EQ(rsp_len, 15);
	CHECK_MEM(rsp, "\x79\x03\x05\x03\x01\x71\x08", 7);
	memcpy(salt, rsp + 7, 8);

	/* The name stays, also over a restart */
	CHECK_EQ(select_oath(), 0x9000);
	CHECK_EQ(rsp_len, 15);
	CHECK_MEM(rsp + 7, salt, 8);
	power_cycle();
	CHECK_EQ(select_oath(), 0x9000);
	CHECK_MEM(rsp + 7, salt, 8);
}

TEST(nothing_works_before_select)
{
	power_cycle();
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x6d00);
}

/* Codes */

TEST(rfc6238_vectors)
{
	static const struct {
		uint32_t step; /* time / 30 */
		uint32_t code[3];
	} v[] = {
		{ 59 / 30, { 94287082, 46119246, 90693936 } },
		{ 1111111109 / 30, { 7081804, 68084774, 25091201 } },
		{ 1111111111 / 30, { 14050471, 67062674, 99943326 } },
		{ 1234567890 / 30, { 89005924, 91819424, 93441116 } },
		{ 2000000000 / 30, { 69279037, 90698825, 38618901 } },
		{ 20000000000ull / 30, { 65353130, 77737706, 47863826 } },
	};

	start();
	CHECK_EQ(put("sha1", TOTP | SHA1, 8, key_sha1, -1), 0x9000);
	CHECK_EQ(put("sha256", TOTP | SHA256, 8, key_sha256, -1), 0x9000);
	CHECK_EQ(put("sha512", TOTP | SHA512, 8, key_sha512, -1), 0x9000);

	for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
		CHECK_EQ(calculate("sha1", v[i].step, 1), 0x9000);
		CHECK_EQ(rsp_code(8), v[i].code[0]);
		CHECK_EQ(calculate("sha256", v[i].step, 1), 0x9000);
		CHECK_EQ(rsp_code(8), v[i].code[1]);
		CHECK_EQ(calculate("sha512", v[i].step, 1), 0x9000);
		CHECK_EQ(rsp_code(8), v[i].code[2]);
	}

	/* Step 1 with the SHA-1 key is count 1 of RFC 4226, byte for byte */
	CHECK_EQ(calculate("sha1", 1, 1), 0x9000);
	CHECK_RSP(0x76, 0x05, 0x08, 0x41, 0x39, 0x7e, 0xea);
}

TEST(full_response)
{
	uint8_t want[3 + 64];
	uint8_t chal[8] = { 0, 0, 0, 0, 0, 0, 0, 1 };

	start();
	CHECK_EQ(put("sha1", TOTP | SHA1, 6, key_sha1, -1), 0x9000);
	CHECK_EQ(put("sha256", TOTP | SHA256, 7, key_sha256, -1), 0x9000);
	CHECK_EQ(put("sha512", TOTP | SHA512, 8, key_sha512, -1), 0x9000);

	/* The HMAC of count 1 from RFC 4226 appendix D */
	CHECK_EQ(calculate("sha1", 1, 0), 0x9000);
	CHECK_RSP(0x75, 0x15, 0x06,
		0x75, 0xa4, 0x8a, 0x19, 0xd4, 0xcb, 0xe1, 0x00, 0x64, 0x4e,
		0x8a, 0xc1, 0x39, 0x7e, 0xea, 0x74, 0x7a, 0x2d, 0x33, 0xab);

	want[0] = 0x75;
	want[1] = 33;
	want[2] = 7;
	hmac(&br_sha256_vtable, key_sha256, 32, chal, 8, want + 3);
	CHECK_EQ(calculate("sha256", 1, 0), 0x9000);
	CHECK(rsp_is(want, 35));

	want[1] = 65;
	want[2] = 8;
	hmac(&br_sha512_vtable, key_sha512, 64, chal, 8, want + 3);
	CHECK_EQ(calculate("sha512", 1, 0), 0x9000);
	CHECK(rsp_is(want, 67));
}

TEST(challenge_of_another_length)
{
	uint8_t want[3 + 20] = { 0x75, 0x15, 0x06 };

	start();
	CHECK_EQ(put("a", TOTP | SHA1, 6, key_sha1, -1), 0x9000);
	d_reset();
	d_name("a");
	d_tlv(0x74, "abc", 3);
	CHECK_EQ(send(0xa2, 0, 0), 0x9000);
	hmac(&br_sha1_vtable, key_sha1, 20, "abc", 3, want + 3);
	CHECK(rsp_is(want, sizeof(want)));
	/* Such a code is not shown */
	CHECK_EQ(mock_ui_code_count(), 0);

	/* A TOTP credential needs a challenge */
	d_reset();
	d_name("a");
	CHECK_EQ(send(0xa2, 0, 0), 0x6a80);
	d_tlv(0x74, NULL, 0);
	CHECK_EQ(send(0xa2, 0, 0), 0x6a80);
	CHECK_EQ(calculate("a", 1, 2), 0x6a86);
	CHECK_EQ(calculate("b", 1, 1), 0x6984);
}

/* The truncated values of RFC 4226 appendix D */
static const uint32_t hotp_dt[10] = {
	0x4c93cf18, 0x41397eea, 0x082fef30, 0x66ef7655, 0x61c5938a,
	0x33c083d4, 0x7256c032, 0x04e5b397, 0x2823443f, 0x2679dc69,
};

static void check_hotp(int count)
{
	uint32_t t = hotp_dt[count];

	CHECK_RSP(0x76, 0x05, 0x06, t >> 24, (t >> 16) & 0xff,
		(t >> 8) & 0xff, t & 0xff);
}

TEST(rfc4226_vectors)
{
	static const uint32_t code[10] = {
		755224, 287082, 359152, 969429, 338314,
		254676, 287922, 162583, 399871, 520489,
	};

	start();
	CHECK_EQ(put("hotp", HOTP | SHA1, 6, key_sha1, -1), 0x9000);
	for (int i = 0; i < 10; i++) {
		CHECK_EQ(calculate_hotp("hotp"), 0x9000);
		check_hotp(i);
		CHECK_EQ(rsp_code(6), code[i]);
	}
	/* Nothing of this is for the display */
	CHECK_EQ(mock_ui_code_count(), 0);
}

TEST(hotp_ignores_the_challenge_and_starts_at_imf)
{
	static const uint8_t imf[4] = { 0, 0, 0, 5 };

	start();
	d_reset();
	d_name("hotp");
	d_key(HOTP | SHA1, 6, key_sha1, 20);
	d_tlv(0x7a, imf, 4);
	CHECK_EQ(send(0x01, 0, 0), 0x9000);

	/* No challenge object at all */
	d_reset();
	d_name("hotp");
	CHECK_EQ(send(0xa2, 0, 1), 0x9000);
	check_hotp(5);
	CHECK_EQ(calculate("hotp", 1234, 1), 0x9000);
	check_hotp(6);
}

TEST(hotp_counter_survives_power_cycle)
{
	start();
	CHECK_EQ(put("hotp", HOTP | SHA1, 6, key_sha1, -1), 0x9000);
	for (int i = 0; i < 3; i++)
		CHECK_EQ(calculate_hotp("hotp"), 0x9000);
	check_hotp(2);

	power_cycle();
	CHECK_EQ(select_oath(), 0x9000);
	CHECK_EQ(calculate_hotp("hotp"), 0x9000);
	check_hotp(3);
}

TEST(hotp_gives_no_code_when_the_counter_cannot_be_stored)
{
	start();
	CHECK_EQ(put("hotp", HOTP | SHA1, 6, key_sha1, -1), 0x9000);
	CHECK_EQ(calculate_hotp("hotp"), 0x9000);
	check_hotp(0);

	mock_flash_fail_next(1000);
	CHECK_EQ(calculate_hotp("hotp"), 0x6581);
	CHECK_EQ(rsp_len, 0);
	mock_flash_fail_next(0);

	/* The code that was not given out is the next one */
	power_cycle();
	CHECK_EQ(select_oath(), 0x9000);
	CHECK_EQ(calculate_hotp("hotp"), 0x9000);
	check_hotp(1);
}

TEST(hotp_counter_is_stored_before_the_answer)
{
	uint32_t ops;

	start();
	CHECK_EQ(put("hotp", HOTP | SHA1, 6, key_sha1, -1), 0x9000);
	ops = mock_flash_ops();
	CHECK_EQ(calculate_hotp("hotp"), 0x9000);
	CHECK(mock_flash_ops() > ops);

	/* The power fails right after the answer: count 0 is spent */
	power_cycle();
	CHECK_EQ(select_oath(), 0x9000);
	CHECK_EQ(calculate_hotp("hotp"), 0x9000);
	check_hotp(1);
}

/* PUT, DELETE, RENAME */

TEST(put_replaces_a_credential_of_the_same_name)
{
	start();
	CHECK_EQ(put("a", TOTP | SHA256, 8, key_sha256, -1), 0x9000);
	CHECK_EQ(put("a", TOTP | SHA1, 8, key_sha1, -1), 0x9000);
	CHECK_EQ(calculate("a", 1, 1), 0x9000);
	CHECK_EQ(rsp_code(8), 94287082);
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x9000);
	CHECK_RSP(0x72, 0x02, 0x21, 'a');
}

TEST(put_refuses_what_is_malformed)
{
	char name65[66];
	char key129[130];

	memset(name65, 'n', 65);
	name65[65] = '\0';
	memset(key129, 'k', 129);
	key129[129] = '\0';

	start();
	/* Name too long, empty or missing */
	CHECK_EQ(put(name65, TOTP | SHA1, 6, key_sha1, -1), 0x6a80);
	CHECK_EQ(put("", TOTP | SHA1, 6, key_sha1, -1), 0x6a80);
	d_reset();
	d_key(TOTP | SHA1, 6, key_sha1, 20);
	CHECK_EQ(send(0x01, 0, 0), 0x6a80);
	/* No key, no key bytes */
	d_reset();
	d_name("a");
	CHECK_EQ(send(0x01, 0, 0), 0x6a80);
	CHECK_EQ(put("a", TOTP | SHA1, 6, "", -1), 0x6a80);
	/* Type, algorithm, digits */
	CHECK_EQ(put("a", 0x30 | SHA1, 6, key_sha1, -1), 0x6a80);
	CHECK_EQ(put("a", TOTP | 0x00, 6, key_sha1, -1), 0x6a80);
	CHECK_EQ(put("a", TOTP | 0x04, 6, key_sha1, -1), 0x6a80);
	CHECK_EQ(put("a", TOTP | SHA1, 5, key_sha1, -1), 0x6a80);
	CHECK_EQ(put("a", TOTP | SHA1, 9, key_sha1, -1), 0x6a80);
	/* Keys longer than a block of the hash */
	key129[65] = '\0';
	CHECK_EQ(put("a", TOTP | SHA1, 6, key129, -1), 0x6a80);
	CHECK_EQ(put("a", TOTP | SHA256, 6, key129, -1), 0x6a80);
	key129[65] = 'k';
	CHECK_EQ(put("a", TOTP | SHA512, 6, key129, -1), 0x6a80);
	/* Properties: "only increasing" is not there, nor unknown bits */
	CHECK_EQ(put("a", TOTP | SHA1, 6, key_sha1, 0x01), 0x6a80);
	CHECK_EQ(put("a", TOTP | SHA1, 6, key_sha1, 0x10), 0x6a80);
	/* Show on badge is for TOTP */
	CHECK_EQ(put("a", HOTP | SHA1, 6, key_sha1, 0x80), 0x6a80);
	/* A counter for TOTP, a counter of the wrong size */
	d_reset();
	d_name("a");
	d_key(TOTP | SHA1, 6, key_sha1, 20);
	d_tlv(0x7a, "\0\0\0\1", 4);
	CHECK_EQ(send(0x01, 0, 0), 0x6a80);
	d_reset();
	d_name("a");
	d_key(HOTP | SHA1, 6, key_sha1, 20);
	d_tlv(0x7a, "\0\0\1", 3);
	CHECK_EQ(send(0x01, 0, 0), 0x6a80);

	/* None of it left a credential */
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x9000);
	CHECK_EQ(rsp_len, 0);
}

TEST(malformed_tlv)
{
	start();
	/* Length beyond the data */
	CHECK_EQ(apdu(0x01, 0, 0, (const uint8_t *)"\x71\x05" "ab", 4),
		0x6a80);
	/* Tag without length */
	CHECK_EQ(apdu(0x01, 0, 0, (const uint8_t *)"\x71", 1), 0x6a80);
	/* Property without value */
	d_reset();
	d_name("a");
	d_key(TOTP | SHA1, 6, key_sha1, 20);
	dat[dat_len++] = 0x78;
	CHECK_EQ(send(0x01, 0, 0), 0x6a80);
	/* Unknown object */
	d_reset();
	d_name("a");
	d_key(TOTP | SHA1, 6, key_sha1, 20);
	d_tlv(0x55, "x", 1);
	CHECK_EQ(send(0x01, 0, 0), 0x6a80);
	/* An object twice */
	d_reset();
	d_name("a");
	d_key(TOTP | SHA1, 6, key_sha1, 20);
	d_key(TOTP | SHA1, 6, key_sha1, 20);
	CHECK_EQ(send(0x01, 0, 0), 0x6a80);
	d_reset();
	d_name("a");
	d_name("b");
	d_key(TOTP | SHA1, 6, key_sha1, 20);
	CHECK_EQ(send(0x01, 0, 0), 0x6a80);
	/* An object that the command does not take */
	d_reset();
	d_name("a");
	d_step(1);
	CHECK_EQ(send(0x02, 0, 0), 0x6a80);
	/* Lengths of the unused forms */
	CHECK_EQ(apdu(0x02, 0, 0, (const uint8_t *)"\x71\x80", 2), 0x6a80);
	CHECK_EQ(apdu(0x02, 0, 0, (const uint8_t *)"\x71\x83\0\0\1a", 6),
		0x6a80);
	CHECK_EQ(apdu(0x02, 0, 0, (const uint8_t *)"\x71\x81", 2), 0x6a80);

	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x9000);
	CHECK_EQ(rsp_len, 0);

	/* The two-byte form of a length is read */
	CHECK_EQ(put("a", TOTP | SHA1, 6, key_sha1, -1), 0x9000);
	CHECK_EQ(apdu(0x02, 0, 0, (const uint8_t *)"\x71\x81\x01" "a", 4),
		0x9000);
}

TEST(longest_name_and_key)
{
	char name[65];
	char key[129];

	memset(name, 'N', 64);
	name[64] = '\0';
	memset(key, 'K', 128);
	key[128] = '\0';

	start();
	CHECK_EQ(put(name, TOTP | SHA512, 8, key, 0x02), 0x9000);
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x9000);
	CHECK_EQ(rsp_len, 67);
	CHECK_EQ(rsp[0], 0x72);
	CHECK_EQ(rsp[1], 65);
	CHECK_EQ(rsp[2], 0x23);
	CHECK_MEM(rsp + 3, name, 64);
}

TEST(delete)
{
	static const char other_key[] = "abcdefghijklmnopqrstuvwxyzABCDEF";

	start();
	CHECK_EQ(put("a", TOTP | SHA1, 6, key_sha1, -1), 0x9000);
	CHECK_EQ(put("b", TOTP | SHA256, 6, other_key, -1), 0x9000);
	CHECK(mock_flash_contains(key_sha1, 20));

	d_reset();
	d_name("a");
	CHECK_EQ(send(0x02, 0, 0), 0x9000);
	CHECK_EQ(send(0x02, 0, 0), 0x6984);
	CHECK_EQ(calculate("a", 1, 1), 0x6984);
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x9000);
	CHECK_RSP(0x72, 0x02, 0x22, 'b');
	/* The key is gone from the flash too */
	CHECK(!mock_flash_contains(key_sha1, 20));
	CHECK(mock_flash_contains(other_key, 32));

	CHECK_EQ(apdu(0x02, 0, 0, NULL, 0), 0x6a80);
}

TEST(rename)
{
	start();
	CHECK_EQ(put("old", TOTP | SHA1, 8, key_sha1, -1), 0x9000);
	CHECK_EQ(put("other", TOTP | SHA256, 8, key_sha256, -1), 0x9000);

	d_reset();
	d_name("old");
	d_name("a longer new name");
	CHECK_EQ(send(0x05, 0, 0), 0x9000);
	CHECK_EQ(calculate("old", 1, 1), 0x6984);
	CHECK_EQ(calculate("a longer new name", 1, 1), 0x9000);
	CHECK_EQ(rsp_code(8), 94287082);

	/* Not onto another credential, not from nothing, not half */
	d_reset();
	d_name("a longer new name");
	d_name("other");
	CHECK_EQ(send(0x05, 0, 0), 0x6a80);
	d_reset();
	d_name("old");
	d_name("new");
	CHECK_EQ(send(0x05, 0, 0), 0x6984);
	d_reset();
	d_name("other");
	CHECK_EQ(send(0x05, 0, 0), 0x6a80);

	/* Shorter again */
	d_reset();
	d_name("a longer new name");
	d_name("x");
	CHECK_EQ(send(0x05, 0, 0), 0x9000);
	CHECK_EQ(calculate("x", 1, 1), 0x9000);
	CHECK_EQ(rsp_code(8), 94287082);
	CHECK_EQ(calculate("other", 1, 1), 0x9000);
	CHECK_EQ(rsp_code(8), 46119246);
}

TEST(too_many_credentials)
{
	char name[16];

	start();
	for (int i = 0; i < OATH_MAX_CREDS; i++) {
		snprintf(name, sizeof(name), "c%d", i);
		CHECK_EQ(put(name, TOTP | SHA1, 6, key_sha1, -1), 0x9000);
	}
	CHECK_EQ(put("more", TOTP | SHA1, 6, key_sha1, -1), 0x6a84);
	/* Replacing still works, and a freed place is taken again */
	CHECK_EQ(put("c7", TOTP | SHA256, 8, key_sha256, -1), 0x9000);
	d_reset();
	d_name("c3");
	CHECK_EQ(send(0x02, 0, 0), 0x9000);
	CHECK_EQ(put("more", TOTP | SHA1, 8, key_sha1, -1), 0x9000);
	CHECK_EQ(put("even more", TOTP | SHA1, 6, key_sha1, -1), 0x6a84);
	CHECK_EQ(calculate("more", 1, 1), 0x9000);
	CHECK_EQ(rsp_code(8), 94287082);
	CHECK_EQ(calculate("c7", 1, 1), 0x9000);
	CHECK_EQ(rsp_code(8), 46119246);
}

/* LIST and CALCULATE ALL, in parts */

static char long_names[OATH_MAX_CREDS][65];

/* 32 credentials with names of 64 bytes: a list of 2144 bytes */
static void fill_up(void)
{
	static const uint8_t kinds[3] = { TOTP | SHA1, TOTP | SHA256,
		TOTP | SHA512 };
	static const char *const keys[3] = { key_sha1, key_sha256,
		key_sha512 };

	for (int i = 0; i < OATH_MAX_CREDS; i++) {
		memset(long_names[i], 'a' + i % 26, 64);
		long_names[i][0] = '0' + i / 10;
		long_names[i][1] = '0' + i % 10;
		long_names[i][64] = '\0';
		CHECK_EQ(put(long_names[i], kinds[i % 3], 8, keys[i % 3], -1),
			0x9000);
	}
}

static void check_long_list(void)
{
	CHECK_EQ(all_len, OATH_MAX_CREDS * 67);
	for (int i = 0; i < OATH_MAX_CREDS && all_len == 32 * 67; i++) {
		const uint8_t *p = all + i * 67;

		CHECK_EQ(p[0], 0x72);
		CHECK_EQ(p[1], 65);
		CHECK_EQ(p[2], 0x21 + i % 3);
		CHECK_MEM(p + 3, long_names[i], 64);
	}
}

TEST(list_in_parts)
{
	uint16_t sw;

	start();
	fill_up();

	/* Without Le and with Le 0: parts of 256 bytes */
	sw = apdu(0xa1, 0, 0, NULL, 0);
	CHECK_EQ(sw, 0x61ff);
	CHECK_EQ(collect(sw, 256), 0x9000);
	CHECK_EQ(pages, 9);
	check_long_list();

	sw = apdu_le(0x00, 0xa1, 0, 0, NULL, 0, 0);
	CHECK_EQ(collect(sw, 256), 0x9000);
	check_long_list();

	/* Small parts that cut the entries anywhere */
	sw = apdu_le(0x00, 0xa1, 0, 0, NULL, 0, 100);
	CHECK_EQ(sw, 0x61ff);
	CHECK_EQ(collect(sw, 100), 0x9000);
	CHECK_EQ(pages, 22);
	check_long_list();

	sw = apdu_le(0x00, 0xa1, 0, 0, NULL, 0, 1);
	CHECK_EQ(collect(sw, 1), 0x9000);
	check_long_list();

	/* Entries that reach over three parts, and the count of the rest */
	total = OATH_MAX_CREDS * 67;
	sw = apdu_le(0x00, 0xa1, 0, 0, NULL, 0, 30);
	CHECK_EQ(collect(sw, 30), 0x9000);
	check_long_list();
	sw = apdu_le(0x00, 0xa1, 0, 0, NULL, 0, 0);
	CHECK_EQ(collect(sw, 256), 0x9000);
	total = 0;
}

TEST(status_word_tells_what_is_left)
{
	start();
	fill_up();
	/* 2144 bytes: after eight parts of 256, 96 are left */
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x61ff);
	for (int i = 0; i < 6; i++)
		CHECK_EQ(apdu(0xa5, 0, 0, NULL, 0), 0x61ff);
	CHECK_EQ(apdu(0xa5, 0, 0, NULL, 0), 0x6160);
	CHECK_EQ(apdu(0xa5, 0, 0, NULL, 0), 0x9000);
	CHECK_EQ(rsp_len, 96);
	/* And then nothing */
	CHECK_EQ(apdu(0xa5, 0, 0, NULL, 0), 0x6985);
}

TEST(list_with_extended_le)
{
	/* Case 2 extended, Le 0: all that fits the response buffer */
	static const uint8_t list[] = { 0x00, 0xa1, 0, 0, 0, 0, 0 };
	static const uint8_t more[] = { 0x00, 0xa5, 0, 0, 0, 0, 0 };

	start();
	fill_up();
	CHECK_EQ(apdu_raw(list, sizeof(list)), 0x6160);
	CHECK_EQ(rsp_len, 2048);
	memcpy(all, rsp, 2048);
	CHECK_EQ(apdu_raw(more, sizeof(more)), 0x9000);
	CHECK_EQ(rsp_len, 96);
	memcpy(all + 2048, rsp, 96);
	all_len = 2144;
	check_long_list();
}

TEST(rest_is_dropped_by_another_command)
{
	start();
	fill_up();
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x61ff);
	/* GET RESPONSE of the dispatcher is not the way to the rest */
	CHECK_EQ(apdu_le(0x00, 0xc0, 0, 0, NULL, 0, 0), 0x6985);
	CHECK_EQ(apdu(0xa5, 0, 0, NULL, 0), 0x61ff);
	CHECK_EQ(calculate(long_names[0], 1, 1), 0x9000);
	CHECK_EQ(apdu(0xa5, 0, 0, NULL, 0), 0x6985);

	/* Nor does it outlast a new SELECT */
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x61ff);
	CHECK_EQ(select_oath(), 0x9000);
	CHECK_EQ(apdu(0xa5, 0, 0, NULL, 0), 0x6985);
}

/* Checks a CALCULATE ALL response over fill_up() for time step 1 */
static void check_long_all(bool truncated)
{
	static const uint32_t code[3] = { 94287082, 46119246, 90693936 };
	static const uint8_t mac_len[3] = { 20, 32, 64 };
	const uint8_t *p = all;

	for (int i = 0; i < OATH_MAX_CREDS; i++) {
		int k = i % 3;

		if (p + 66 + 3 > all + all_len) {
			CHECK(!"response too short");
			return;
		}
		CHECK_EQ(p[0], 0x71);
		CHECK_EQ(p[1], 64);
		CHECK_MEM(p + 2, long_names[i], 64);
		p += 66;
		if (truncated) {
			CHECK_EQ(p[0], 0x76);
			CHECK_EQ(p[1], 5);
			CHECK_EQ(p[2], 8);
			CHECK_EQ(code_at(p, 100000000), code[k]);
			p += 7;
		} else {
			CHECK_EQ(p[0], 0x75);
			CHECK_EQ(p[1], 1 + mac_len[k]);
			CHECK_EQ(p[2], 8);
			p += 3 + mac_len[k];
		}
	}
	CHECK_EQ(p - all, all_len);
}

TEST(calculate_all_in_parts)
{
	static uint8_t once[4096];
	static const uint8_t ext[19] = { 0x00, 0xa4, 0x00, 0x01, 0x00, 0x00,
		0x0a, 0x74, 0x08, 0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0x00 };
	int once_len;
	uint16_t sw;

	start();
	fill_up();
	d_reset();
	d_step(1);

	/* 32 x (66 + 7) = 2336 bytes */
	sw = send(0xa4, 0, 0x01);
	CHECK_EQ(sw, 0x61ff);
	CHECK_EQ(collect(sw, 256), 0x9000);
	CHECK_EQ(all_len, 2336);
	CHECK_EQ(pages, 10);
	check_long_all(true);
	memcpy(once, all, all_len);
	once_len = all_len;

	/* The same in parts of another size */
	total = 2336;
	sw = apdu_le(0x00, 0xa4, 0, 0x01, dat, dat_len, 77);
	CHECK_EQ(collect(sw, 77), 0x9000);
	sw = apdu_le(0x00, 0xa4, 0, 0x01, dat, dat_len, 20);
	CHECK_EQ(collect(sw, 20), 0x9000);
	total = 0;
	CHECK_EQ(all_len, once_len);
	CHECK_MEM(all, once, once_len);

	/* And with extended length: 2048 bytes and the rest */
	CHECK_EQ(apdu_raw(ext, sizeof(ext)), 0x61ff);
	CHECK_EQ(rsp_len, 2048);
	CHECK_MEM(rsp, once, 2048);
	/* A short SEND REMAINING takes 256 of the 288 bytes left */
	CHECK_EQ(apdu(0xa5, 0, 0, NULL, 0), 0x6120);
	CHECK_EQ(rsp_len, 256);
	CHECK_MEM(rsp, once + 2048, 256);
	CHECK_EQ(apdu(0xa5, 0, 0, NULL, 0), 0x9000);
	CHECK_EQ(rsp_len, 32);
	CHECK_MEM(rsp, once + 2304, 32);

	/* Full responses: 11 x 23 + 11 x 35 + 10 x 67 more than the names */
	sw = send(0xa4, 0, 0x00);
	CHECK_EQ(collect(sw, 256), 0x9000);
	CHECK_EQ(all_len, 32 * 66 + 11 * 23 + 11 * 35 + 10 * 67);
	check_long_all(false);

	/* Codes are for the host only */
	CHECK_EQ(mock_ui_code_count(), 0);
}

TEST(calculate_all_kinds)
{
	uint8_t want[128];
	uint8_t chal[8] = { 0, 0, 0, 0, 0, 0, 0, 1 };
	size_t n = 0;

	start();
	CHECK_EQ(put("totp", TOTP | SHA1, 8, key_sha1, -1), 0x9000);
	CHECK_EQ(put("hotp", HOTP | SHA1, 6, key_sha1, -1), 0x9000);
	CHECK_EQ(put("touch", TOTP | SHA256, 7, key_sha256, 0x02), 0x9000);
	CHECK_EQ(put("full", TOTP | SHA256, 6, key_sha256, -1), 0x9000);

	d_reset();
	d_step(1);
	CHECK_EQ(send(0xa4, 0, 0x01), 0x9000);
	CHECK_RSP(0x71, 4, 't', 'o', 't', 'p',
		0x76, 5, 8, 0x41, 0x39, 0x7e, 0xea,
		0x71, 4, 'h', 'o', 't', 'p', 0x77, 1, 6,
		0x71, 5, 't', 'o', 'u', 'c', 'h', 0x7c, 1, 7,
		0x71, 4, 'f', 'u', 'l', 'l',
		0x76, 5, 6, rsp[rsp_len - 4], rsp[rsp_len - 3],
		rsp[rsp_len - 2], rsp[rsp_len - 1]);
	CHECK_EQ(code_at(rsp + rsp_len - 7, 1000000), 119246);

	/* Full: HOTP and touch stay as they are */
	memcpy(want + n, "\x71\x04totp\x75\x15\x08", 9);
	n += 9;
	hmac(&br_sha1_vtable, key_sha1, 20, chal, 8, want + n);
	n += 20;
	memcpy(want + n, "\x71\x04hotp\x77\x01\x06", 9);
	n += 9;
	memcpy(want + n, "\x71\x05touch\x7c\x01\x07", 10);
	n += 10;
	memcpy(want + n, "\x71\x04" "full\x75\x21\x06", 9);
	n += 9;
	hmac(&br_sha256_vtable, key_sha256, 32, chal, 8, want + n);
	n += 32;
	CHECK_EQ(send(0xa4, 0, 0x00), 0x9000);
	CHECK(rsp_is(want, (int)n));

	/* Nobody was asked, and the HOTP counter has not moved */
	CHECK_EQ(mock_ui_confirm_count(), 0);
	CHECK_EQ(calculate_hotp("hotp"), 0x9000);
	check_hotp(0);

	/* Needs a challenge */
	CHECK_EQ(apdu(0xa4, 0, 0x01, NULL, 0), 0x6a80);
	CHECK_EQ(send(0xa4, 0, 0x02), 0x6a86);
}

TEST(empty_list)
{
	start();
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x9000);
	CHECK_EQ(rsp_len, 0);
	d_reset();
	d_step(1);
	CHECK_EQ(send(0xa4, 0, 0x01), 0x9000);
	CHECK_EQ(rsp_len, 0);
	CHECK_EQ(apdu(0xa5, 0, 0, NULL, 0), 0x6985);
}

/* Access code */

static const uint8_t code_key[16] = {
	0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
	0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
};
static const uint8_t host_chal[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };

static uint16_t set_code(const uint8_t *key, size_t key_len, bool good)
{
	uint8_t mac[20];
	uint8_t tlv[1 + 64];

	hmac(&br_sha1_vtable, key, key_len, host_chal, 8, mac);
	if (!good)
		mac[19] ^= 0x01;
	tlv[0] = TOTP | SHA1;
	memcpy(tlv + 1, key, key_len);
	d_reset();
	d_tlv(0x73, tlv, 1 + key_len);
	d_tlv(0x74, host_chal, 8);
	d_tlv(0x75, mac, 20);
	return send(0x03, 0, 0);
}

/* Answers the challenge of the last SELECT (in sel_chal) */
static uint8_t sel_chal[8];

static uint16_t validate(const uint8_t *key, size_t key_len)
{
	uint8_t mac[20];

	hmac(&br_sha1_vtable, key, key_len, sel_chal, 8, mac);
	d_reset();
	d_tlv(0x75, mac, 20);
	d_tlv(0x74, host_chal, 8);
	return send(0xa3, 0, 0);
}

static void select_locked(void)
{
	CHECK_EQ(select_oath(), 0x9000);
	CHECK_EQ(rsp_len, 28);
	CHECK_MEM(rsp, "\x79\x03\x05\x03\x01\x71\x08", 7);
	CHECK_MEM(rsp + 15, "\x74\x08", 2);
	CHECK_MEM(rsp + 25, "\x7b\x01\x01", 3);
	memcpy(sel_chal, rsp + 17, 8);
}

TEST(access_code)
{
	uint8_t want[22] = { 0x75, 0x14 };
	uint8_t first_chal[8];
	uint8_t wrong[16];

	start();
	CHECK_EQ(put("a", TOTP | SHA1, 8, key_sha1, -1), 0x9000);
	/* Not validating without a code */
	memset(sel_chal, 0, 8);
	CHECK_EQ(validate(code_key, 16), 0x6984);

	/* A host that cannot prove it has the key sets nothing */
	CHECK_EQ(set_code(code_key, 16, false), 0x6a80);
	CHECK_EQ(select_oath(), 0x9000);
	CHECK_EQ(rsp_len, 15);

	CHECK_EQ(set_code(code_key, 16, true), 0x9000);
	/* Whoever set it goes on working */
	CHECK_EQ(calculate("a", 1, 1), 0x9000);
	CHECK_EQ(mock_ui_code_count(), 1);

	select_locked();
	memcpy(first_chal, sel_chal, 8);
	CHECK_EQ(put("b", TOTP | SHA1, 8, key_sha1, -1), 0x6982);
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x6982);
	CHECK_EQ(calculate("a", 1, 1), 0x6982);
	CHECK_EQ(rsp_len, 0);
	d_reset();
	d_step(1);
	CHECK_EQ(send(0xa4, 0, 1), 0x6982);
	d_reset();
	d_name("a");
	CHECK_EQ(send(0x02, 0, 0), 0x6982);
	d_name("b");
	CHECK_EQ(send(0x05, 0, 0), 0x6982);
	CHECK_EQ(apdu(0xa5, 0, 0, NULL, 0), 0x6982);
	CHECK_EQ(set_code(code_key, 16, true), 0x6982);
	d_reset();
	d_tlv(0x73, NULL, 0);
	CHECK_EQ(send(0x03, 0, 0), 0x6982);
	CHECK_EQ(apdu_le(0x80, 0x10, 0, 0, (const uint8_t *)"\1\2\3\4", 4, -1),
		0x6982);
	CHECK_EQ(clock_get(), 0);
	d_reset();
	d_name("a");
	CHECK_EQ(apdu_le(0x80, 0x12, 1, 0, dat, dat_len, -1), 0x6982);
	CHECK_EQ(mock_ui_code_count(), 1);

	/* A wrong answer, a short one, a missing part */
	memcpy(wrong, code_key, 16);
	wrong[0] ^= 0x80;
	CHECK_EQ(validate(wrong, 16), 0x6a80);
	CHECK_EQ(rsp_len, 0);
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x6982);
	d_reset();
	d_tlv(0x75, "", 0);
	d_tlv(0x74, host_chal, 8);
	CHECK_EQ(send(0xa3, 0, 0), 0x6a80);
	d_reset();
	d_tlv(0x74, host_chal, 8);
	CHECK_EQ(send(0xa3, 0, 0), 0x6a80);
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x6982);

	/* The right one; the badge answers the challenge of the host */
	CHECK_EQ(validate(code_key, 16), 0x9000);
	hmac(&br_sha1_vtable, code_key, 16, host_chal, 8, want + 2);
	CHECK(rsp_is(want, 22));
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x9000);
	CHECK_RSP(0x72, 0x02, 0x21, 'a');
	CHECK_EQ(calculate("a", 1, 1), 0x9000);
	CHECK_EQ(rsp_code(8), 94287082);

	/* Locked again by SELECT, with a new challenge */
	select_locked();
	CHECK(memcmp(first_chal, sel_chal, 8) != 0);
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x6982);
	/* The answer to the old challenge is of no use */
	memcpy(sel_chal, first_chal, 8);
	CHECK_EQ(validate(code_key, 16), 0x6a80);
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x6982);

	/* Locked after a restart */
	power_cycle();
	select_locked();
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x6982);
	CHECK_EQ(validate(code_key, 16), 0x9000);

	/* Remove the code */
	d_reset();
	d_tlv(0x73, NULL, 0);
	CHECK_EQ(send(0x03, 0, 0), 0x9000);
	CHECK(!mock_flash_contains(code_key, 16));
	CHECK_EQ(select_oath(), 0x9000);
	CHECK_EQ(rsp_len, 15);
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x9000);
	CHECK_EQ(rsp_len, 4);
}

TEST(access_code_change_and_malformed)
{
	static const uint8_t key2[] = "another key 1234";

	start();
	CHECK_EQ(set_code(code_key, 16, true), 0x9000);
	select_locked();
	CHECK_EQ(validate(code_key, 16), 0x9000);

	/* Key without challenge and response, unknown algorithm */
	d_reset();
	d_tlv(0x73, "\x21keykeykeykeykeyk", 17);
	CHECK_EQ(send(0x03, 0, 0), 0x6a80);
	d_reset();
	d_tlv(0x73, "\x24keykeykeykeykeyk", 17);
	d_tlv(0x74, host_chal, 8);
	d_tlv(0x75, "01234567890123456789", 20);
	CHECK_EQ(send(0x03, 0, 0), 0x6a80);
	CHECK_EQ(apdu(0x03, 0, 0, NULL, 0), 0x6a80);

	/* The old code still holds */
	select_locked();
	CHECK_EQ(validate(key2, 16), 0x6a80);
	CHECK_EQ(validate(code_key, 16), 0x9000);

	CHECK_EQ(set_code(key2, 16, true), 0x9000);
	select_locked();
	CHECK_EQ(validate(code_key, 16), 0x6a80);
	CHECK_EQ(validate(key2, 16), 0x9000);
}

/* RESET */

TEST(reset)
{
	uint8_t salt[8];

	start();
	memcpy(salt, rsp + 7, 8);
	CHECK_EQ(put("a", TOTP | SHA1, 8, key_sha1, -1), 0x9000);
	CHECK_EQ(put("b", HOTP | SHA256, 6, key_sha256, -1), 0x9000);
	CHECK_EQ(set_code(code_key, 16, true), 0x9000);
	select_locked();

	CHECK_EQ(apdu(0x04, 0x00, 0x00, NULL, 0), 0x6a86);
	CHECK_EQ(apdu(0x04, 0xde, 0x00, NULL, 0), 0x6a86);
	CHECK_EQ(mock_ui_confirm_count(), 0);

	/* The user says no, or nothing */
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(apdu(0x04, 0xde, 0xad, NULL, 0), 0x6985);
	CHECK_STR(mock_ui_last_confirm(), "RESET OATH?");
	CHECK_EQ(apdu(0x04, 0xde, 0xad, NULL, 0), 0x6985);
	CHECK_EQ(mock_ui_confirm_count(), 2);
	select_locked();
	CHECK_EQ(validate(code_key, 16), 0x9000);
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x9000);
	CHECK_EQ(rsp_len, 8);

	/* Works without the access code */
	select_locked();
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(apdu(0x04, 0xde, 0xad, NULL, 0), 0x9000);
	CHECK_EQ(apdu(0xa1, 0, 0, NULL, 0), 0x9000);
	CHECK_EQ(rsp_len, 0);
	CHECK(!mock_flash_contains(key_sha1, 20));
	CHECK(!mock_flash_contains(key_sha256, 32));
	CHECK(!mock_flash_contains(code_key, 16));

	/* No code, and a new name */
	CHECK_EQ(select_oath(), 0x9000);
	CHECK_EQ(rsp_len, 15);
	CHECK(memcmp(rsp + 7, salt, 8) != 0);
}

/* Touch */

TEST(touch_credential)
{
	start();
	CHECK_EQ(put("Example:me", TOTP | SHA1, 8, key_sha1, 0x02), 0x9000);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(calculate("Example:me", 1, 1), 0x9000);
	CHECK_EQ(rsp_code(8), 94287082);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_STR(mock_ui_last_confirm(), "Example?");
	CHECK_STR(mock_ui_text(), "94287082");

	mock_ui_push_answer(UI_NO);
	CHECK_EQ(calculate("Example:me", 1, 1), 0x6982);
	CHECK_EQ(rsp_len, 0);
	CHECK_EQ(mock_ui_confirm_count(), 2);

	/* Nobody there: 15 s */
	uint32_t t = millis();
	CHECK_EQ(calculate("Example:me", 1, 0), 0x6982);
	CHECK_EQ(rsp_len, 0);
	CHECK_EQ(mock_ui_confirm_count(), 3);
	CHECK_EQ(millis() - t, 15000);

	/* Only the confirmed code reached the display */
	CHECK_EQ(mock_ui_code_count(), 1);
}

TEST(touch_hotp)
{
	start();
	CHECK_EQ(put("h", HOTP | SHA1, 6, key_sha1, 0x02), 0x9000);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(calculate_hotp("h"), 0x9000);
	check_hotp(0);
	/* Declined: the counter stays */
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(calculate_hotp("h"), 0x6982);
	CHECK_EQ(calculate_hotp("h"), 0x6982);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(calculate_hotp("h"), 0x9000);
	check_hotp(1);
	CHECK_STR(mock_ui_last_confirm(), "h?");
}

/* Other instructions and classes */

TEST(unknown_commands)
{
	start();
	CHECK_EQ(apdu(0x06, 0, 0, NULL, 0), 0x6d00);
	CHECK_EQ(apdu(0xa6, 0, 0, NULL, 0), 0x6d00);
	CHECK_EQ(apdu_le(0x80, 0x13, 0, 0, NULL, 0, -1), 0x6d00);
	CHECK_EQ(apdu_le(0x80, 0xa1, 0, 0, NULL, 0, -1), 0x6d00);
	CHECK_EQ(apdu_le(0x84, 0xa1, 0, 0, NULL, 0, -1), 0x6e00);
}

TEST(clock_commands)
{
	static const uint8_t t[4] = { 0x65, 0x4f, 0x3a, 0x80 };

	start();
	CHECK_EQ(apdu_le(0x80, 0x11, 0, 0, NULL, 0, 0), 0x9000);
	CHECK_RSP(0, 0, 0, 0);
	CHECK_EQ(apdu_le(0x80, 0x10, 0, 0, t, 3, -1), 0x6700);
	CHECK_EQ(clock_get(), 0);
	CHECK_EQ(apdu_le(0x80, 0x10, 0, 0, t, 4, -1), 0x9000);
	CHECK_EQ(clock_get(), 0x654f3a80);
	mock_time_advance(5000);
	CHECK_EQ(apdu_le(0x80, 0x11, 0, 0, NULL, 0, 0), 0x9000);
	CHECK_RSP(0x65, 0x4f, 0x3a, 0x85);
}

TEST_MAIN()
