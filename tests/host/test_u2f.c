/*
 * FIDO U2F: every command and error of u2f_handle_apdu(), the signatures
 * checked with BearSSL, and the behaviour towards the host through the
 * CTAPHID transport.
 */
#include "bearssl.h"

#include "apps/u2f/u2f.h"
#include "core/app.h"
#include "core/counter.h"
#include "core/fidokey.h"
#include "core/store.h"
#include "core/time.h"
#include "transport/ctaphid.h"
#include "test.h"

#define SW_OK 0x9000
#define SW_WRONG_LENGTH 0x6700
#define SW_UP_NEEDED 0x6985
#define SW_WRONG_DATA 0x6a80
#define SW_WRONG_P1P2 0x6a86
#define SW_INS 0x6d00
#define SW_CLA 0x6e00
#define SW_INTERNAL 0x6f00

#define REG_HEAD 132 /* 0x05, key, length, handle */

static uint8_t req[CTAPHID_MAX_MESSAGE];
static uint8_t resp[CTAPHID_MAX_MESSAGE + 16];
static uint16_t resp_len;

static uint8_t chal[32], app_a[32], app_b[32];

/* A credential made by do_register_ok() */
static uint8_t reg_pub[65], reg_handle[65];
static const uint8_t *reg_cert, *reg_sig;
static size_t reg_cert_len, reg_sig_len;

/* The feature alone, as on a device without FIDO2 */
static void setup(void)
{
	for (int i = 0; i < 32; i++) {
		chal[i] = (uint8_t)(0xc0 + i);
		app_a[i] = (uint8_t)(0x10 + i);
		app_b[i] = (uint8_t)(0x70 - i);
	}
	ctaphid_init();
	ctaphid_capabilities &= (uint8_t)~(CTAPHID_CAP_CBOR | CTAPHID_CAP_NMSG);
	counter_resync();
	u2f_init();
}

/* Calls the hook with guard bytes behind the response buffer. */
static uint16_t call_max(const uint8_t *apdu, uint16_t len, uint16_t max)
{
	memset(resp, 0xee, sizeof(resp));
	resp_len = u2f_handle_apdu(apdu, len, resp, max);
	CHECK(resp_len <= max);
	for (size_t i = max; i < sizeof(resp); i++) {
		if (resp[i] != 0xee) {
			CHECK(!"wrote behind the response buffer");
			break;
		}
	}
	if (resp_len < 2)
		return 0;
	return (uint16_t)((resp[resp_len - 2] << 8) | resp[resp_len - 1]);
}

static uint16_t call(const uint8_t *apdu, uint16_t len)
{
	return call_max(apdu, len, CTAPHID_MAX_MESSAGE);
}

/* Extended length APDU, as browsers and libfido2 send it. */
static uint16_t apdu_ext(uint8_t ins, uint8_t p1, const uint8_t *data,
		uint16_t lc, bool le)
{
	uint16_t n = 0;

	req[n++] = 0x00;
	req[n++] = ins;
	req[n++] = p1;
	req[n++] = 0x00;
	req[n++] = 0x00;
	req[n++] = (uint8_t)(lc >> 8);
	req[n++] = (uint8_t)lc;
	memcpy(req + n, data, lc);
	n += lc;
	if (le) {
		req[n++] = 0x00;
		req[n++] = 0x00;
	}
	return n;
}

static uint16_t apdu_short(uint8_t ins, uint8_t p1, const uint8_t *data,
		uint8_t lc, bool le)
{
	uint16_t n = 0;

	req[n++] = 0x00;
	req[n++] = ins;
	req[n++] = p1;
	req[n++] = 0x00;
	req[n++] = lc;
	memcpy(req + n, data, lc);
	n += lc;
	if (le)
		req[n++] = 0x00;
	return n;
}

static uint16_t register_apdu(const uint8_t *challenge, const uint8_t *appid)
{
	uint8_t data[64];

	memcpy(data, challenge, 32);
	memcpy(data + 32, appid, 32);
	return apdu_ext(U2F_INS_REGISTER, 0x00, data, 64, true);
}

static uint16_t auth_apdu(uint8_t p1, const uint8_t *challenge,
		const uint8_t *appid, const uint8_t *handle, uint8_t handle_len)
{
	uint8_t data[65 + 255];

	memcpy(data, challenge, 32);
	memcpy(data + 32, appid, 32);
	data[64] = handle_len;
	memcpy(data + 65, handle, handle_len);
	return apdu_ext(U2F_INS_AUTHENTICATE, p1, data, 65 + handle_len, true);
}

static void sha256(const uint8_t *parts[], const size_t lens[], int n,
		uint8_t hash[32])
{
	br_sha256_context sha;

	br_sha256_init(&sha);
	for (int i = 0; i < n; i++)
		br_sha256_update(&sha, parts[i], lens[i]);
	br_sha256_out(&sha, hash);
}

static bool verify_der(const uint8_t *pub, const uint8_t *hash,
		const uint8_t *sig, size_t len)
{
	br_ec_public_key pk = { BR_EC_secp256r1, (unsigned char *)pub, 65 };

	return br_ecdsa_i31_vrfy_asn1(&br_ec_p256_m31, hash, 32, &pk, sig,
		len) == 1;
}

/* Length of the DER element at p, header included; 0 if it overruns. */
static size_t der_total(const uint8_t *p, size_t avail)
{
	size_t len, head;

	if (avail < 2)
		return 0;
	if (p[1] < 0x80) {
		len = p[1];
		head = 2;
	} else if (p[1] == 0x81 && avail >= 3) {
		len = p[2];
		head = 3;
	} else if (p[1] == 0x82 && avail >= 4) {
		len = ((size_t)p[2] << 8) | p[3];
		head = 4;
	} else {
		return 0;
	}
	return head + len <= avail ? head + len : 0;
}

/*
 * Finds the public key in a certificate and checks the signature of the
 * certificate with it (the certificates here are self-signed).
 */
static bool cert_pubkey(const uint8_t *cert, size_t len, const uint8_t **pub)
{
	static const uint8_t spki[] = {
		0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
		0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
		0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
	};
	static const uint8_t alg[] = {
		0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
		0x03, 0x02,
	};
	const uint8_t *tbs, *p, *end = cert + len;
	const uint8_t *parts[1];
	size_t lens[1];
	size_t tbs_len, sig_len;
	uint8_t hash[32];

	if (cert[0] != 0x30 || der_total(cert, len) != len)
		return false;
	tbs = cert + (cert[1] == 0x82 ? 4 : cert[1] == 0x81 ? 3 : 2);
	tbs_len = der_total(tbs, (size_t)(end - tbs));
	if (tbs[0] != 0x30 || tbs_len == 0)
		return false;

	*pub = NULL;
	for (p = tbs; p + sizeof(spki) + 65 <= tbs + tbs_len; p++) {
		if (memcmp(p, spki, sizeof(spki)) == 0) {
			*pub = p + sizeof(spki);
			break;
		}
	}
	if (!*pub || (*pub)[0] != 0x04)
		return false;

	p = tbs + tbs_len;
	if ((size_t)(end - p) < sizeof(alg) + 3 ||
			memcmp(p, alg, sizeof(alg)) != 0)
		return false;
	p += sizeof(alg);
	if (p[0] != 0x03 || p[2] != 0x00 || p + 2 + p[1] != end)
		return false;
	sig_len = (size_t)p[1] - 1;
	parts[0] = tbs;
	lens[0] = tbs_len;
	sha256(parts, lens, 1, hash);
	return verify_der(*pub, hash, p + 3, sig_len);
}

/*
 * Takes a registration response in resp apart and checks every part of
 * it against the request.
 */
static void check_registration(const uint8_t *challenge, const uint8_t *appid)
{
	static const uint8_t zero = 0;
	const uint8_t *parts[5];
	const uint8_t *cert_pub;
	size_t lens[5];
	uint8_t hash[32], pub2[65];
	size_t body = (size_t)resp_len - 2;

	CHECK(resp_len > REG_HEAD + 2);
	if (resp_len <= REG_HEAD + 2)
		return;
	CHECK_EQ(resp[0], 0x05);
	CHECK_EQ(resp[1], 0x04);
	CHECK_EQ(resp[66], 65);
	memcpy(reg_pub, resp + 1, 65);
	memcpy(reg_handle, resp + 67, 65);

	/* The handle is one of this badge for this application */
	CHECK_EQ(fidokey_check(appid, reg_handle, 65), 0);
	CHECK_EQ(fidokey_pubkey(appid, reg_handle, 65, pub2), 0);
	CHECK_MEM(pub2, reg_pub, 65);

	reg_cert = resp + REG_HEAD;
	reg_cert_len = der_total(reg_cert, body - REG_HEAD);
	CHECK(reg_cert_len > 0);
	CHECK_EQ(reg_cert[0], 0x30);
	if (reg_cert_len == 0)
		return;
	CHECK(cert_pubkey(reg_cert, reg_cert_len, &cert_pub));

	/* The signature is all that follows, up to the status word */
	reg_sig = reg_cert + reg_cert_len;
	reg_sig_len = body - REG_HEAD - reg_cert_len;
	CHECK(reg_sig_len >= 8 && reg_sig_len <= 72);
	CHECK_EQ(reg_sig[0], 0x30);
	CHECK_EQ(der_total(reg_sig, reg_sig_len), reg_sig_len);

	parts[0] = &zero;
	lens[0] = 1;
	parts[1] = appid;
	lens[1] = 32;
	parts[2] = challenge;
	lens[2] = 32;
	parts[3] = reg_handle;
	lens[3] = 65;
	parts[4] = reg_pub;
	lens[4] = 65;
	sha256(parts, lens, 5, hash);
	if (cert_pub)
		CHECK(verify_der(cert_pub, hash, reg_sig, reg_sig_len));

	/* Not over anything else: another challenge does not verify */
	hash[0] ^= 1;
	if (cert_pub)
		CHECK(!verify_der(cert_pub, hash, reg_sig, reg_sig_len));
}

/* Registers for appid with the user pressing yes. */
static void do_register_ok(const uint8_t *appid)
{
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, register_apdu(chal, appid)), SW_OK);
	check_registration(chal, appid);
}

/* Checks an authentication response in resp. Returns the counter. */
static uint32_t check_assertion(const uint8_t *challenge, const uint8_t *appid,
		const uint8_t *pub, uint8_t flags)
{
	const uint8_t *parts[3];
	size_t lens[3];
	uint8_t hash[32];
	size_t sig_len = (size_t)resp_len - 5 - 2;

	CHECK(resp_len >= 5 + 8 + 2 && resp_len <= 5 + 72 + 2);
	if (resp_len < 5 + 8 + 2)
		return 0;
	CHECK_EQ(resp[0], flags);
	CHECK_EQ(resp[5], 0x30);
	CHECK_EQ(der_total(resp + 5, sig_len), sig_len);

	parts[0] = appid;
	lens[0] = 32;
	parts[1] = resp;
	lens[1] = 5;
	parts[2] = challenge;
	lens[2] = 32;
	sha256(parts, lens, 3, hash);
	CHECK(verify_der(pub, hash, resp + 5, sig_len));
	hash[31] ^= 0x80;
	CHECK(!verify_der(pub, hash, resp + 5, sig_len));

	return ((uint32_t)resp[1] << 24) | ((uint32_t)resp[2] << 16) |
		((uint32_t)resp[3] << 8) | resp[4];
}

static void check_sw_only(uint16_t sw, uint16_t expected)
{
	CHECK_EQ(sw, expected);
	CHECK_EQ(resp_len, 2);
}

/* VERSION */

TEST(version_in_every_encoding)
{
	static const uint8_t case1[] = { 0x00, 0x03, 0x00, 0x00 };
	static const uint8_t case2s[] = { 0x00, 0x03, 0x00, 0x00, 0x00 };
	static const uint8_t case2e[] = {
		0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
	};
	static const uint8_t answer[] = {
		'U', '2', 'F', '_', 'V', '2', 0x90, 0x00,
	};

	setup();
	CHECK_EQ(call(case1, sizeof(case1)), SW_OK);
	CHECK_EQ(resp_len, 8);
	CHECK_MEM(resp, answer, 8);
	CHECK_EQ(call(case2s, sizeof(case2s)), SW_OK);
	CHECK_EQ(resp_len, 8);
	CHECK_MEM(resp, answer, 8);
	CHECK_EQ(call(case2e, sizeof(case2e)), SW_OK);
	CHECK_EQ(resp_len, 8);
	CHECK_MEM(resp, answer, 8);
	CHECK_EQ(mock_ui_confirm_count(), 0);
}

TEST(version_with_data_is_wrong_length)
{
	static const uint8_t short_data[] = {
		0x00, 0x03, 0x00, 0x00, 0x01, 0xaa,
	};
	static const uint8_t ext_data[] = {
		0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01, 0xaa, 0x00, 0x00,
	};

	setup();
	check_sw_only(call(short_data, sizeof(short_data)), SW_WRONG_LENGTH);
	check_sw_only(call(ext_data, sizeof(ext_data)), SW_WRONG_LENGTH);
}

/* Framing */

TEST(malformed_apdus)
{
	static const uint8_t cut[] = { 0x00, 0x03, 0x00 };
	/* Extended marker and one byte: neither Lc nor Le */
	static const uint8_t six[] = { 0x00, 0x03, 0x00, 0x00, 0x00, 0x00 };
	/* Short Lc 3, two bytes of data */
	static const uint8_t short_few[] = {
		0x00, 0x01, 0x00, 0x00, 0x03, 0x01, 0x02,
	};
	/* Short Lc 1, data, Le and one byte more */
	static const uint8_t short_many[] = {
		0x00, 0x01, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
	};
	/* Extended Lc 0 with something behind; VERSION would take it */
	static const uint8_t ext_zero[] = {
		0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	};
	static const uint8_t ext_zero_le[] = {
		0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	};
	/* Extended Lc 2, one byte of data */
	static const uint8_t ext_few[] = {
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01,
	};
	/* Extended Lc 1, data and a short Le */
	static const uint8_t ext_le1[] = {
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
	};
	/* Extended Lc 1, data and three bytes behind */
	static const uint8_t ext_le3[] = {
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
		0x00,
	};

	setup();
	check_sw_only(call(cut, 0), SW_WRONG_LENGTH);
	check_sw_only(call(cut, 1), SW_WRONG_LENGTH);
	check_sw_only(call(cut, 3), SW_WRONG_LENGTH);
	check_sw_only(call(six, sizeof(six)), SW_WRONG_LENGTH);
	check_sw_only(call(short_few, sizeof(short_few)), SW_WRONG_LENGTH);
	check_sw_only(call(short_many, sizeof(short_many)), SW_WRONG_LENGTH);
	check_sw_only(call(ext_zero, sizeof(ext_zero)), SW_WRONG_LENGTH);
	check_sw_only(call(ext_zero_le, sizeof(ext_zero_le)), SW_WRONG_LENGTH);
	check_sw_only(call(ext_few, sizeof(ext_few)), SW_WRONG_LENGTH);
	check_sw_only(call(ext_le1, sizeof(ext_le1)), SW_WRONG_LENGTH);
	check_sw_only(call(ext_le3, sizeof(ext_le3)), SW_WRONG_LENGTH);
	CHECK_EQ(mock_ui_confirm_count(), 0);
}

TEST(malformed_around_a_valid_command)
{
	uint8_t data[64];
	uint16_t n;

	setup();
	memcpy(data, chal, 32);
	memcpy(data + 32, app_a, 32);
	mock_ui_push_answer(UI_YES);

	/* A good REGISTER with one byte of Le after an extended Lc */
	n = apdu_ext(U2F_INS_REGISTER, 0, data, 64, false);
	req[n++] = 0x00;
	check_sw_only(call(req, n), SW_WRONG_LENGTH);
	/* ... with three */
	n = apdu_ext(U2F_INS_REGISTER, 0, data, 64, true);
	req[n++] = 0x00;
	check_sw_only(call(req, n), SW_WRONG_LENGTH);
	/* A short one with two bytes behind the data */
	n = apdu_short(U2F_INS_REGISTER, 0, data, 64, true);
	req[n++] = 0x00;
	check_sw_only(call(req, n), SW_WRONG_LENGTH);
	/* A short one that ends early */
	n = apdu_short(U2F_INS_REGISTER, 0, data, 64, false);
	check_sw_only(call(req, n - 1), SW_WRONG_LENGTH);
	CHECK_EQ(mock_ui_confirm_count(), 0);
}

TEST(wrong_class)
{
	static const uint8_t version80[] = { 0x80, 0x03, 0x00, 0x00 };
	static const uint8_t version01[] = { 0x01, 0x03, 0x00, 0x00, 0x00 };

	setup();
	check_sw_only(call(version80, sizeof(version80)), SW_CLA);
	check_sw_only(call(version01, sizeof(version01)), SW_CLA);
	/* The class is looked at before the instruction */
	req[0] = 0xff;
	req[1] = 0x55;
	req[2] = req[3] = 0;
	check_sw_only(call(req, 4), SW_CLA);
}

TEST(unknown_instructions)
{
	static const uint8_t ins[] = { 0x00, 0x04, 0x0c, 0x40, 0xa4, 0xc0, 0xff };

	setup();
	for (size_t i = 0; i < sizeof(ins); i++) {
		req[0] = 0x00;
		req[1] = ins[i];
		req[2] = req[3] = 0;
		check_sw_only(call(req, 4), SW_INS);
		/* With data too */
		check_sw_only(call(req, apdu_ext(ins[i], 0, chal, 32, true)),
			SW_INS);
	}
	CHECK_EQ(mock_ui_confirm_count(), 0);
}

TEST(response_buffer_too_small)
{
	static const uint8_t version[] = { 0x00, 0x03, 0x00, 0x00 };
	uint16_t n;

	setup();
	/* No room for a status word: the transport reports the error */
	memset(resp, 0xee, sizeof(resp));
	CHECK_EQ(u2f_handle_apdu(version, 4, resp, 0), 0);
	CHECK_EQ(u2f_handle_apdu(version, 4, resp, 1), 0);
	CHECK_EQ(resp[0], 0xee);

	check_sw_only(call_max(version, 4, 2), SW_INTERNAL);
	check_sw_only(call_max(version, 4, 7), SW_INTERNAL);
	CHECK_EQ(call_max(version, 4, 8), SW_OK);

	/* REGISTER: refused before the user is asked */
	mock_ui_push_answer(UI_YES);
	n = register_apdu(chal, app_a);
	check_sw_only(call_max(req, n, 2), SW_INTERNAL);
	check_sw_only(call_max(req, n, REG_HEAD + 72 + 1), SW_INTERNAL);
	CHECK_EQ(mock_ui_confirm_count(), 0);
	/* Room for all but the certificate */
	check_sw_only(call_max(req, n, REG_HEAD + 72 + 2 + 100), SW_INTERNAL);
	CHECK_EQ(mock_ui_confirm_count(), 1);

	do_register_ok(app_a);
	mock_ui_push_answer(UI_YES);
	n = auth_apdu(U2F_AUTH_ENFORCE, chal, app_a, reg_handle, 65);
	check_sw_only(call_max(req, n, 5 + 72 + 1), SW_INTERNAL);
	CHECK_EQ(mock_ui_confirm_count(), 2);
	CHECK_EQ(call_max(req, n, 5 + 72 + 2), SW_OK);
	CHECK_EQ(check_assertion(chal, app_a, reg_pub, 0x01), 1);
}

/* REGISTER */

TEST(register_exact_request)
{
	/* What a host sends: extended length, Le of two zero bytes */
	static const uint8_t request[] = {
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x40,
		/* challenge parameter */
		0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
		0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
		0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
		0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
		/* application parameter */
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
		0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
		0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
		0x00, 0x00,
	};

	setup();
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(request, sizeof(request)), SW_OK);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_STR(mock_ui_last_confirm(), "REG?");
	check_registration(chal, app_a);
	CHECK_EQ(resp[resp_len - 2], 0x90);
	CHECK_EQ(resp[resp_len - 1], 0x00);
	CHECK_EQ(resp_len, REG_HEAD + reg_cert_len + reg_sig_len + 2);
}

TEST(register_in_the_other_encodings)
{
	uint8_t data[64];

	setup();
	memcpy(data, chal, 32);
	memcpy(data + 32, app_a, 32);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, apdu_ext(U2F_INS_REGISTER, 0, data, 64, false)),
		SW_OK);
	check_registration(chal, app_a);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, apdu_short(U2F_INS_REGISTER, 0, data, 64, false)),
		SW_OK);
	check_registration(chal, app_a);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, apdu_short(U2F_INS_REGISTER, 0, data, 64, true)),
		SW_OK);
	check_registration(chal, app_a);

	/* P1 as browsers set it: user presence, individual attestation */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, apdu_ext(U2F_INS_REGISTER, 0x03, data, 64, true)),
		SW_OK);
	check_registration(chal, app_a);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, apdu_ext(U2F_INS_REGISTER, 0x83, data, 64, true)),
		SW_OK);
	check_registration(chal, app_a);
	CHECK_EQ(mock_ui_confirm_count(), 5);
}

TEST(register_wrong_length)
{
	uint8_t data[80] = { 0 };

	setup();
	mock_ui_push_answer(UI_YES);
	check_sw_only(call(req, apdu_ext(U2F_INS_REGISTER, 0, data, 63, true)),
		SW_WRONG_LENGTH);
	check_sw_only(call(req, apdu_ext(U2F_INS_REGISTER, 0, data, 65, true)),
		SW_WRONG_LENGTH);
	check_sw_only(call(req, apdu_short(U2F_INS_REGISTER, 0, data, 32, false)),
		SW_WRONG_LENGTH);
	req[0] = 0x00;
	req[1] = U2F_INS_REGISTER;
	req[2] = req[3] = req[4] = 0;
	check_sw_only(call(req, 4), SW_WRONG_LENGTH);
	check_sw_only(call(req, 5), SW_WRONG_LENGTH);
	CHECK_EQ(mock_ui_confirm_count(), 0);
}

TEST(registrations_differ)
{
	uint8_t pub1[65], handle1[65], cert1[FIDOKEY_CERT_MAX + 64];
	size_t cert1_len;

	setup();
	do_register_ok(app_a);
	memcpy(pub1, reg_pub, 65);
	memcpy(handle1, reg_handle, 65);
	cert1_len = reg_cert_len;
	CHECK(cert1_len <= sizeof(cert1));
	memcpy(cert1, reg_cert, cert1_len);

	do_register_ok(app_a);
	CHECK(memcmp(pub1, reg_pub, 65) != 0);
	CHECK(memcmp(handle1, reg_handle, 65) != 0);
	/* Both still work */
	CHECK_EQ(fidokey_check(app_a, handle1, 65), 0);
	/* The certificate is the same every time */
	CHECK_EQ(reg_cert_len, cert1_len);
	CHECK_MEM(reg_cert, cert1, cert1_len);

	do_register_ok(app_b);
	CHECK_EQ(reg_cert_len, cert1_len);
	CHECK_MEM(reg_cert, cert1, cert1_len);
}

#if U2F_SHARED_ATTESTATION

TEST(attestation_is_the_shared_one)
{
	uint8_t pub[65];
	const uint8_t *cert_pub;
	br_ec_private_key sk = {
		BR_EC_secp256r1, (unsigned char *)u2f_attest_key,
		U2F_ATTEST_KEY_LEN,
	};

	setup();
	do_register_ok(app_a);
	CHECK_EQ(reg_cert_len, u2f_attest_cert_len);
	CHECK_MEM(reg_cert, u2f_attest_cert, u2f_attest_cert_len);

	/* The compiled-in key belongs to the compiled-in certificate */
	CHECK(cert_pubkey(u2f_attest_cert, u2f_attest_cert_len, &cert_pub));
	CHECK_EQ(br_ec_compute_pub(&br_ec_p256_m31, NULL, pub, &sk), 65);
	CHECK_MEM(pub, cert_pub, 65);

	/* Nothing of the badge's own attestation is made or shown */
	CHECK_EQ(store_read(STORE_ID_FIDO_ATTEST_KEY, NULL, 0),
		STORE_ERR_NOT_FOUND);
	CHECK_EQ(store_read(STORE_ID_FIDO_ATTEST_CERT, NULL, 0),
		STORE_ERR_NOT_FOUND);

	/* Another badge (other secrets) shows the same certificate */
	store_wipe();
	do_register_ok(app_a);
	CHECK_EQ(reg_cert_len, u2f_attest_cert_len);
	CHECK_MEM(reg_cert, u2f_attest_cert, u2f_attest_cert_len);
}

#else

TEST(attestation_is_the_one_of_the_badge)
{
	uint8_t cert[FIDOKEY_CERT_MAX];
	int len;

	setup();
	do_register_ok(app_a);
	len = fidokey_attest_cert(cert, sizeof(cert));
	CHECK(len > 0);
	CHECK_EQ(reg_cert_len, (size_t)len);
	CHECK_MEM(reg_cert, cert, reg_cert_len);

	/* Another badge has another one */
	store_wipe();
	do_register_ok(app_a);
	CHECK(reg_cert_len != (size_t)len ||
		memcmp(reg_cert, cert, reg_cert_len) != 0);
}

#endif

TEST(register_needs_the_user)
{
	uint16_t n;

	setup();
	n = register_apdu(chal, app_a);

	/* Nobody presses: "not yet" after the slice, and nothing was made */
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_STR(mock_ui_last_confirm(), "REG?");
	CHECK_EQ(millis(), U2F_UP_SLICE_MS);
	CHECK_EQ(store_read(STORE_ID_FIDO_MASTER, NULL, 0), STORE_ERR_NOT_FOUND);

	/* The host asks again, the question comes again */
	mock_time_advance(200);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 2);

	mock_time_advance(200);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, n), SW_OK);
	CHECK_EQ(mock_ui_confirm_count(), 3);
	check_registration(chal, app_a);
}

TEST(register_declined)
{
	uint8_t chal2[32];
	uint16_t n;

	setup();
	memset(chal2, 0x33, sizeof(chal2));

	mock_ui_push_answer(UI_NO);
	n = register_apdu(chal, app_a);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_EQ(store_read(STORE_ID_FIDO_MASTER, NULL, 0), STORE_ERR_NOT_FOUND);

	/*
	 * The host keeps repeating the request. The user has answered:
	 * no question, even with a yes waiting.
	 */
	mock_ui_push_answer(UI_YES);
	for (int i = 0; i < 40; i++) {
		mock_time_advance(200);
		check_sw_only(call(req, n), SW_UP_NEEDED);
	}
	CHECK_EQ(mock_ui_confirm_count(), 1);
	mock_time_advance(U2F_DECLINE_HOLD_MS - 1);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 1);

	/* P1 does not make it another request */
	req[2] = 0x03;
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 1);

	/* Another request is asked about (and takes the waiting yes) */
	n = register_apdu(chal2, app_a);
	CHECK_EQ(call(req, n), SW_OK);
	CHECK_EQ(mock_ui_confirm_count(), 2);
	check_registration(chal2, app_a);

	/* And that ended the refusal of the first one */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, register_apdu(chal, app_a)), SW_OK);
	CHECK_EQ(mock_ui_confirm_count(), 3);
}

TEST(declined_request_is_asked_again_after_a_pause)
{
	uint16_t n;

	setup();
	mock_ui_push_answer(UI_NO);
	n = register_apdu(chal, app_a);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	mock_time_advance(U2F_DECLINE_HOLD_MS - 1);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 1);

	/* The same bytes after a pause are a new attempt */
	mock_time_advance(U2F_DECLINE_HOLD_MS);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, n), SW_OK);
	CHECK_EQ(mock_ui_confirm_count(), 2);
}

TEST(declined_survives_the_wrap_of_the_clock)
{
	uint16_t n;

	setup();
	mock_time_advance(0xffffffffu - 100);
	mock_ui_push_answer(UI_NO);
	n = register_apdu(chal, app_a);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	mock_time_advance(300);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	mock_time_advance(U2F_DECLINE_HOLD_MS);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 2);
}

TEST(init_forgets_the_declined_request)
{
	uint16_t n;

	setup();
	mock_ui_push_answer(UI_NO);
	n = register_apdu(chal, app_a);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	u2f_init();
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 2);
}

TEST(register_store_failure)
{
	setup();
	mock_ui_push_answer(UI_YES);
	mock_flash_fail_next(100000);
	check_sw_only(call(req, register_apdu(chal, app_a)), SW_INTERNAL);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	mock_flash_fail_next(0);
	do_register_ok(app_a);
}

/* AUTHENTICATE */

TEST(authenticate_exact_request)
{
	uint8_t request[7 + 130 + 2];
	uint8_t chal2[32];
	uint32_t count;

	setup();
	do_register_ok(app_a);
	memset(chal2, 0x5a, sizeof(chal2));

	/* 00 02 03 00 | 00 00 82 | challenge | application | 41 | handle | 00 00 */
	request[0] = 0x00;
	request[1] = 0x02;
	request[2] = 0x03;
	request[3] = 0x00;
	request[4] = 0x00;
	request[5] = 0x00;
	request[6] = 0x82;
	memcpy(request + 7, chal2, 32);
	memcpy(request + 39, app_a, 32);
	request[71] = 0x41;
	memcpy(request + 72, reg_handle, 65);
	request[137] = 0x00;
	request[138] = 0x00;

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(request, sizeof(request)), SW_OK);
	CHECK_EQ(mock_ui_confirm_count(), 2);
	CHECK_STR(mock_ui_last_confirm(), "LOGIN?");
	count = check_assertion(chal2, app_a, reg_pub, 0x01);
	CHECK_EQ(count, 1);
	CHECK_EQ(resp[1], 0);
	CHECK_EQ(resp[2], 0);
	CHECK_EQ(resp[3], 0);
	CHECK_EQ(resp[4], 1);

	/* Without Le */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(request, sizeof(request) - 2), SW_OK);
	CHECK_EQ(check_assertion(chal2, app_a, reg_pub, 0x01), 2);

	/* Short encoding, without and with Le */
	request[2] = 0x00;
	request[3] = 0x02;
	request[4] = 0x03;
	request[5] = 0x00;
	request[6] = 0x82;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(request + 2, sizeof(request) - 4), SW_OK);
	CHECK_EQ(check_assertion(chal2, app_a, reg_pub, 0x01), 3);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(request + 2, sizeof(request) - 3), SW_OK);
	CHECK_EQ(check_assertion(chal2, app_a, reg_pub, 0x01), 4);
	CHECK_EQ(mock_ui_confirm_count(), 5);
}

TEST(counter_increases)
{
	uint32_t last = 0, count;

	setup();
	do_register_ok(app_a);
	for (int i = 0; i < 40; i++) {
		chal[0] = (uint8_t)i;
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a,
			reg_handle, 65)), SW_OK);
		count = check_assertion(chal, app_a, reg_pub, 0x01);
		CHECK(count > last);
		last = count;
		/* A reset of the badge in between */
		if (i == 20) {
			store_init();
			counter_resync();
		}
	}
	CHECK(last >= 40);
}

TEST(counter_is_shared_by_all_credentials)
{
	uint8_t pub_a[65], handle_a[65];

	setup();
	do_register_ok(app_a);
	memcpy(pub_a, reg_pub, 65);
	memcpy(handle_a, reg_handle, 65);
	do_register_ok(app_b);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a, handle_a,
		65)), SW_OK);
	CHECK_EQ(check_assertion(chal, app_a, pub_a, 0x01), 1);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_b, reg_handle,
		65)), SW_OK);
	CHECK_EQ(check_assertion(chal, app_b, reg_pub, 0x01), 2);
}

TEST(check_only)
{
	setup();
	do_register_ok(app_a);
	mock_ui_push_answer(UI_YES);

	/* Ours: "user presence needed", and nobody is asked */
	check_sw_only(call(req, auth_apdu(U2F_AUTH_CHECK_ONLY, chal, app_a,
		reg_handle, 65)), SW_UP_NEEDED);
	check_sw_only(call(req, auth_apdu(U2F_AUTH_CHECK_ONLY, chal, app_a,
		reg_handle, 65)), SW_UP_NEEDED);
	/* Not ours */
	check_sw_only(call(req, auth_apdu(U2F_AUTH_CHECK_ONLY, chal, app_b,
		reg_handle, 65)), SW_WRONG_DATA);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_EQ(millis(), 0);

	/* No counter value was used, and the waiting yes is still there */
	CHECK_EQ(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a,
		reg_handle, 65)), SW_OK);
	CHECK_EQ(check_assertion(chal, app_a, reg_pub, 0x01), 1);
	CHECK_EQ(mock_ui_confirm_count(), 2);
}

TEST(dont_enforce_signs_without_the_user)
{
	setup();
	do_register_ok(app_a);
	CHECK_EQ(call(req, auth_apdu(U2F_AUTH_DONT_ENFORCE, chal, app_a,
		reg_handle, 65)), SW_OK);
	/* The flags say that nobody was asked */
	CHECK_EQ(check_assertion(chal, app_a, reg_pub, 0x00), 1);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_EQ(millis(), 0);
}

TEST(handle_of_another_application)
{
	static const uint8_t p1[] = {
		U2F_AUTH_ENFORCE, U2F_AUTH_CHECK_ONLY, U2F_AUTH_DONT_ENFORCE,
	};
	uint8_t handle_a[65];

	setup();
	do_register_ok(app_a);
	memcpy(handle_a, reg_handle, 65);
	do_register_ok(app_b);

	mock_ui_push_answer(UI_YES);
	for (size_t i = 0; i < sizeof(p1); i++) {
		check_sw_only(call(req, auth_apdu(p1[i], chal, app_b, handle_a,
			65)), SW_WRONG_DATA);
		check_sw_only(call(req, auth_apdu(p1[i], chal, app_a,
			reg_handle, 65)), SW_WRONG_DATA);
	}
	/* Nobody was asked and no counter value used */
	CHECK_EQ(mock_ui_confirm_count(), 2);
	CHECK_EQ(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a, handle_a,
		65)), SW_OK);
	CHECK_EQ(resp[4], 1);
}

TEST(bad_handles)
{
	uint8_t bad[255];

	setup();
	do_register_ok(app_a);
	mock_ui_push_answer(UI_YES);

	/* Changed in every part: version, nonce, MAC */
	for (int i = 0; i < 65; i += 8) {
		memcpy(bad, reg_handle, 65);
		bad[i] ^= 0x01;
		check_sw_only(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a,
			bad, 65)), SW_WRONG_DATA);
	}
	/* Other lengths, as other tokens have them */
	memset(bad, 0x77, sizeof(bad));
	memcpy(bad, reg_handle, 65);
	check_sw_only(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a, bad,
		0)), SW_WRONG_DATA);
	check_sw_only(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a, bad,
		64)), SW_WRONG_DATA);
	check_sw_only(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a, bad,
		66)), SW_WRONG_DATA);
	check_sw_only(call(req, auth_apdu(U2F_AUTH_CHECK_ONLY, chal, app_a,
		bad, 255)), SW_WRONG_DATA);
	check_sw_only(call(req, auth_apdu(U2F_AUTH_DONT_ENFORCE, chal, app_a,
		bad, 16)), SW_WRONG_DATA);
	CHECK_EQ(mock_ui_confirm_count(), 1);
}

TEST(handle_of_another_badge)
{
	uint8_t old[65];

	setup();
	do_register_ok(app_a);
	memcpy(old, reg_handle, 65);

	/* Before this badge has a secret at all, and after it made one */
	store_wipe();
	check_sw_only(call(req, auth_apdu(U2F_AUTH_CHECK_ONLY, chal, app_a,
		old, 65)), SW_WRONG_DATA);
	CHECK_EQ(store_read(STORE_ID_FIDO_MASTER, NULL, 0), STORE_ERR_NOT_FOUND);
	do_register_ok(app_a);
	check_sw_only(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a, old,
		65)), SW_WRONG_DATA);
	CHECK_EQ(mock_ui_confirm_count(), 2);
}

TEST(authenticate_wrong_length)
{
	uint8_t data[200];
	uint16_t n;

	setup();
	do_register_ok(app_a);
	mock_ui_push_answer(UI_YES);

	memcpy(data, chal, 32);
	memcpy(data + 32, app_a, 32);
	data[64] = 65;
	memcpy(data + 65, reg_handle, 65);

	/* No data, no handle length */
	req[0] = 0x00;
	req[1] = U2F_INS_AUTHENTICATE;
	req[2] = U2F_AUTH_ENFORCE;
	req[3] = 0;
	check_sw_only(call(req, 4), SW_WRONG_LENGTH);
	n = apdu_ext(U2F_INS_AUTHENTICATE, U2F_AUTH_ENFORCE, data, 64, true);
	check_sw_only(call(req, n), SW_WRONG_LENGTH);
	n = apdu_ext(U2F_INS_AUTHENTICATE, U2F_AUTH_CHECK_ONLY, data, 1, true);
	check_sw_only(call(req, n), SW_WRONG_LENGTH);

	/* The handle shorter or longer than its length byte says */
	n = apdu_ext(U2F_INS_AUTHENTICATE, U2F_AUTH_ENFORCE, data, 129, true);
	check_sw_only(call(req, n), SW_WRONG_LENGTH);
	n = apdu_ext(U2F_INS_AUTHENTICATE, U2F_AUTH_ENFORCE, data, 131, true);
	check_sw_only(call(req, n), SW_WRONG_LENGTH);
	n = apdu_ext(U2F_INS_AUTHENTICATE, U2F_AUTH_DONT_ENFORCE, data, 131,
		false);
	check_sw_only(call(req, n), SW_WRONG_LENGTH);
	data[64] = 64;
	n = apdu_ext(U2F_INS_AUTHENTICATE, U2F_AUTH_CHECK_ONLY, data, 130, true);
	check_sw_only(call(req, n), SW_WRONG_LENGTH);
	CHECK_EQ(mock_ui_confirm_count(), 1);
}

TEST(authenticate_unknown_control_byte)
{
	static const uint8_t p1[] = { 0x00, 0x01, 0x04, 0x09, 0x83, 0xff };

	setup();
	do_register_ok(app_a);
	mock_ui_push_answer(UI_YES);
	for (size_t i = 0; i < sizeof(p1); i++)
		check_sw_only(call(req, auth_apdu(p1[i], chal, app_a,
			reg_handle, 65)), SW_WRONG_P1P2);
	CHECK_EQ(mock_ui_confirm_count(), 1);
}

TEST(authenticate_needs_the_user)
{
	uint16_t n;

	setup();
	do_register_ok(app_a);
	mock_time_advance(1000);
	n = auth_apdu(U2F_AUTH_ENFORCE, chal, app_a, reg_handle, 65);

	/* Nobody presses */
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 2);
	CHECK_STR(mock_ui_last_confirm(), "LOGIN?");
	CHECK_EQ(millis(), 1000 + U2F_UP_SLICE_MS);
	mock_time_advance(100);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 3);

	/* The user says no: no question while the host keeps asking */
	mock_time_advance(100);
	mock_ui_push_answer(UI_NO);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_EQ(mock_ui_confirm_count(), 4);
	mock_ui_push_answer(UI_YES);
	for (int i = 0; i < 20; i++) {
		mock_time_advance(100);
		check_sw_only(call(req, n), SW_UP_NEEDED);
	}
	CHECK_EQ(mock_ui_confirm_count(), 4);

	/* Check-only and "don't enforce" are no business of that refusal */
	check_sw_only(call(req, auth_apdu(U2F_AUTH_CHECK_ONLY, chal, app_a,
		reg_handle, 65)), SW_UP_NEEDED);
	CHECK_EQ(call(req, auth_apdu(U2F_AUTH_DONT_ENFORCE, chal, app_a,
		reg_handle, 65)), SW_OK);
	/* None of the refusals used a counter value */
	CHECK_EQ(check_assertion(chal, app_a, reg_pub, 0x00), 1);

	/* A new login (another challenge) is asked about */
	chal[5] ^= 0xff;
	CHECK_EQ(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a, reg_handle,
		65)), SW_OK);
	CHECK_EQ(mock_ui_confirm_count(), 5);
	CHECK_EQ(check_assertion(chal, app_a, reg_pub, 0x01), 2);
}

TEST(authenticate_counter_failure)
{
	setup();
	do_register_ok(app_a);
	mock_ui_push_answer(UI_YES);
	/* The counter cannot be stored: no signature */
	mock_flash_fail_next(100000);
	check_sw_only(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a,
		reg_handle, 65)), SW_INTERNAL);
	check_sw_only(call(req, auth_apdu(U2F_AUTH_DONT_ENFORCE, chal, app_a,
		reg_handle, 65)), SW_INTERNAL);
	mock_flash_fail_next(0);
	CHECK_EQ(call(req, auth_apdu(U2F_AUTH_DONT_ENFORCE, chal, app_a,
		reg_handle, 65)), SW_OK);
	CHECK(check_assertion(chal, app_a, reg_pub, 0x00) >= 1);
}

TEST(credentials_survive_a_reset_of_the_badge)
{
	setup();
	do_register_ok(app_a);
	store_init();
	counter_resync();
	u2f_init();
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a, reg_handle,
		65)), SW_OK);
	CHECK_EQ(check_assertion(chal, app_a, reg_pub, 0x01), 1);
}

/* With a FIDO2 feature: the device announces CTAP2 */

TEST(with_ctap2_the_question_waits_longer)
{
	uint16_t n;

	setup();
	ctaphid_capabilities |= CTAPHID_CAP_CBOR;

	n = register_apdu(chal, app_a);
	check_sw_only(call(req, n), SW_UP_NEEDED);
	CHECK_STR(mock_ui_last_confirm(), U2F_KEEPALIVE ? "REGISTER?" : "REG?");
	CHECK_EQ(millis(), U2F_KEEPALIVE ? U2F_UP_BLOCK_MS : U2F_UP_SLICE_MS);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, n), SW_OK);
	check_registration(chal, app_a);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a, reg_handle,
		65)), SW_OK);
	CHECK_STR(mock_ui_last_confirm(), "LOGIN?");
	CHECK_EQ(check_assertion(chal, app_a, reg_pub, 0x01), 1);
}

/* Through the transport: the test is the host */

#define INIT_DATA 57
#define CONT_DATA 59

static uint32_t cid;

static void put_cid(uint8_t *report)
{
	report[0] = (uint8_t)(cid >> 24);
	report[1] = (uint8_t)(cid >> 16);
	report[2] = (uint8_t)(cid >> 8);
	report[3] = (uint8_t)cid;
}

static void host_send(uint8_t cmd, const uint8_t *data, uint16_t len)
{
	uint8_t report[USB_PACKET_SIZE] = { 0 };
	uint16_t off = len < INIT_DATA ? len : INIT_DATA;
	uint8_t seq = 0;

	put_cid(report);
	report[4] = cmd;
	report[5] = (uint8_t)(len >> 8);
	report[6] = (uint8_t)len;
	if (off)
		memcpy(report + 7, data, off);
	mock_usb_host_fido_send(report);
	while (off < len) {
		uint16_t n = len - off < CONT_DATA ? len - off : CONT_DATA;

		memset(report, 0, sizeof(report));
		put_cid(report);
		report[4] = seq++;
		memcpy(report + 5, data + off, n);
		mock_usb_host_fido_send(report);
		off += n;
	}
}

/*
 * The next message of the device into resp. Returns its command, 0 if
 * there is none.
 */
static uint8_t host_recv(void)
{
	uint8_t report[USB_PACKET_SIZE];
	uint16_t off;

	if (!mock_usb_host_fido_recv(report))
		return 0;
	resp_len = (uint16_t)((report[5] << 8) | report[6]);
	off = resp_len < INIT_DATA ? resp_len : INIT_DATA;
	memcpy(resp, report + 7, off);
	while (off < resp_len) {
		uint8_t cmd = report[4];
		uint16_t n = resp_len - off < CONT_DATA ? resp_len - off :
			CONT_DATA;

		if (!mock_usb_host_fido_recv(report)) {
			CHECK(!"message is not complete");
			return 0;
		}
		memcpy(resp + off, report + 5, n);
		off += n;
		report[4] = cmd;
	}
	return report[4];
}

/* Opens a channel as a host does. */
static void host_open(void)
{
	static const uint8_t nonce[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

	cid = 0xffffffffu;
	host_send(CTAPHID_INIT, nonce, sizeof(nonce));
	ctaphid_task();
	CHECK_EQ(host_recv(), CTAPHID_INIT);
	CHECK_EQ(resp_len, 17);
	CHECK_MEM(resp, nonce, 8);
	cid = ((uint32_t)resp[8] << 24) | ((uint32_t)resp[9] << 16) |
		((uint32_t)resp[10] << 8) | resp[11];
}

static uint16_t host_sw(void)
{
	return (uint16_t)((resp[resp_len - 2] << 8) | resp[resp_len - 1]);
}

TEST(transport_register_and_login)
{
	setup();
	host_open();
	/* MSG is offered */
	CHECK(!(resp[16] & CTAPHID_CAP_NMSG));

	mock_ui_push_answer(UI_YES);
	host_send(CTAPHID_MSG, req, register_apdu(chal, app_a));
	ctaphid_task();
	CHECK_EQ(host_recv(), CTAPHID_MSG);
	CHECK_EQ(host_sw(), SW_OK);
	check_registration(chal, app_a);
	CHECK_EQ(host_recv(), 0);

	/* A host that looks first, then polls until the button */
	host_send(CTAPHID_MSG, req, auth_apdu(U2F_AUTH_CHECK_ONLY, chal, app_a,
		reg_handle, 65));
	ctaphid_task();
	CHECK_EQ(host_recv(), CTAPHID_MSG);
	check_sw_only(host_sw(), SW_UP_NEEDED);

	for (int i = 0; i < 3; i++) {
		host_send(CTAPHID_MSG, req, auth_apdu(U2F_AUTH_ENFORCE, chal,
			app_a, reg_handle, 65));
		ctaphid_task();
		/* The answer and nothing else: no KEEPALIVE */
		CHECK_EQ(host_recv(), CTAPHID_MSG);
		check_sw_only(host_sw(), SW_UP_NEEDED);
		CHECK_EQ(host_recv(), 0);
		mock_time_advance(200);
	}
	mock_ui_push_answer(UI_YES);
	host_send(CTAPHID_MSG, req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a,
		reg_handle, 65));
	ctaphid_task();
	CHECK_EQ(host_recv(), CTAPHID_MSG);
	CHECK_EQ(host_sw(), SW_OK);
	CHECK_EQ(check_assertion(chal, app_a, reg_pub, 0x01), 1);
	CHECK_EQ(host_recv(), 0);
	CHECK_EQ(mock_ui_confirm_count(), 5);

	host_send(CTAPHID_MSG, (const uint8_t *)"\x00\x03\x00\x00", 4);
	ctaphid_task();
	CHECK_EQ(host_recv(), CTAPHID_MSG);
	CHECK_EQ(resp_len, 8);
	CHECK_MEM(resp, "U2F_V2\x90\x00", 8);
}

#if U2F_KEEPALIVE

TEST(transport_keepalive_with_ctap2)
{
	setup();
	ctaphid_capabilities |= CTAPHID_CAP_CBOR;
	host_open();
	CHECK(resp[16] & CTAPHID_CAP_CBOR);

	mock_ui_push_answer(UI_YES);
	host_send(CTAPHID_MSG, req, register_apdu(chal, app_a));
	ctaphid_task();
	/* "User presence needed" while the question is up, then the answer */
	CHECK_EQ(host_recv(), CTAPHID_KEEPALIVE);
	CHECK_EQ(resp_len, 1);
	CHECK_EQ(resp[0], CTAPHID_STATUS_UPNEEDED);
	CHECK_EQ(host_recv(), CTAPHID_MSG);
	CHECK_EQ(host_sw(), SW_OK);
	check_registration(chal, app_a);

	/* Check-only stays silent */
	host_send(CTAPHID_MSG, req, auth_apdu(U2F_AUTH_CHECK_ONLY, chal, app_a,
		reg_handle, 65));
	ctaphid_task();
	CHECK_EQ(host_recv(), CTAPHID_MSG);
	check_sw_only(host_sw(), SW_UP_NEEDED);
	CHECK_EQ(host_recv(), 0);

	/* Nobody presses: the host gets "not yet" after the long wait */
	host_send(CTAPHID_MSG, req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a,
		reg_handle, 65));
	ctaphid_task();
	CHECK_EQ(host_recv(), CTAPHID_KEEPALIVE);
	CHECK_EQ(host_recv(), CTAPHID_MSG);
	check_sw_only(host_sw(), SW_UP_NEEDED);
	CHECK(!ctaphid_cancelled());
}

TEST(transport_cancel_with_ctap2)
{
	uint32_t before;

	setup();
	ctaphid_capabilities |= CTAPHID_CAP_CBOR;
	host_open();
	do_register_ok(app_a);
	before = millis();

	/* The cancel arrives while the question is up; yes comes too late */
	mock_ui_push_answer(UI_YES);
	host_send(CTAPHID_MSG, req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a,
		reg_handle, 65));
	host_send(CTAPHID_CANCEL, NULL, 0);
	ctaphid_task();
	CHECK(ctaphid_cancelled());
	CHECK_EQ(host_recv(), CTAPHID_KEEPALIVE);
	CHECK_EQ(host_recv(), CTAPHID_MSG);
	check_sw_only(host_sw(), SW_UP_NEEDED);
	/* At once, not after the timeout */
	CHECK_EQ(millis(), before);

	/* The next request is not held back by it */
	mock_ui_push_answer(UI_YES);
	host_send(CTAPHID_MSG, req, auth_apdu(U2F_AUTH_ENFORCE, chal, app_a,
		reg_handle, 65));
	ctaphid_task();
	CHECK_EQ(host_recv(), CTAPHID_KEEPALIVE);
	CHECK_EQ(host_recv(), CTAPHID_MSG);
	CHECK_EQ(host_sw(), SW_OK);
	CHECK_EQ(check_assertion(chal, app_a, reg_pub, 0x01), 1);
}

#endif

TEST_MAIN()
