/*
 * FIDO U2F raw messages (v1.2) over CTAPHID MSG, see u2f.h and
 * docs/u2f.md.
 */
#include <stdbool.h>
#include <string.h>

#include "bearssl.h"

#include "apps/u2f/u2f.h"
#include "core/app.h"
#include "core/counter.h"
#include "core/fidokey.h"
#include "core/time.h"
#include "core/ui.h"
#include "transport/ctaphid.h"

#define VERSION_STRING "U2F_V2"
#define VERSION_LEN 6

#define REGISTER_ID 0x05 /* first byte of a registration response */
#define FLAG_USER_PRESENT 0x01

/* Registration response without certificate and signature */
#define REGISTER_HEAD (1 + FIDOKEY_PUBKEY_LEN + 1 + FIDOKEY_HANDLE_LEN)
/* Authentication response: flags, counter, signature */
#define AUTH_HEAD 5

#define FP_LEN 8

struct apdu {
	uint8_t cla, ins, p1, p2;
	const uint8_t *data;
	uint16_t lc;
};

/*
 * The request the user last said no to, as a fingerprint, so that the
 * host repeating it does not bring the question back at once.
 */
static struct {
	bool active;
	uint8_t fp[FP_LEN];
	uint32_t ms; /* when it was last seen */
} declined;

void u2f_init(void)
{
	declined.active = false;
}

/*
 * Takes a command APDU apart: all cases of ISO 7816-4, short and
 * extended. The expected length (Le) is checked for its form only.
 */
static bool parse_apdu(const uint8_t *req, uint16_t len, struct apdu *a)
{
	uint16_t lc;

	if (len < 4)
		return false;
	a->cla = req[0];
	a->ins = req[1];
	a->p1 = req[2];
	a->p2 = req[3];
	a->data = NULL;
	a->lc = 0;

	/* No data: nothing more, a short Le, or an extended Le */
	if (len == 4 || len == 5)
		return true;
	if (req[4] != 0) {
		lc = req[4];
		if (len != 5 + lc && len != 5 + lc + 1)
			return false;
		a->data = req + 5;
	} else {
		if (len == 7)
			return true;
		if (len < 7)
			return false;
		lc = (uint16_t)((req[5] << 8) | req[6]);
		if (lc == 0 || (len != 7 + lc && len != 7 + lc + 2))
			return false;
		a->data = req + 7;
	}
	a->lc = lc;
	return true;
}

static void fingerprint(const struct apdu *a, uint8_t fp[FP_LEN])
{
	uint8_t hash[br_sha256_SIZE];
	br_sha256_context sha;

	/* The data tells the requests apart, by its length too */
	br_sha256_init(&sha);
	br_sha256_update(&sha, a->data, a->lc);
	br_sha256_out(&sha, hash);
	memcpy(fp, hash, FP_LEN);
}

/*
 * Asks the user. False means "not yet" to the host (6985), whatever the
 * reason: no button in time, the button for no, or a cancel.
 */
static bool user_present(const struct apdu *a, const char *text,
		const char *short_text)
{
	bool keepalive = U2F_KEEPALIVE &&
		(ctaphid_capabilities & CTAPHID_CAP_CBOR);
	uint8_t fp[FP_LEN];
	ui_answer_t answer;

	fingerprint(a, fp);
	if (declined.active) {
		if ((uint32_t)(millis() - declined.ms) < U2F_DECLINE_HOLD_MS &&
				memcmp(fp, declined.fp, FP_LEN) == 0) {
			declined.ms = millis();
			return false;
		}
		declined.active = false;
	}

	/*
	 * KEEPALIVE is not part of U2F: only a host that was told the
	 * device speaks CTAP2 is sure to know it.
	 */
	if (keepalive)
		answer = ui_confirm(text, U2F_UP_BLOCK_MS,
			ctaphid_keepalive_upneeded);
	else
		answer = ui_confirm(short_text, U2F_UP_SLICE_MS, NULL);

	if (answer == UI_NO) {
		declined.active = true;
		memcpy(declined.fp, fp, FP_LEN);
		declined.ms = millis();
	}
	return answer == UI_YES && !ctaphid_cancelled();
}

#if U2F_SHARED_ATTESTATION

static int attest_cert(uint8_t *cert, size_t max)
{
	if (max < u2f_attest_cert_len)
		return -1;
	memcpy(cert, u2f_attest_cert, u2f_attest_cert_len);
	return u2f_attest_cert_len;
}

static int attest_sign(const uint8_t hash[FIDOKEY_HASH_LEN],
		uint8_t sig[FIDOKEY_SIG_DER_MAX])
{
	/* The key is public; BearSSL does not write to it */
	br_ec_private_key sk = {
		BR_EC_secp256r1, (unsigned char *)(uintptr_t)u2f_attest_key,
		U2F_ATTEST_KEY_LEN,
	};

	return (int)br_ecdsa_i31_sign_asn1(&br_ec_p256_m31, &br_sha256_vtable,
		hash, &sk, sig);
}

#else

static int attest_cert(uint8_t *cert, size_t max)
{
	if (max < FIDOKEY_CERT_MAX)
		return -1;
	return fidokey_attest_cert(cert, FIDOKEY_CERT_MAX);
}

static int attest_sign(const uint8_t hash[FIDOKEY_HASH_LEN],
		uint8_t sig[FIDOKEY_SIG_DER_MAX])
{
	return fidokey_attest_sign_der(hash, sig);
}

#endif

/*
 * REGISTER. Request: challenge (32) | application (32).
 * Response: 0x05 | public key (65) | handle length | handle |
 * certificate | signature over
 * 0x00 | application | challenge | handle | public key.
 */
static uint16_t do_register(const struct apdu *a, uint8_t *resp, uint16_t max,
		uint16_t *resp_len)
{
	static const uint8_t zero = 0x00;
	const uint8_t *challenge, *appid;
	uint8_t *pubkey, *handle, *p;
	uint8_t hash[br_sha256_SIZE];
	br_sha256_context sha;
	int len;

	if (a->lc != U2F_CHALLENGE_LEN + U2F_APPID_LEN)
		return U2F_SW_WRONG_LENGTH;
	if (max < REGISTER_HEAD + FIDOKEY_SIG_DER_MAX)
		return U2F_SW_INTERNAL;
	max -= REGISTER_HEAD + FIDOKEY_SIG_DER_MAX;

	if (!user_present(a, U2F_TEXT_REGISTER, U2F_TEXT_REGISTER_SHORT))
		return U2F_SW_CONDITIONS_NOT_SATISFIED;

	challenge = a->data;
	appid = challenge + U2F_CHALLENGE_LEN;
	resp[0] = REGISTER_ID;
	pubkey = resp + 1;
	pubkey[FIDOKEY_PUBKEY_LEN] = FIDOKEY_HANDLE_LEN;
	handle = pubkey + FIDOKEY_PUBKEY_LEN + 1;
	p = handle + FIDOKEY_HANDLE_LEN;
	if (fidokey_create(appid, handle, pubkey) != 0)
		return U2F_SW_INTERNAL;
	len = attest_cert(p, max);
	if (len <= 0)
		return U2F_SW_INTERNAL;
	p += len;

	br_sha256_init(&sha);
	br_sha256_update(&sha, &zero, 1);
	br_sha256_update(&sha, appid, U2F_APPID_LEN);
	br_sha256_update(&sha, challenge, U2F_CHALLENGE_LEN);
	br_sha256_update(&sha, handle, FIDOKEY_HANDLE_LEN);
	br_sha256_update(&sha, pubkey, FIDOKEY_PUBKEY_LEN);
	br_sha256_out(&sha, hash);

	len = attest_sign(hash, p);
	if (len <= 0)
		return U2F_SW_INTERNAL;
	p += len;

	*resp_len = (uint16_t)(p - resp);
	return U2F_SW_OK;
}

/*
 * AUTHENTICATE. Request: challenge (32) | application (32) |
 * handle length | handle.
 * Response: flags | counter (4, big-endian) | signature over
 * application | flags | counter | challenge.
 */
static uint16_t do_authenticate(const struct apdu *a, uint8_t *resp,
		uint16_t max, uint16_t *resp_len)
{
	const uint8_t *challenge, *appid, *handle;
	uint8_t hash[br_sha256_SIZE];
	br_sha256_context sha;
	uint8_t handle_len;
	uint32_t count;
	int len;

	if (a->p1 != U2F_AUTH_ENFORCE && a->p1 != U2F_AUTH_CHECK_ONLY &&
			a->p1 != U2F_AUTH_DONT_ENFORCE)
		return U2F_SW_WRONG_P1P2;
	if (a->lc < U2F_CHALLENGE_LEN + U2F_APPID_LEN + 1)
		return U2F_SW_WRONG_LENGTH;
	challenge = a->data;
	appid = challenge + U2F_CHALLENGE_LEN;
	handle_len = appid[U2F_APPID_LEN];
	handle = appid + U2F_APPID_LEN + 1;
	if (a->lc != U2F_CHALLENGE_LEN + U2F_APPID_LEN + 1 + handle_len)
		return U2F_SW_WRONG_LENGTH;

	len = fidokey_check(appid, handle, handle_len);
	if (len == FIDOKEY_ERR_HANDLE)
		return U2F_SW_WRONG_DATA;
	if (len != 0)
		return U2F_SW_INTERNAL;

	/* Check only: "user presence needed" is the answer for "is ours" */
	if (a->p1 == U2F_AUTH_CHECK_ONLY)
		return U2F_SW_CONDITIONS_NOT_SATISFIED;

	if (max < AUTH_HEAD + FIDOKEY_SIG_DER_MAX)
		return U2F_SW_INTERNAL;

	resp[0] = 0;
	if (a->p1 == U2F_AUTH_ENFORCE) {
		if (!user_present(a, U2F_TEXT_LOGIN, U2F_TEXT_LOGIN))
			return U2F_SW_CONDITIONS_NOT_SATISFIED;
		resp[0] = FLAG_USER_PRESENT;
	}

	count = counter_next();
	if (count == 0)
		return U2F_SW_INTERNAL;
	resp[1] = (uint8_t)(count >> 24);
	resp[2] = (uint8_t)(count >> 16);
	resp[3] = (uint8_t)(count >> 8);
	resp[4] = (uint8_t)count;

	br_sha256_init(&sha);
	br_sha256_update(&sha, appid, U2F_APPID_LEN);
	br_sha256_update(&sha, resp, AUTH_HEAD);
	br_sha256_update(&sha, challenge, U2F_CHALLENGE_LEN);
	br_sha256_out(&sha, hash);

	len = fidokey_sign_der(appid, handle, handle_len, hash,
		resp + AUTH_HEAD);
	if (len <= 0)
		return U2F_SW_INTERNAL;

	*resp_len = (uint16_t)(AUTH_HEAD + len);
	return U2F_SW_OK;
}

static uint16_t do_version(const struct apdu *a, uint8_t *resp, uint16_t max,
		uint16_t *resp_len)
{
	if (a->lc != 0)
		return U2F_SW_WRONG_LENGTH;
	if (max < VERSION_LEN)
		return U2F_SW_INTERNAL;
	memcpy(resp, VERSION_STRING, VERSION_LEN);
	*resp_len = VERSION_LEN;
	return U2F_SW_OK;
}

uint16_t u2f_handle_apdu(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max)
{
	struct apdu a;
	uint16_t len = 0;
	uint16_t sw;

	if (resp_max < 2)
		return 0;
	resp_max -= 2;

	if (!parse_apdu(req, req_len, &a)) {
		sw = U2F_SW_WRONG_LENGTH;
	} else if (a.cla != 0x00) {
		sw = U2F_SW_CLA_NOT_SUPPORTED;
	} else {
		switch (a.ins) {
		case U2F_INS_REGISTER:
			sw = do_register(&a, resp, resp_max, &len);
			break;
		case U2F_INS_AUTHENTICATE:
			sw = do_authenticate(&a, resp, resp_max, &len);
			break;
		case U2F_INS_VERSION:
			sw = do_version(&a, resp, resp_max, &len);
			break;
		default:
			sw = U2F_SW_INS_NOT_SUPPORTED;
			break;
		}
	}

	/* An error carries no data */
	if (sw != U2F_SW_OK)
		len = 0;
	resp[len] = (uint8_t)(sw >> 8);
	resp[len + 1] = (uint8_t)(sw & 0xff);
	return (uint16_t)(len + 2);
}
