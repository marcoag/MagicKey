/*
 * FIDO2: the CTAP2 commands on the CTAPHID transport. See docs/fido2.md.
 *
 * This file has the dispatcher, authenticatorGetInfo, authenticatorReset
 * and authenticatorSelection. Credentials are in fido2_cred.c, the PIN in
 * fido2_pin.c, the CBOR coder in fido2_cbor.c.
 */
#include <string.h>

#include "core/app.h"
#include "core/fidokey.h"
#include "core/time.h"
#include "core/ui.h"
#include "transport/ctaphid.h"

#include "fido2_priv.h"

/*
 * The AAGUID of this firmware: 585d2d03-18ea-0e90-f161-9e61428214cd.
 * A random value made once for the project; it names the model, not the
 * badge, and is the same on every badge.
 */
const uint8_t fido2_aaguid[16] = {
	0x58, 0x5d, 0x2d, 0x03, 0x18, 0xea, 0x0e, 0x90,
	0xf1, 0x61, 0x9e, 0x61, 0x42, 0x82, 0x14, 0xcd,
};

static uint32_t boot_ms;
static bool reset_window_closed;

uint8_t fido2_top_begin(struct fido2_top *t, const uint8_t *buf, size_t len)
{
	struct fido2_cbor_rd all;

	fido2_cbor_rd_init(&t->rd, buf, len);
	t->left = 0;
	t->last = 0;
	t->bad = false;
	if (len == 0)
		return CTAP2_OK;
	all = t->rd;
	if (!fido2_cbor_skip(&all) || all.p != all.end)
		return CTAP2_ERR_INVALID_CBOR;
	if (!fido2_cbor_map(&t->rd, &t->left))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	return CTAP2_OK;
}

uint32_t fido2_top_next(struct fido2_top *t)
{
	uint32_t key;

	if (t->left == 0)
		return 0;
	t->left--;
	if (!fido2_cbor_uint(&t->rd, &key) || key <= t->last) {
		t->bad = true;
		t->left = 0;
		return 0;
	}
	t->last = key;
	return key;
}

bool fido2_raw_item(struct fido2_cbor_rd *r, uint8_t major,
		struct fido2_slice *out)
{
	const uint8_t *start = r->p;

	if (fido2_cbor_peek(r) != major || !fido2_cbor_skip(r))
		return false;
	out->p = start;
	out->len = (uint16_t)(r->p - start);
	return true;
}

void fido2_put_cose_key(struct fido2_cbor_wr *w, int32_t alg,
		const uint8_t *pub)
{
	fido2_cbor_put_map(w, 5);
	fido2_cbor_put_int(w, 1); /* kty: EC2 */
	fido2_cbor_put_int(w, 2);
	fido2_cbor_put_int(w, 3); /* alg */
	fido2_cbor_put_int(w, alg);
	fido2_cbor_put_int(w, -1); /* crv: P-256 */
	fido2_cbor_put_int(w, 1);
	fido2_cbor_put_int(w, -2);
	fido2_cbor_put_bytes(w, pub + 1, 32);
	fido2_cbor_put_int(w, -3);
	fido2_cbor_put_bytes(w, pub + 33, 32);
}

uint8_t fido2_ask(const char *verb, const uint8_t *name, size_t name_len)
{
	char text[UI_TEXT_MAX + 1];
	size_t n = strlen(verb);
	/* Room for the name: a space before and the question mark after */
	size_t room = UI_TEXT_MAX - n - 2;

	memcpy(text, verb, n);
	if (name && name_len) {
		text[n++] = ' ';
		if (name_len > room) {
			/* The end of a host name is the part that counts */
			name += name_len - (room - 2);
			name_len = room - 2;
			text[n++] = '.';
			text[n++] = '.';
		}
		for (size_t i = 0; i < name_len; i++)
			text[n++] = name[i] >= 0x20 && name[i] <= 0x7e ?
					(char)name[i] : '?';
	}
	text[n++] = '?';
	text[n] = 0;

	/* A cancel that came before the question would otherwise be lost */
	if (ctaphid_cancelled())
		return CTAP2_ERR_KEEPALIVE_CANCEL;
	switch (ui_confirm(text, FIDO2_UP_TIMEOUT_MS,
			ctaphid_keepalive_upneeded)) {
	case UI_YES:
		return CTAP2_OK;
	case UI_NO:
		return CTAP2_ERR_OPERATION_DENIED;
	default:
		return ctaphid_cancelled() ? CTAP2_ERR_KEEPALIVE_CANCEL :
				CTAP2_ERR_USER_ACTION_TIMEOUT;
	}
}

static uint8_t get_info(struct fido2_cbor_wr *w)
{
	/* U2F is announced when the U2F feature is part of the firmware */
	bool u2f = !(ctaphid_capabilities & CTAPHID_CAP_NMSG);

	fido2_cbor_put_map(w, 12);

	fido2_cbor_put_uint(w, 0x01); /* versions */
	fido2_cbor_put_array(w, u2f ? 3 : 2);
	if (u2f)
		fido2_cbor_put_str(w, "U2F_V2");
	fido2_cbor_put_str(w, "FIDO_2_0");
	fido2_cbor_put_str(w, "FIDO_2_1");

	fido2_cbor_put_uint(w, 0x02); /* extensions */
	fido2_cbor_put_array(w, 2);
	fido2_cbor_put_str(w, "credProtect");
	fido2_cbor_put_str(w, "hmac-secret");

	fido2_cbor_put_uint(w, 0x03);
	fido2_cbor_put_bytes(w, fido2_aaguid, sizeof(fido2_aaguid));

	fido2_cbor_put_uint(w, 0x04); /* options */
	fido2_cbor_put_map(w, 6);
	fido2_cbor_put_str(w, "rk");
	fido2_cbor_put_bool(w, true);
	fido2_cbor_put_str(w, "up");
	fido2_cbor_put_bool(w, true);
	fido2_cbor_put_str(w, "credMgmt");
	fido2_cbor_put_bool(w, true);
	fido2_cbor_put_str(w, "clientPin");
	fido2_cbor_put_bool(w, fido2_pin_is_set());
	fido2_cbor_put_str(w, "pinUvAuthToken");
	fido2_cbor_put_bool(w, true);
	fido2_cbor_put_str(w, "makeCredUvNotRqd");
	fido2_cbor_put_bool(w, true);

	fido2_cbor_put_uint(w, 0x05); /* maxMsgSize */
	fido2_cbor_put_uint(w, CTAPHID_MAX_MESSAGE);

	fido2_cbor_put_uint(w, 0x06); /* pinUvAuthProtocols, preferred first */
	fido2_cbor_put_array(w, 2);
	fido2_cbor_put_uint(w, 2);
	fido2_cbor_put_uint(w, 1);

	fido2_cbor_put_uint(w, 0x07); /* maxCredentialCountInList */
	fido2_cbor_put_uint(w, 8);

	fido2_cbor_put_uint(w, 0x08); /* maxCredentialIdLength */
	fido2_cbor_put_uint(w, FIDOKEY_HANDLE_LEN);

	fido2_cbor_put_uint(w, 0x09); /* transports */
	fido2_cbor_put_array(w, 1);
	fido2_cbor_put_str(w, "usb");

	fido2_cbor_put_uint(w, 0x0a); /* algorithms */
	fido2_cbor_put_array(w, 1);
	fido2_cbor_put_map(w, 2);
	fido2_cbor_put_str(w, "alg");
	fido2_cbor_put_int(w, -7);
	fido2_cbor_put_str(w, "type");
	fido2_cbor_put_str(w, "public-key");

	fido2_cbor_put_uint(w, 0x0d); /* minPINLength */
	fido2_cbor_put_uint(w, FIDO2_PIN_MIN_LEN);

	fido2_cbor_put_uint(w, 0x14); /* remainingDiscoverableCredentials */
	fido2_cbor_put_uint(w, FIDO2_RK_MAX - fido2_cred_count());
	return CTAP2_OK;
}

static bool reset_allowed(void)
{
	if ((uint32_t)(millis() - boot_ms) >= FIDO2_RESET_WINDOW_MS)
		reset_window_closed = true;
	return !reset_window_closed;
}

static uint8_t reset(void)
{
	uint8_t st;
	int err;

	if (!reset_allowed())
		return CTAP2_ERR_NOT_ALLOWED;
	st = fido2_ask("RESET FIDO", NULL, 0);
	if (st)
		return st;
	/* The keys first: without them nothing that is left is of use */
	err = fidokey_reset();
	err |= fido2_cred_wipe();
	if (store_delete(FIDO2_ID_HMAC) == STORE_ERR_IO)
		err = -1;
	if (store_delete(FIDO2_ID_PIN) == STORE_ERR_IO)
		err = -1;
	fido2_pin_init();
	return err ? CTAP1_ERR_OTHER : CTAP2_OK;
}

uint16_t ctap2_handle_cbor(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max)
{
	struct fido2_cbor_wr w;
	const uint8_t *par = req + 1;
	size_t par_len;
	uint8_t st;

	if (resp_max < 1)
		return 0;
	if (req_len < 1) {
		resp[0] = CTAP1_ERR_INVALID_LENGTH;
		return 1;
	}
	par_len = (size_t)req_len - 1;
	fido2_cbor_wr_init(&w, resp + 1, (size_t)resp_max - 1);

	/* A getNextAssertion or an enumeration ends with any other command */
	if (req[0] != CTAP2_GET_NEXT_ASSERTION &&
			req[0] != CTAP2_CREDENTIAL_MANAGEMENT)
		fido2_cred_forget();

	switch (req[0]) {
	case CTAP2_MAKE_CREDENTIAL:
		ctaphid_keepalive(CTAPHID_STATUS_PROCESSING);
		st = fido2_make_credential(par, par_len, &w);
		break;
	case CTAP2_GET_ASSERTION:
		ctaphid_keepalive(CTAPHID_STATUS_PROCESSING);
		st = fido2_get_assertion(par, par_len, &w);
		break;
	case CTAP2_GET_NEXT_ASSERTION:
		ctaphid_keepalive(CTAPHID_STATUS_PROCESSING);
		st = fido2_get_next_assertion(&w);
		break;
	case CTAP2_GET_INFO:
		st = get_info(&w);
		break;
	case CTAP2_CLIENT_PIN:
		ctaphid_keepalive(CTAPHID_STATUS_PROCESSING);
		st = fido2_client_pin(par, par_len, &w);
		break;
	case CTAP2_RESET:
		st = reset();
		break;
	case CTAP2_CREDENTIAL_MANAGEMENT:
		st = fido2_cred_mgmt(par, par_len, &w);
		break;
	case CTAP2_SELECTION:
		st = fido2_ask("SELECT", NULL, 0);
		break;
	default:
		st = CTAP1_ERR_INVALID_COMMAND;
		break;
	}
	if (st == CTAP2_OK && w.overflow)
		st = CTAP1_ERR_OTHER;
	resp[0] = st;
	if (st != CTAP2_OK)
		return 1;
	return (uint16_t)(1 + (w.p - (resp + 1)));
}

void fido2_init(void)
{
	boot_ms = millis();
	reset_window_closed = false;
	fido2_pin_init();
	fido2_cred_forget();
}

void fido2_tick(void)
{
	reset_allowed();
	fido2_cred_tick();
}
