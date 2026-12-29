/* The management applet on the CCID interface, see docs/otp.md. */
#include <string.h>

#include "apps/otp/otp.h"
#include "core/pin.h"
#include "core/ui.h"
#include "core/wipe.h"
#include "transport/ccid.h"

/* F0: proprietary, not registered. "MKEY" "OTP" */
static const uint8_t otp_aid[] = {
	0xf0, 0x4d, 0x4b, 0x45, 0x59, 0x4f, 0x54, 0x50,
};

#define OTP_PROTOCOL_VERSION 0x01

#define INS_SELECT 0xa4
#define INS_PROGRAM 0x01
#define INS_DELETE 0x02
#define INS_SWAP 0x03
#define INS_SET_CODE 0x04
#define INS_STATUS 0x10
#define INS_VERIFY 0x20
#define INS_CALCULATE 0x30

#define SW_VERIFY_FAILED 0x63c0 /* low nibble: tries left */
#define SW_MEMORY_FAILURE 0x6581
#define SW_CONFIRM_TIMEOUT 0x6600
#define SW_AUTH_BLOCKED 0x6983
#define SW_NO_SPACE 0x6a84
#define SW_SLOT_EMPTY 0x6a88

#define ACCESS_NONE 0x00
#define ACCESS_LOCKED 0x01
#define ACCESS_VERIFIED 0x02

#define OTP_CONFIRM_MS 30000

static const struct pin_cfg access_cfg = {
	.id = OTP_ID_ACCESS,
	.min_len = 4,
	.max_len = 32,
	.tries = 8,
};

/* The access code has been presented since the applet was selected */
static bool verified;

static void applet_reset(void)
{
	verified = false;
}

/* SW_OK if slots may be changed now */
static uint16_t access_check(void)
{
	int tries = pin_tries(&access_cfg);

	if (tries == PIN_ERR_NOT_SET)
		return SW_OK;
	if (tries < 0)
		return SW_MEMORY_FAILURE;
	return verified ? SW_OK : SW_SECURITY_STATUS;
}

static uint16_t confirm(const char *text)
{
	switch (ui_confirm(text, OTP_CONFIRM_MS, ccid_keepalive)) {
	case UI_YES:
		return SW_OK;
	case UI_NO:
		return SW_CONDITIONS_NOT_SATISFIED;
	default:
		return SW_CONFIRM_TIMEOUT;
	}
}

/* Asks with the slot number in place of the '#' of the text */
static uint16_t confirm_slot(const char *text, uint8_t slot)
{
	char buf[24];
	size_t i;

	for (i = 0; text[i] && i < sizeof(buf) - 1; i++)
		buf[i] = text[i] == '#' ? '0' + slot : text[i];
	buf[i] = '\0';
	return confirm(buf);
}

static uint16_t store_sw(int r)
{
	switch (r) {
	case OTP_OK:
		return SW_OK;
	case OTP_ERR_EMPTY:
		return SW_SLOT_EMPTY;
	case OTP_ERR_FULL:
		return SW_NO_SPACE;
	case OTP_ERR_DATA:
		return SW_WRONG_DATA;
	default:
		return SW_MEMORY_FAILURE;
	}
}

static bool slot_ok(const apdu_t *cmd)
{
	return cmd->p1 >= 1 && cmd->p1 <= OTP_SLOTS && cmd->p2 == 0;
}

/* Type, flags and the public parts of the slots; no secret, no counter */
static uint16_t cmd_status(uint8_t *resp, uint16_t resp_max,
		uint16_t *resp_len)
{
	struct otp_slot s;
	uint8_t *p = resp;
	int tries = pin_tries(&access_cfg);

	if (resp_max < 4 + OTP_SLOTS * (4 + OTP_PREFIX_MAX))
		return SW_UNKNOWN;
	*p++ = OTP_PROTOCOL_VERSION;
	if (tries == PIN_ERR_NOT_SET)
		*p++ = ACCESS_NONE;
	else
		*p++ = verified ? ACCESS_VERIFIED : ACCESS_LOCKED;
	*p++ = tries > 0 ? tries : 0;
	*p++ = OTP_SLOTS;
	for (uint8_t slot = 1; slot <= OTP_SLOTS; slot++) {
		int r = otp_slot_load(slot, &s);

		if (r != OTP_OK) {
			*p++ = r == OTP_ERR_EMPTY ? OTP_TYPE_EMPTY :
				OTP_TYPE_DAMAGED;
			*p++ = 0;
			*p++ = 0;
			*p++ = 0;
			continue;
		}
		*p++ = s.type;
		*p++ = s.flags;
		*p++ = s.digits;
		*p++ = s.prefix_len;
		memcpy(p, s.prefix, s.prefix_len);
		p += s.prefix_len;
	}
	wipe(&s, sizeof(s));
	*resp_len = p - resp;
	return SW_OK;
}

static uint16_t cmd_program(const apdu_t *cmd)
{
	struct otp_slot s;
	uint16_t sw;

	if (!slot_ok(cmd))
		return SW_WRONG_P1P2;
	if (otp_slot_parse(&s, cmd->data, cmd->lc) != OTP_OK)
		return SW_WRONG_DATA;
	sw = access_check();
	if (sw == SW_OK)
		sw = confirm_slot("PROGRAM OTP #?", cmd->p1);
	if (sw == SW_OK) {
		sw = store_sw(otp_slot_save(cmd->p1, &s));
		otp_session_reset(otp_slot_phys(cmd->p1));
	}
	wipe(&s, sizeof(s));
	return sw;
}

static uint16_t cmd_delete(const apdu_t *cmd)
{
	uint16_t sw;

	if (!slot_ok(cmd))
		return SW_WRONG_P1P2;
	if (cmd->lc)
		return SW_WRONG_LENGTH;
	if (store_read(OTP_ID_SLOT(otp_slot_phys(cmd->p1)), NULL, 0) ==
			STORE_ERR_NOT_FOUND)
		return SW_SLOT_EMPTY;
	sw = access_check();
	if (sw == SW_OK)
		sw = confirm_slot("DELETE OTP #?", cmd->p1);
	if (sw == SW_OK) {
		sw = store_sw(otp_slot_delete(cmd->p1));
		otp_session_reset(otp_slot_phys(cmd->p1));
	}
	return sw;
}

static uint16_t cmd_swap(const apdu_t *cmd)
{
	uint16_t sw;

	if (cmd->p1 || cmd->p2)
		return SW_WRONG_P1P2;
	if (cmd->lc)
		return SW_WRONG_LENGTH;
	sw = access_check();
	if (sw == SW_OK)
		sw = confirm("SWAP OTP 1 AND 2?");
	if (sw == SW_OK)
		sw = store_sw(otp_slot_swap());
	return sw;
}

/* Sets the access code; without data, removes it */
static uint16_t cmd_set_code(const apdu_t *cmd)
{
	uint16_t sw;
	int r;

	if (cmd->p1 || cmd->p2)
		return SW_WRONG_P1P2;
	if (cmd->lc && (cmd->lc < access_cfg.min_len ||
			cmd->lc > access_cfg.max_len))
		return SW_WRONG_LENGTH;
	sw = access_check();
	if (sw == SW_OK)
		sw = confirm(cmd->lc ? "SET OTP CODE?" : "REMOVE OTP CODE?");
	if (sw != SW_OK)
		return sw;
	if (cmd->lc)
		r = pin_set(&access_cfg, cmd->data, cmd->lc);
	else
		r = pin_clear(&access_cfg);
	verified = false;
	return r == PIN_OK ? SW_OK : SW_MEMORY_FAILURE;
}

/* Presents the access code; without data, asks whether that is needed */
static uint16_t cmd_verify(const apdu_t *cmd)
{
	int tries;

	if (cmd->p1 || cmd->p2)
		return SW_WRONG_P1P2;
	if (cmd->lc == 0) {
		tries = pin_tries(&access_cfg);
		if (tries == PIN_ERR_NOT_SET || (verified && tries > 0))
			return SW_OK;
		if (tries < 0)
			return SW_MEMORY_FAILURE;
		return tries ? SW_VERIFY_FAILED | tries : SW_AUTH_BLOCKED;
	}

	verified = false;
	switch (pin_verify(&access_cfg, cmd->data, cmd->lc)) {
	case PIN_OK:
		verified = true;
		return SW_OK;
	case PIN_ERR_LENGTH:
	case PIN_ERR_WRONG:
		tries = pin_tries(&access_cfg);
		if (tries < 0)
			return SW_MEMORY_FAILURE;
		return tries ? SW_VERIFY_FAILED | tries : SW_AUTH_BLOCKED;
	case PIN_ERR_BLOCKED:
		return SW_AUTH_BLOCKED;
	case PIN_ERR_NOT_SET:
		return SW_CONDITIONS_NOT_SATISFIED;
	default:
		return SW_MEMORY_FAILURE;
	}
}

/* HMAC-SHA1 of the challenge with the secret of an OTP_TYPE_HMAC slot */
static uint16_t cmd_calculate(const apdu_t *cmd, uint8_t *resp,
		uint16_t resp_max, uint16_t *resp_len)
{
	struct otp_slot s;
	uint16_t sw;

	if (!slot_ok(cmd))
		return SW_WRONG_P1P2;
	if (cmd->lc < 1 || cmd->lc > OTP_CHALLENGE_MAX)
		return SW_WRONG_LENGTH;
	if (resp_max < OTP_HMAC_LEN)
		return SW_UNKNOWN;
	sw = store_sw(otp_slot_load(cmd->p1, &s));
	if (sw == SW_OK && s.type != OTP_TYPE_HMAC)
		sw = SW_CONDITIONS_NOT_SATISFIED;
	if (sw == SW_OK && (s.flags & OTP_FLAG_BUTTON))
		sw = confirm_slot("OTP # RESPONSE?", cmd->p1);
	if (sw == SW_OK) {
		otp_hmac_sha1(s.secret, s.secret_len, cmd->data, cmd->lc,
				resp);
		*resp_len = OTP_HMAC_LEN;
	}
	wipe(&s, sizeof(s));
	return sw;
}

static uint16_t otp_process(const apdu_t *cmd, uint8_t *resp,
		uint16_t resp_max, uint16_t *resp_len)
{
	*resp_len = 0;
	if (cmd->cla != 0x00)
		return SW_CLA_NOT_SUPPORTED;

	switch (cmd->ins) {
	case INS_SELECT:
		if (cmd->p1 != 0x04)
			return SW_WRONG_P1P2;
		return cmd_status(resp, resp_max, resp_len);
	case INS_STATUS:
		if (cmd->p1 || cmd->p2)
			return SW_WRONG_P1P2;
		if (cmd->lc)
			return SW_WRONG_LENGTH;
		return cmd_status(resp, resp_max, resp_len);
	case INS_PROGRAM:
		return cmd_program(cmd);
	case INS_DELETE:
		return cmd_delete(cmd);
	case INS_SWAP:
		return cmd_swap(cmd);
	case INS_SET_CODE:
		return cmd_set_code(cmd);
	case INS_VERIFY:
		return cmd_verify(cmd);
	case INS_CALCULATE:
		return cmd_calculate(cmd, resp, resp_max, resp_len);
	default:
		return SW_INS_NOT_SUPPORTED;
	}
}

const applet_t applet_otp = {
	.aid = otp_aid,
	.aid_len = sizeof(otp_aid),
	.select = applet_reset,
	.deselect = applet_reset,
	.process = otp_process,
};
