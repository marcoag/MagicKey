/*
 * PIV card application (NIST SP 800-73-4, part 2) for the CCID
 * dispatcher: selection, PINs, the management key, data objects and the
 * extensions of the common management tools. docs/piv.md has the details.
 */
#include <string.h>

#include "bearssl.h"

#include "core/app.h"
#include "core/pin.h"
#include "core/rng.h"
#include "core/time.h"
#include "core/ui.h"
#include "core/wipe.h"
#include "piv_internal.h"

#define INS_VERIFY 0x20
#define INS_CHANGE_REFERENCE 0x24
#define INS_RESET_RETRY 0x2c
#define INS_GENERATE 0x47
#define INS_AUTHENTICATE 0x87
#define INS_SELECT 0xa4
#define INS_GET_DATA 0xcb
#define INS_PUT_DATA 0xdb
/* Extensions */
#define INS_GET_METADATA 0xf7
#define INS_GET_SERIAL 0xf8
#define INS_SET_PIN_RETRIES 0xfa
#define INS_RESET 0xfb
#define INS_GET_VERSION 0xfd
#define INS_IMPORT_KEY 0xfe
#define INS_SET_MGM_KEY 0xff

#define PIN_LEN 8
#define PIN_MIN 6
#define DEFAULT_TRIES 3

/* Kinds of challenge that wait for the next command */
#define CHAL_NONE 0
#define CHAL_EXTERNAL 1 /* the host has to encrypt it */
#define CHAL_MUTUAL 2 /* the host has to decrypt the witness to it */

/*
 * The level of the extensions, answered to INS FD. Tools decide by it
 * which commands they use: this one stands for metadata (F7) and AES
 * management keys, and for nothing newer.
 */
static const uint8_t compat_version[3] = { 5, 4, 3 };

static const uint8_t piv_aid[] = { 0xa0, 0x00, 0x00, 0x03, 0x08 };

/* RID, PIX and version 1.0 */
static const uint8_t full_aid[] = {
	0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
};
#define AID_WITHOUT_VERSION 9

static const uint8_t select_response[] = {
	0x61, 0x28,
	/* application identifier: the PIX */
	0x4f, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
	/* coexistent tag allocation authority: the RID */
	0x79, 0x07, 0x4f, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08,
	/* cryptographic algorithms, then the object identifier */
	0xac, 0x15,
	0x80, 0x01, PIV_ALG_3DES,
	0x80, 0x01, PIV_ALG_AES128,
	0x80, 0x01, PIV_ALG_AES192,
	0x80, 0x01, PIV_ALG_AES256,
	0x80, 0x01, PIV_ALG_RSA2048,
	0x80, 0x01, PIV_ALG_P256,
	0x06, 0x01, 0x00,
};

/* Discovery object: the full AID; PIN usage policy: application PIN only */
static const uint8_t discovery[] = {
	0x7e, 0x12,
	0x4f, 0x0b, 0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
	0x01, 0x00,
	0x5f, 0x2f, 0x02, 0x40, 0x00,
};

static const uint8_t default_pin[PIN_LEN] = {
	'1', '2', '3', '4', '5', '6', 0xff, 0xff,
};
static const uint8_t default_puk[PIN_LEN] = {
	'1', '2', '3', '4', '5', '6', '7', '8',
};
static const uint8_t default_mgm[24] = {
	1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
	1, 2, 3, 4, 5, 6, 7, 8,
};

/*
 * Default CHUID: the FASC-N of a non-federal issuer, a GUID (filled in
 * with random bytes), an expiration date, empty signature and LRC.
 */
#define CHUID_GUID_OFF 29
static const uint8_t chuid_template[] = {
	0x30, 0x19, 0xd4, 0xe7, 0x39, 0xda, 0x73, 0x9c, 0xed, 0x39, 0xce,
	0x73, 0x9d, 0x83, 0x68, 0x58, 0x21, 0x08, 0x42, 0x10, 0x84, 0x21,
	0xc8, 0x42, 0x10, 0xc3, 0xeb,
	0x34, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0x35, 0x08, '2', '0', '9', '9', '1', '2', '3', '1',
	0x3e, 0x00,
	0xfe, 0x00,
};

/*
 * Default CCC: a card identifier (GSC-RID, manufacturer FF, card type
 * 02, 14 random bytes), container and grammar version 2.1, data model
 * 0x10, and the remaining elements empty.
 */
#define CCC_ID_OFF 9
#define CCC_ID_LEN 14
static const uint8_t ccc_template[] = {
	0xf0, 0x15, 0xa0, 0x00, 0x00, 0x01, 0x16, 0xff, 0x02,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0xf1, 0x01, 0x21,
	0xf2, 0x01, 0x21,
	0xf3, 0x00,
	0xf4, 0x01, 0x00,
	0xf5, 0x01, 0x10,
	0xf6, 0x00,
	0xf7, 0x00,
	0xfa, 0x00,
	0xfb, 0x00,
	0xfc, 0x00,
	0xfd, 0x00,
	0xfe, 0x00,
};

struct piv_session piv_session;

/* More than an RSA 2048 operation of BearSSL puts on the stack */
#define WIPE_STACK_BYTES 4096

__attribute__((noinline)) void piv_wipe_stack(void)
{
	volatile uint8_t area[WIPE_STACK_BYTES];

	for (size_t i = 0; i < sizeof(area); i++)
		area[i] = 0;
}

/*
 * Keeping the host waiting. The transport asks for more time at most
 * once per CCID_WTX_MS, counted from the start of the command, and each
 * request is good for one block waiting time (2.9 s). The big number
 * operations run for a second or more without a chance to call anything,
 * so they must not start just before a request would be due. The applet
 * therefore keeps the same clock as the transport.
 */
void piv_keepalive(void)
{
	uint32_t now = millis();

	ccid_keepalive();
	if ((uint32_t)(now - piv_session.wtx_ms) >= CCID_WTX_MS)
		piv_session.wtx_ms = now;
}

/*
 * To be called before a long step: if the host has last heard from the
 * badge more than fresh_ms ago, waits until the next request is due and
 * sends it, so that the step has a whole waiting time for itself.
 */
void piv_keepalive_before(uint32_t fresh_ms)
{
	if ((uint32_t)(millis() - piv_session.wtx_ms) < fresh_ms)
		return;
	while ((uint32_t)(millis() - piv_session.wtx_ms) < CCID_WTX_MS)
		delay_ms(1);
	piv_keepalive();
}

static void session_reset(void)
{
	uint32_t wtx_ms = piv_session.wtx_ms;

	wipe(&piv_session, sizeof(piv_session));
	piv_session.wtx_ms = wtx_ms;
}

static void pin_cfgs(const struct piv_cfg *cfg, struct pin_cfg *pin,
		struct pin_cfg *puk)
{
	pin->id = PIV_ID(PIV_REC_PIN);
	pin->min_len = pin->max_len = PIN_LEN;
	pin->tries = cfg->pin_tries;
	puk->id = PIV_ID(PIV_REC_PUK);
	puk->min_len = puk->max_len = PIN_LEN;
	puk->tries = cfg->puk_tries;
}

static int cfg_save(const struct piv_cfg *cfg)
{
	return store_write(PIV_ID(PIV_REC_CFG), cfg, sizeof(*cfg)) ? -1 : 0;
}

/* Sets PIN and PUK to their default values with the tries of cfg */
static int default_pins(struct piv_cfg *cfg)
{
	struct pin_cfg pin, puk;

	pin_cfgs(cfg, &pin, &puk);
	cfg->flags |= PIV_FLAG_PIN_DEFAULT | PIV_FLAG_PUK_DEFAULT;
	if (pin_set(&pin, default_pin, PIN_LEN) != PIN_OK
			|| pin_set(&puk, default_puk, PIN_LEN) != PIN_OK)
		return -1;
	return 0;
}

/*
 * First use, and after a reset of the applet: default PIN, PUK and
 * management key, a CHUID and a CCC of this badge. The configuration is
 * written last; without it everything is made again.
 */
static int cfg_create(struct piv_cfg *cfg, const uint8_t *serial)
{
	uint8_t obj[sizeof(chuid_template)];

	memset(cfg, 0, sizeof(*cfg));
	cfg->version = PIV_CFG_VERSION;
	cfg->flags = PIV_FLAG_MGM_DEFAULT;
	cfg->pin_tries = DEFAULT_TRIES;
	cfg->puk_tries = DEFAULT_TRIES;
	cfg->mgm_alg = PIV_ALG_3DES;
	memcpy(cfg->mgm_key, default_mgm, sizeof(default_mgm));
	if (serial)
		memcpy(cfg->serial, serial, sizeof(cfg->serial));
	else
		rng_bytes(cfg->serial, sizeof(cfg->serial));
	cfg->serial[0] &= 0x7f;

	if (default_pins(cfg))
		return -1;

	memcpy(obj, chuid_template, sizeof(chuid_template));
	rng_bytes(obj + CHUID_GUID_OFF, 16);
	if (piv_obj_write(PIV_OBJ_CHUID, obj, sizeof(chuid_template)) != SW_OK)
		return -1;
	memcpy(obj, ccc_template, sizeof(ccc_template));
	rng_bytes(obj + CCC_ID_OFF, CCC_ID_LEN);
	if (piv_obj_write(PIV_OBJ_CCC, obj, sizeof(ccc_template)) != SW_OK)
		return -1;

	return cfg_save(cfg);
}

static int cfg_load(struct piv_cfg *cfg)
{
	int n = store_read(PIV_ID(PIV_REC_CFG), cfg, sizeof(*cfg));

	if (n == (int)sizeof(*cfg) && cfg->version == PIV_CFG_VERSION)
		return 0;
	if (n != STORE_ERR_NOT_FOUND)
		return -1;
	return cfg_create(cfg, NULL);
}

static void put_hex(char *out, uint8_t v)
{
	static const char digits[] = "0123456789ABCDEF";

	out[0] = digits[v >> 4];
	out[1] = digits[v & 15];
}

/*
 * Asks the user according to the touch policy; verb and slot make the
 * question ("SIGN 9A?"). True if the operation may go on.
 */
bool piv_touch(const char *verb, uint8_t slot, uint8_t policy)
{
	char text[16];
	size_t n = strlen(verb);
	uint32_t now = millis();

	if (policy == PIV_TOUCH_NEVER)
		return true;
	if (policy == PIV_TOUCH_CACHED && piv_session.touch_valid
			&& piv_session.touch_slot == slot
			&& (uint32_t)(now - piv_session.touch_ms)
				< PIV_TOUCH_CACHE_MS)
		return true;

	if (n > sizeof(text) - 5)
		n = sizeof(text) - 5;
	memcpy(text, verb, n);
	text[n++] = ' ';
	put_hex(text + n, slot);
	n += 2;
	text[n++] = '?';
	text[n] = '\0';

	piv_session.touch_valid = 0;
	if (ui_confirm(text, PIV_TOUCH_TIMEOUT_MS, piv_keepalive) != UI_YES)
		return false;
	piv_session.touch_valid = 1;
	piv_session.touch_slot = slot;
	piv_session.touch_ms = millis();
	return true;
}

/* SELECT */

static uint16_t do_select(const apdu_t *cmd, uint8_t *resp, uint16_t *resp_len)
{
	struct piv_cfg cfg;
	size_t n = cmd->lc;

	if (cmd->p1 != 0x04)
		return SW_WRONG_P1P2;
	/* Another application of the same RID, or another version of PIV */
	if (n > sizeof(full_aid))
		return SW_FILE_NOT_FOUND;
	if (n > AID_WITHOUT_VERSION)
		n = AID_WITHOUT_VERSION;
	if (memcmp(cmd->data, full_aid, n) != 0)
		return SW_FILE_NOT_FOUND;

	if (cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	wipe(&cfg, sizeof(cfg));
	memcpy(resp, select_response, sizeof(select_response));
	*resp_len = sizeof(select_response);
	return SW_OK;
}

/* PINs */

static uint16_t pin_status(int result, const struct pin_cfg *pc)
{
	int tries;

	switch (result) {
	case PIN_OK:
		return SW_OK;
	case PIN_ERR_BLOCKED:
		return SW_AUTH_BLOCKED;
	case PIN_ERR_WRONG:
		tries = pin_tries(pc);
		if (tries < 0)
			return SW_MEMORY_FAILURE;
		if (tries == 0)
			return SW_AUTH_BLOCKED;
		return SW_PIN_TRIES | (tries > 15 ? 15 : tries);
	case PIN_ERR_LENGTH:
		return SW_WRONG_DATA;
	default:
		return SW_MEMORY_FAILURE;
	}
}

/* 6 to 8 bytes other than FF, then FF up to the length of 8 */
static bool pin_format_ok(const uint8_t *pin)
{
	size_t n = 0;

	while (n < PIN_LEN && pin[n] != 0xff)
		n++;
	if (n < PIN_MIN)
		return false;
	for (size_t i = n; i < PIN_LEN; i++) {
		if (pin[i] != 0xff)
			return false;
	}
	return true;
}

static uint16_t do_verify(const apdu_t *cmd)
{
	struct piv_cfg cfg;
	struct pin_cfg pin, puk;
	int r;

	if (cmd->p1 != 0x00 && cmd->p1 != 0xff)
		return SW_WRONG_P1P2;
	if (cmd->p2 != PIV_REF_PIN)
		return SW_REF_NOT_FOUND;
	if (cmd->p1 == 0xff) {
		if (cmd->lc != 0)
			return SW_WRONG_DATA;
		piv_session.pin_ok = 0;
		return SW_OK;
	}
	if (cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	pin_cfgs(&cfg, &pin, &puk);
	wipe(&cfg, sizeof(cfg));

	if (cmd->lc == 0) {
		if (piv_session.pin_ok)
			return SW_OK;
		r = pin_tries(&pin);
		if (r < 0)
			return SW_MEMORY_FAILURE;
		if (r == 0)
			return SW_AUTH_BLOCKED;
		return SW_PIN_TRIES | (r > 15 ? 15 : r);
	}
	if (cmd->lc != PIN_LEN || !pin_format_ok(cmd->data))
		return SW_WRONG_DATA;

	r = pin_verify(&pin, cmd->data, PIN_LEN);
	piv_session.pin_ok = r == PIN_OK;
	piv_session.pin_fresh = r == PIN_OK;
	return pin_status(r, &pin);
}

static uint16_t do_change_reference(const apdu_t *cmd)
{
	struct piv_cfg cfg;
	struct pin_cfg pin, puk;
	const struct pin_cfg *pc;
	uint8_t flag;
	uint16_t sw;
	int r;

	if (cmd->p1 != 0x00)
		return SW_WRONG_P1P2;
	if (cmd->p2 != PIV_REF_PIN && cmd->p2 != PIV_REF_PUK)
		return SW_REF_NOT_FOUND;
	if (cmd->lc != 2 * PIN_LEN)
		return SW_WRONG_DATA;
	if (cmd->p2 == PIV_REF_PIN && (!pin_format_ok(cmd->data)
			|| !pin_format_ok(cmd->data + PIN_LEN)))
		return SW_WRONG_DATA;
	if (cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	pin_cfgs(&cfg, &pin, &puk);
	if (cmd->p2 == PIV_REF_PIN) {
		pc = &pin;
		flag = PIV_FLAG_PIN_DEFAULT;
	} else {
		pc = &puk;
		flag = PIV_FLAG_PUK_DEFAULT;
	}

	r = pin_change(pc, cmd->data, PIN_LEN, cmd->data + PIN_LEN, PIN_LEN);
	if (cmd->p2 == PIV_REF_PIN)
		piv_session.pin_ok = r == PIN_OK;
	sw = pin_status(r, pc);
	if (r == PIN_OK && (cfg.flags & flag)) {
		cfg.flags &= ~flag;
		(void)cfg_save(&cfg);
	}
	wipe(&cfg, sizeof(cfg));
	return sw;
}

static uint16_t do_reset_retry(const apdu_t *cmd)
{
	struct piv_cfg cfg;
	struct pin_cfg pin, puk;
	uint16_t sw;
	int r;

	if (cmd->p1 != 0x00)
		return SW_WRONG_P1P2;
	if (cmd->p2 != PIV_REF_PIN)
		return SW_REF_NOT_FOUND;
	if (cmd->lc != 2 * PIN_LEN || !pin_format_ok(cmd->data + PIN_LEN))
		return SW_WRONG_DATA;
	if (cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	pin_cfgs(&cfg, &pin, &puk);

	r = pin_unblock(&pin, &puk, cmd->data, PIN_LEN, cmd->data + PIN_LEN,
			PIN_LEN);
	piv_session.pin_ok = 0;
	sw = pin_status(r, &puk);
	if (r == PIN_OK && (cfg.flags & PIV_FLAG_PIN_DEFAULT)) {
		cfg.flags &= ~PIV_FLAG_PIN_DEFAULT;
		(void)cfg_save(&cfg);
	}
	wipe(&cfg, sizeof(cfg));
	return sw;
}

/* Management key */

static size_t mgm_key_len(uint8_t alg)
{
	switch (alg) {
	case PIV_ALG_3DES:
	case PIV_ALG_AES192:
		return 24;
	case PIV_ALG_AES128:
		return 16;
	case PIV_ALG_AES256:
		return 32;
	default:
		return 0;
	}
}

static size_t mgm_block_len(uint8_t alg)
{
	return alg == PIV_ALG_3DES ? 8 : 16;
}

/*
 * Encrypts one block with the management key. BearSSL reads keys and
 * data as words where the processor allows it, so both are aligned.
 */
static void mgm_encrypt(const struct piv_cfg *cfg, uint8_t *block)
{
	uint32_t key[8], iv[4] = { 0 }, data[4];
	size_t blen = mgm_block_len(cfg->mgm_alg);

	memcpy(key, cfg->mgm_key, sizeof(key));
	memcpy(data, block, blen);
	if (cfg->mgm_alg == PIV_ALG_3DES) {
		br_des_ct_cbcenc_keys ctx;

		br_des_ct_cbcenc_init(&ctx, key, 24);
		br_des_ct_cbcenc_run(&ctx, iv, data, blen);
		wipe(&ctx, sizeof(ctx));
	} else {
		br_aes_ct_cbcenc_keys ctx;

		br_aes_ct_cbcenc_init(&ctx, key, mgm_key_len(cfg->mgm_alg));
		br_aes_ct_cbcenc_run(&ctx, iv, data, blen);
		wipe(&ctx, sizeof(ctx));
	}
	memcpy(block, data, blen);
	wipe(key, sizeof(key));
	wipe(data, sizeof(data));
}

#define GA_HAS(part) (1u << (part))

/*
 * GENERAL AUTHENTICATE with the management key.
 *   81 empty                  -> 81 challenge
 *   82 E(challenge)           -> authenticated
 *   80 empty                  -> 80 E(witness)
 *   80 witness, 81 challenge  -> 82 E(challenge), authenticated
 * The second step of each pair must be the very next command.
 */
static uint16_t mgm_auth(const apdu_t *cmd, const struct piv_ga *ga,
		uint8_t chal_kind, uint8_t *resp, uint16_t *resp_len)
{
	struct piv_cfg cfg;
	uint8_t block[16];
	uint16_t sw = SW_WRONG_DATA;
	size_t blen;
	uint8_t has = ga->has;

	if (cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	if (cmd->p1 != cfg.mgm_alg
			&& !(cmd->p1 == 0x00 && cfg.mgm_alg == PIV_ALG_3DES)) {
		sw = SW_WRONG_P1P2;
		goto out;
	}
	blen = mgm_block_len(cfg.mgm_alg);

	/* An empty response after witness and challenge asks for it */
	if (has == (GA_HAS(PIV_GA_WITNESS) | GA_HAS(PIV_GA_CHALLENGE)
			| GA_HAS(PIV_GA_RESPONSE))
			&& ga->len[PIV_GA_RESPONSE] == 0)
		has &= ~GA_HAS(PIV_GA_RESPONSE);

	if ((has == GA_HAS(PIV_GA_WITNESS) && ga->len[PIV_GA_WITNESS] == 0)
			|| (has == GA_HAS(PIV_GA_CHALLENGE)
				&& ga->len[PIV_GA_CHALLENGE] == 0)) {
		bool mutual = has == GA_HAS(PIV_GA_WITNESS);

		if (cfg.mgm_touch && !piv_touch("ADMIN", PIV_REF_MGM,
				PIV_TOUCH_ALWAYS)) {
			sw = SW_SECURITY_STATUS;
			goto out;
		}
		rng_bytes(piv_session.chal, blen);
		piv_session.chal_kind = mutual ? CHAL_MUTUAL : CHAL_EXTERNAL;
		memcpy(block, piv_session.chal, blen);
		if (mutual)
			mgm_encrypt(&cfg, block);
		resp[0] = 0x7c;
		resp[1] = blen + 2;
		resp[2] = mutual ? 0x80 : 0x81;
		resp[3] = blen;
		memcpy(resp + 4, block, blen);
		*resp_len = blen + 4;
		sw = SW_OK;
	} else if (has == GA_HAS(PIV_GA_RESPONSE)
			&& ga->len[PIV_GA_RESPONSE] == blen) {
		if (chal_kind != CHAL_EXTERNAL) {
			sw = SW_CONDITIONS_NOT_SATISFIED;
			goto out;
		}
		memcpy(block, piv_session.chal, blen);
		mgm_encrypt(&cfg, block);
		piv_session.mgm_ok = equal_ct(block,
				ga->val[PIV_GA_RESPONSE], blen);
		sw = piv_session.mgm_ok ? SW_OK : SW_SECURITY_STATUS;
	} else if (has == (GA_HAS(PIV_GA_WITNESS) | GA_HAS(PIV_GA_CHALLENGE))
			&& ga->len[PIV_GA_WITNESS] == blen
			&& ga->len[PIV_GA_CHALLENGE] == blen) {
		if (chal_kind != CHAL_MUTUAL) {
			sw = SW_CONDITIONS_NOT_SATISFIED;
			goto out;
		}
		piv_session.mgm_ok = equal_ct(piv_session.chal,
				ga->val[PIV_GA_WITNESS], blen);
		if (!piv_session.mgm_ok) {
			sw = SW_SECURITY_STATUS;
			goto out;
		}
		memcpy(block, ga->val[PIV_GA_CHALLENGE], blen);
		mgm_encrypt(&cfg, block);
		resp[0] = 0x7c;
		resp[1] = blen + 2;
		resp[2] = 0x82;
		resp[3] = blen;
		memcpy(resp + 4, block, blen);
		*resp_len = blen + 4;
		sw = SW_OK;
	}
out:
	if (chal_kind != CHAL_NONE && piv_session.chal_kind == CHAL_NONE)
		wipe(piv_session.chal, sizeof(piv_session.chal));
	wipe(block, sizeof(block));
	wipe(&cfg, sizeof(cfg));
	return sw;
}

/*
 * Takes a dynamic authentication template apart: one object 7C that
 * fills the data field, holding each of 80, 81, 82 and 85 at most once
 * and nothing else.
 */
static bool ga_parse(const uint8_t *data, size_t len, struct piv_ga *ga)
{
	const uint8_t *tpl, *val;
	size_t pos = 0, tlen, vlen;
	uint8_t tag;

	memset(ga, 0, sizeof(*ga));
	if (!piv_tlv_next(data, len, &pos, &tag, &tpl, &tlen))
		return false;
	if (tag != 0x7c || pos != len)
		return false;
	pos = 0;
	while (pos < tlen) {
		int part;

		if (!piv_tlv_next(tpl, tlen, &pos, &tag, &val, &vlen))
			return false;
		switch (tag) {
		case 0x80:
			part = PIV_GA_WITNESS;
			break;
		case 0x81:
			part = PIV_GA_CHALLENGE;
			break;
		case 0x82:
			part = PIV_GA_RESPONSE;
			break;
		case 0x85:
			part = PIV_GA_EXP;
			break;
		default:
			return false;
		}
		if (ga->has & GA_HAS(part))
			return false;
		ga->has |= GA_HAS(part);
		ga->val[part] = val;
		ga->len[part] = vlen;
	}
	return ga->has != 0;
}

static uint16_t do_authenticate(const apdu_t *cmd, uint8_t chal_kind,
		uint8_t *resp, uint16_t *resp_len)
{
	struct piv_ga ga;
	int idx;

	if (cmd->p2 != PIV_REF_MGM && piv_key_index(cmd->p2) < 0)
		return SW_WRONG_P1P2;
	if (!ga_parse(cmd->data, cmd->lc, &ga))
		return SW_WRONG_DATA;
	if (cmd->p2 == PIV_REF_MGM)
		return mgm_auth(cmd, &ga, chal_kind, resp, resp_len);

	idx = piv_key_index(cmd->p2);
	if (cmd->p1 != PIV_ALG_RSA2048 && cmd->p1 != PIV_ALG_P256)
		return SW_WRONG_P1P2;
	return piv_key_auth(idx, cmd->p2, cmd->p1, &ga, resp, resp_len);
}

/* Data objects */

static uint16_t do_get_data(const apdu_t *cmd, uint8_t *resp,
		uint16_t resp_max, uint16_t *resp_len)
{
	const uint8_t *tag;
	size_t pos = 0, tag_len, head;
	uint16_t sw, len = 0;
	uint8_t t;
	int idx;

	if (cmd->p1 != 0x3f || cmd->p2 != 0xff)
		return SW_WRONG_P1P2;
	if (!piv_tlv_next(cmd->data, cmd->lc, &pos, &t, &tag, &tag_len)
			|| t != 0x5c || pos != cmd->lc)
		return SW_WRONG_DATA;

	if (tag_len == 1 && tag[0] == 0x7e) {
		memcpy(resp, discovery, sizeof(discovery));
		*resp_len = sizeof(discovery);
		return SW_OK;
	}
	idx = piv_obj_index(tag, tag_len);
	if (idx < 0)
		return SW_FILE_NOT_FOUND;
	if (piv_obj_needs_pin(idx) && !piv_session.pin_ok)
		return SW_SECURITY_STATUS;

	/* Room for tag 53 and a length of three bytes, closed up after */
	sw = piv_obj_read(idx, resp + 4, resp_max - 4, &len);
	if (sw != SW_OK)
		return sw;
	head = piv_tlv_head(resp, 0x53, len);
	if (head != 4)
		memmove(resp + head, resp + 4, len);
	*resp_len = head + len;
	return SW_OK;
}

static uint16_t do_put_data(const apdu_t *cmd)
{
	const uint8_t *tag, *val;
	size_t pos = 0, tag_len, val_len;
	uint8_t t;
	int idx;

	if (cmd->p1 != 0x3f || cmd->p2 != 0xff)
		return SW_WRONG_P1P2;
	if (!piv_session.mgm_ok)
		return SW_SECURITY_STATUS;
	/* The discovery object and the BIT group template are fixed */
	if (cmd->lc > 0 && (cmd->data[0] == 0x7e || cmd->data[0] == 0x7f))
		return SW_FUNC_NOT_SUPPORTED;
	if (!piv_tlv_next(cmd->data, cmd->lc, &pos, &t, &tag, &tag_len)
			|| t != 0x5c)
		return SW_WRONG_DATA;
	if (!piv_tlv_next(cmd->data, cmd->lc, &pos, &t, &val, &val_len)
			|| t != 0x53 || pos != cmd->lc)
		return SW_WRONG_DATA;
	idx = piv_obj_index(tag, tag_len);
	if (idx < 0)
		return SW_FILE_NOT_FOUND;
	return piv_obj_write(idx, val, val_len);
}

/* GENERATE ASYMMETRIC KEY PAIR */

static uint16_t do_generate(const apdu_t *cmd, uint8_t *resp,
		uint16_t *resp_len)
{
	static const uint8_t f4[] = { 0x01, 0x00, 0x01 };
	const uint8_t *tpl, *val;
	size_t pos = 0, tlen, vlen;
	uint8_t tag, alg = 0, pin_policy = 0, touch_policy = 0;
	unsigned seen = 0;
	int idx = piv_key_index(cmd->p2);

	if (cmd->p1 != 0x00 || idx < 0)
		return SW_WRONG_P1P2;
	if (!piv_session.mgm_ok)
		return SW_SECURITY_STATUS;
	if (!piv_tlv_next(cmd->data, cmd->lc, &pos, &tag, &tpl, &tlen)
			|| tag != 0xac || pos != cmd->lc)
		return SW_WRONG_DATA;
	pos = 0;
	while (pos < tlen) {
		unsigned bit;

		if (!piv_tlv_next(tpl, tlen, &pos, &tag, &val, &vlen))
			return SW_WRONG_DATA;
		switch (tag) {
		case 0x80: /* algorithm */
			bit = 1;
			alg = vlen == 1 ? val[0] : 0;
			break;
		case 0x81: /* public exponent: only the one in use */
			bit = 2;
			while (vlen > sizeof(f4) && val[0] == 0) {
				val++;
				vlen--;
			}
			if (vlen != sizeof(f4) || memcmp(val, f4, vlen) != 0)
				return SW_WRONG_DATA;
			break;
		case 0xaa: /* PIN policy (extension) */
			bit = 4;
			if (vlen != 1)
				return SW_WRONG_DATA;
			pin_policy = val[0];
			break;
		case 0xab: /* touch policy (extension) */
			bit = 8;
			if (vlen != 1)
				return SW_WRONG_DATA;
			touch_policy = val[0];
			break;
		default:
			return SW_WRONG_DATA;
		}
		if (seen & bit)
			return SW_WRONG_DATA;
		seen |= bit;
	}
	if (!(seen & 1))
		return SW_WRONG_DATA;
	return piv_key_generate(idx, alg, pin_policy, touch_policy, resp,
			resp_len);
}

/* Extensions */

static uint16_t do_import(const apdu_t *cmd)
{
	int idx = piv_key_index(cmd->p2);

	if (idx < 0)
		return SW_WRONG_P1P2;
	if (!piv_session.mgm_ok)
		return SW_SECURITY_STATUS;
	return piv_key_import(idx, cmd->p1, cmd->data, cmd->lc);
}

/* Data: algorithm, 9B, length, key. P2: FF no touch, FE touch. */
static uint16_t do_set_mgm_key(const apdu_t *cmd)
{
	struct piv_cfg cfg;
	uint16_t sw = SW_MEMORY_FAILURE;
	size_t klen;

	if (cmd->p1 != 0xff || (cmd->p2 != 0xff && cmd->p2 != 0xfe))
		return SW_WRONG_P1P2;
	if (!piv_session.mgm_ok)
		return SW_SECURITY_STATUS;
	if (cmd->lc < 3)
		return SW_WRONG_LENGTH;
	klen = mgm_key_len(cmd->data[0]);
	if (klen == 0 || cmd->data[1] != PIV_REF_MGM || cmd->data[2] != klen)
		return SW_WRONG_DATA;
	if (cmd->lc != 3 + klen)
		return SW_WRONG_LENGTH;

	if (cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	cfg.mgm_alg = cmd->data[0];
	cfg.mgm_touch = cmd->p2 == 0xfe;
	memset(cfg.mgm_key, 0, sizeof(cfg.mgm_key));
	memcpy(cfg.mgm_key, cmd->data + 3, klen);
	cfg.flags &= ~PIV_FLAG_MGM_DEFAULT;
	if (cfg.mgm_alg == PIV_ALG_3DES && equal_ct(cfg.mgm_key, default_mgm,
			sizeof(default_mgm)))
		cfg.flags |= PIV_FLAG_MGM_DEFAULT;
	if (cfg_save(&cfg) == 0)
		sw = SW_OK;
	wipe(&cfg, sizeof(cfg));
	return sw;
}

/* P1, P2: tries of PIN and PUK. Both go back to their default values. */
static uint16_t do_set_pin_retries(const apdu_t *cmd)
{
	struct piv_cfg cfg;
	uint16_t sw = SW_MEMORY_FAILURE;

	if (cmd->p1 == 0 || cmd->p2 == 0)
		return SW_WRONG_P1P2;
	if (!piv_session.mgm_ok || !piv_session.pin_ok)
		return SW_SECURITY_STATUS;
	if (cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	cfg.pin_tries = cmd->p1;
	cfg.puk_tries = cmd->p2;
	/* The configuration first: a PIN never has more tries than it says */
	if (cfg_save(&cfg) == 0 && default_pins(&cfg) == 0
			&& cfg_save(&cfg) == 0)
		sw = SW_OK;
	piv_session.pin_ok = 0;
	wipe(&cfg, sizeof(cfg));
	return sw;
}

/* Back to the state of first use; only when PIN and PUK are blocked */
static uint16_t do_reset(const apdu_t *cmd)
{
	struct piv_cfg cfg;
	struct pin_cfg pin, puk;
	uint8_t serial[sizeof(cfg.serial)];

	if (cmd->p1 != 0x00 || cmd->p2 != 0x00)
		return SW_WRONG_P1P2;
	if (cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	pin_cfgs(&cfg, &pin, &puk);
	memcpy(serial, cfg.serial, sizeof(serial));
	wipe(&cfg, sizeof(cfg));
	if (pin_tries(&pin) != 0 || pin_tries(&puk) != 0)
		return SW_CONDITIONS_NOT_SATISFIED;

	piv_key_delete_all();
	piv_obj_delete_all();
	(void)store_delete(PIV_ID(PIV_REC_CFG));
	session_reset();
	if (cfg_create(&cfg, serial))
		return SW_MEMORY_FAILURE;
	wipe(&cfg, sizeof(cfg));
	return SW_OK;
}

static uint16_t do_get_metadata(const apdu_t *cmd, uint8_t *resp,
		uint16_t *resp_len)
{
	struct piv_cfg cfg;
	struct pin_cfg pin, puk;
	size_t n = 0;
	int idx = piv_key_index(cmd->p2);
	int tries;

	if (cmd->p1 != 0x00)
		return SW_WRONG_P1P2;
	if (idx >= 0)
		return piv_key_metadata(idx, cmd->p2, resp, resp_len);
	if (cmd->p2 != PIV_REF_PIN && cmd->p2 != PIV_REF_PUK
			&& cmd->p2 != PIV_REF_MGM)
		return SW_WRONG_P1P2;
	if (cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	pin_cfgs(&cfg, &pin, &puk);

	resp[n++] = 0x01;
	resp[n++] = 1;
	if (cmd->p2 == PIV_REF_MGM) {
		resp[n++] = cfg.mgm_alg;
		resp[n++] = 0x02;
		resp[n++] = 2;
		resp[n++] = PIV_PIN_NEVER;
		resp[n++] = cfg.mgm_touch ? PIV_TOUCH_ALWAYS : PIV_TOUCH_NEVER;
		resp[n++] = 0x05;
		resp[n++] = 1;
		resp[n++] = (cfg.flags & PIV_FLAG_MGM_DEFAULT) != 0;
	} else {
		bool is_pin = cmd->p2 == PIV_REF_PIN;

		tries = pin_tries(is_pin ? &pin : &puk);
		if (tries < 0) {
			wipe(&cfg, sizeof(cfg));
			return SW_MEMORY_FAILURE;
		}
		resp[n++] = 0xff;
		resp[n++] = 0x05;
		resp[n++] = 1;
		resp[n++] = (cfg.flags & (is_pin ? PIV_FLAG_PIN_DEFAULT
				: PIV_FLAG_PUK_DEFAULT)) != 0;
		resp[n++] = 0x06;
		resp[n++] = 2;
		resp[n++] = is_pin ? cfg.pin_tries : cfg.puk_tries;
		resp[n++] = tries;
	}
	wipe(&cfg, sizeof(cfg));
	*resp_len = n;
	return SW_OK;
}

static uint16_t do_get_serial(const apdu_t *cmd, uint8_t *resp,
		uint16_t *resp_len)
{
	struct piv_cfg cfg;

	if (cmd->p1 != 0x00 || cmd->p2 != 0x00)
		return SW_WRONG_P1P2;
	if (cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	memcpy(resp, cfg.serial, sizeof(cfg.serial));
	*resp_len = sizeof(cfg.serial);
	wipe(&cfg, sizeof(cfg));
	return SW_OK;
}

/* The applet */

static void piv_select(void)
{
	session_reset();
}

static void piv_deselect(void)
{
	session_reset();
}

static uint16_t piv_process(const apdu_t *cmd, uint8_t *resp,
		uint16_t resp_max, uint16_t *resp_len)
{
	uint8_t chal_kind;

	*resp_len = 0;
	if (resp_max < CCID_RESP_MAX)
		return SW_UNKNOWN;
	if (cmd->cla != 0x00)
		return SW_CLA_NOT_SUPPORTED;

	piv_session.wtx_ms = millis();
	/* What the previous command set up holds for this command only */
	piv_session.pin_now = piv_session.pin_fresh;
	piv_session.pin_fresh = 0;
	chal_kind = piv_session.chal_kind;
	piv_session.chal_kind = CHAL_NONE;

	switch (cmd->ins) {
	case INS_SELECT:
		return do_select(cmd, resp, resp_len);
	case INS_VERIFY:
		return do_verify(cmd);
	case INS_CHANGE_REFERENCE:
		return do_change_reference(cmd);
	case INS_RESET_RETRY:
		return do_reset_retry(cmd);
	case INS_AUTHENTICATE:
		return do_authenticate(cmd, chal_kind, resp, resp_len);
	case INS_GET_DATA:
		return do_get_data(cmd, resp, resp_max, resp_len);
	case INS_PUT_DATA:
		return do_put_data(cmd);
	case INS_GENERATE:
		return do_generate(cmd, resp, resp_len);
	case INS_IMPORT_KEY:
		return do_import(cmd);
	case INS_SET_MGM_KEY:
		return do_set_mgm_key(cmd);
	case INS_SET_PIN_RETRIES:
		return do_set_pin_retries(cmd);
	case INS_RESET:
		return do_reset(cmd);
	case INS_GET_METADATA:
		return do_get_metadata(cmd, resp, resp_len);
	case INS_GET_SERIAL:
		return do_get_serial(cmd, resp, resp_len);
	case INS_GET_VERSION:
		if (cmd->p1 != 0x00 || cmd->p2 != 0x00)
			return SW_WRONG_P1P2;
		memcpy(resp, compat_version, sizeof(compat_version));
		*resp_len = sizeof(compat_version);
		return SW_OK;
	default:
		return SW_INS_NOT_SUPPORTED;
	}
}

const applet_t applet_piv = {
	.aid = piv_aid,
	.aid_len = sizeof(piv_aid),
	.select = piv_select,
	.deselect = piv_deselect,
	.process = piv_process,
};

void piv_init(void)
{
	piv_obj_cleanup();
}
