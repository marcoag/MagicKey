/*
 * OATH applet: the smart card protocol of the common OATH authenticator
 * applications (AID A0 00 00 05 27 21 01). See docs/oath.md.
 */
#include <string.h>

#include "core/rng.h"
#include "core/time.h"
#include "core/ui.h"
#include "core/wipe.h"
#include "transport/ccid.h"
#include "apps/oath/oath_int.h"

/* The version whose commands are implemented, see docs/oath.md */
#define VERSION_MAJOR 5
#define VERSION_MINOR 3
#define VERSION_PATCH 1

#define INS_PUT 0x01
#define INS_DELETE 0x02
#define INS_SET_CODE 0x03
#define INS_RESET 0x04
#define INS_RENAME 0x05
#define INS_LIST 0xa1
#define INS_CALCULATE 0xa2
#define INS_VALIDATE 0xa3
#define INS_CALCULATE_ALL 0xa4 /* with P1 04 it is SELECT */
#define INS_SEND_REMAINING 0xa5

/* Class 80: extensions of this firmware */
#define CLA_EXT 0x80
#define INS_EXT_SET_CLOCK 0x10
#define INS_EXT_GET_CLOCK 0x11
#define INS_EXT_SET_SHOW 0x12

#define TAG_NAME 0x71
#define TAG_NAME_LIST 0x72
#define TAG_KEY 0x73
#define TAG_CHALLENGE 0x74
#define TAG_RESPONSE 0x75
#define TAG_TRUNCATED 0x76
#define TAG_HOTP 0x77
#define TAG_PROPERTY 0x78
#define TAG_VERSION 0x79
#define TAG_IMF 0x7a
#define TAG_ALGORITHM 0x7b
#define TAG_TOUCH 0x7c

#define SW_MEMORY_FAILURE 0x6581
#define SW_NO_SUCH_OBJECT 0x6984
#define SW_NO_SPACE 0x6a84

#define TOUCH_TIMEOUT_MS 15000
#define SHORT_LE 256

/* The longest entry of a LIST or CALCULATE ALL response */
#define ITEM_MAX (2 + OATH_NAME_MAX + 3 + OATH_MAC_MAX)

static const uint8_t aid[] = { 0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01 };

/* What lasts from SELECT to the next SELECT or power off */
static struct {
	bool locked; /* an access code is set and not validated */
	uint8_t chal[8]; /* for VALIDATE */
} session;

/*
 * A LIST or CALCULATE ALL response is not kept: each part is made when
 * it is asked for, from the place noted here.
 */
static struct {
	uint8_t ins; /* 0: nothing is left */
	uint8_t slot; /* the next credential */
	uint8_t off; /* bytes of its entry that were sent */
	bool truncate;
	uint8_t chal_len;
	uint8_t chal[OATH_CHAL_MAX];
} page;

/* The data objects of a command */
enum {
	F_NAME, F_NAME2, F_KEY, F_CHAL, F_RESP, F_PROP, F_IMF, F_COUNT,
};

#define BIT(f) (1u << (f))

struct fields {
	uint8_t present;
	const uint8_t *val[F_COUNT];
	uint16_t len[F_COUNT];
};

/*
 * Takes the data field apart. Only the objects in allowed may occur, each
 * once (the name twice where F_NAME2 is allowed), in any order.
 */
static bool parse(const uint8_t *p, uint16_t n, uint8_t allowed,
		struct fields *f)
{
	memset(f, 0, sizeof(*f));
	while (n) {
		uint8_t tag = *p++;
		uint16_t len;
		uint8_t field;

		n--;
		if (tag == TAG_PROPERTY) {
			/* The one object without a length */
			len = 1;
		} else {
			if (!n)
				return false;
			len = *p++;
			n--;
			if (len == 0x81 && n >= 1) {
				len = *p++;
				n--;
			} else if (len == 0x82 && n >= 2) {
				len = (uint16_t)((p[0] << 8) | p[1]);
				p += 2;
				n -= 2;
			} else if (len >= 0x80) {
				return false;
			}
		}
		if (len > n)
			return false;

		switch (tag) {
		case TAG_NAME:
			field = (f->present & BIT(F_NAME)) ? F_NAME2 : F_NAME;
			break;
		case TAG_KEY:
			field = F_KEY;
			break;
		case TAG_CHALLENGE:
			field = F_CHAL;
			break;
		case TAG_RESPONSE:
			field = F_RESP;
			break;
		case TAG_PROPERTY:
			field = F_PROP;
			break;
		case TAG_IMF:
			field = F_IMF;
			break;
		default:
			return false;
		}
		if (!(allowed & BIT(field)) || (f->present & BIT(field)))
			return false;
		f->present |= BIT(field);
		f->val[field] = p;
		f->len[field] = len;
		p += len;
		n -= len;
	}
	return true;
}

static bool name_ok(const struct fields *f, int field)
{
	return (f->present & BIT(field)) && f->len[field] >= 1 &&
		f->len[field] <= OATH_NAME_MAX;
}

static void page_drop(void)
{
	wipe(&page, sizeof(page));
}

/* The question for a credential that requires touch. */
static bool touch(const struct oath_cred *c)
{
	char text[OATH_LABEL_MAX + 2];
	size_t n;

	oath_cred_label(c, text);
	n = strlen(text);
	text[n] = '?';
	text[n + 1] = '\0';
	return ui_confirm(text, TOUCH_TIMEOUT_MS, ccid_keepalive) == UI_YES;
}

/* The response object of a calculation: full or truncated. */
static uint8_t put_response(uint8_t *out, uint8_t digits, const uint8_t *mac,
		uint8_t mac_len, bool truncate)
{
	if (truncate) {
		uint32_t t = oath_truncate(mac, mac_len);

		out[0] = TAG_TRUNCATED;
		out[1] = 5;
		out[2] = digits;
		out[3] = t >> 24;
		out[4] = t >> 16;
		out[5] = t >> 8;
		out[6] = t;
		return 7;
	}
	out[0] = TAG_RESPONSE;
	out[1] = 1 + mac_len;
	out[2] = digits;
	memcpy(out + 3, mac, mac_len);
	return 3 + mac_len;
}

/* Entries of LIST and CALCULATE ALL */

/* CALCULATE ALL gives no code for these, only their kind */
static uint8_t item_no_code(const struct oath_cred *c)
{
	if (!oath_cred_is_totp(c))
		return TAG_HOTP;
	if (c->props & OATH_PROP_TOUCH)
		return TAG_TOUCH;
	return 0;
}

static uint8_t item_len(const struct oath_cred *c)
{
	if (page.ins == INS_LIST)
		return 3 + c->name_len;
	if (item_no_code(c))
		return 2 + c->name_len + 3;
	if (page.truncate)
		return 2 + c->name_len + 7;
	return 2 + c->name_len + 3 +
		oath_mac_len(c->type_algo & OATH_ALGO_MASK);
}

static void item_build(const struct oath_cred *c, uint8_t *out)
{
	uint8_t mac[OATH_MAC_MAX];
	uint8_t mac_len;
	uint8_t tag;

	if (page.ins == INS_LIST) {
		out[0] = TAG_NAME_LIST;
		out[1] = 1 + c->name_len;
		out[2] = c->type_algo;
		memcpy(out + 3, oath_cred_name(c), c->name_len);
		return;
	}
	out[0] = TAG_NAME;
	out[1] = c->name_len;
	memcpy(out + 2, oath_cred_name(c), c->name_len);
	out += 2 + c->name_len;

	tag = item_no_code(c);
	if (tag) {
		out[0] = tag;
		out[1] = 1;
		out[2] = c->digits;
		return;
	}
	mac_len = oath_hmac(c->type_algo & OATH_ALGO_MASK, oath_cred_key(c),
			c->key_len, page.chal, page.chal_len, mac);
	put_response(out, c->digits, mac, mac_len, page.truncate);
	wipe(mac, sizeof(mac));
}

/*
 * The next part of the response in progress: up to max bytes. Says with
 * 61xx that more is left, for SEND REMAINING.
 */
static uint16_t page_send(uint8_t *resp, uint16_t max, uint16_t *resp_len)
{
	struct oath_cred c;
	uint8_t item[ITEM_MAX];
	uint32_t left = 0;
	uint16_t n = 0;

	for (uint8_t slot = page.slot; slot < OATH_MAX_CREDS; slot++) {
		uint8_t len, part;

		if (oath_cred_load(slot, &c))
			continue;
		len = item_len(&c);
		if (n == max) {
			left += len;
			continue;
		}
		item_build(&c, item);
		part = len - page.off;
		if (part > max - n) {
			/* The entry goes on in the next part */
			part = (uint8_t)(max - n);
			left += len - page.off - part;
			memcpy(resp + n, item + page.off, part);
			page.off += part;
			page.slot = slot;
		} else {
			memcpy(resp + n, item + page.off, part);
			page.off = 0;
			page.slot = slot + 1;
		}
		n += part;
	}
	wipe(&c, sizeof(c));
	wipe(item, sizeof(item));

	*resp_len = n;
	if (!left) {
		page_drop();
		return SW_OK;
	}
	return SW_BYTES_REMAINING | (left < 0xff ? left : 0xff);
}

/* Commands */

static uint16_t cmd_select(uint8_t *resp, uint16_t *resp_len)
{
	struct oath_cfg cfg;
	uint16_t n = 0;

	if (oath_cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	session.locked = cfg.key_len != 0;

	resp[n++] = TAG_VERSION;
	resp[n++] = 3;
	resp[n++] = VERSION_MAJOR;
	resp[n++] = VERSION_MINOR;
	resp[n++] = VERSION_PATCH;
	resp[n++] = TAG_NAME;
	resp[n++] = OATH_SALT_LEN;
	memcpy(resp + n, cfg.salt, OATH_SALT_LEN);
	n += OATH_SALT_LEN;
	if (session.locked) {
		resp[n++] = TAG_CHALLENGE;
		resp[n++] = sizeof(session.chal);
		memcpy(resp + n, session.chal, sizeof(session.chal));
		n += sizeof(session.chal);
		resp[n++] = TAG_ALGORITHM;
		resp[n++] = 1;
		resp[n++] = cfg.algo;
	}
	wipe(&cfg, sizeof(cfg));
	*resp_len = n;
	return SW_OK;
}

static uint16_t cmd_put(const apdu_t *cmd)
{
	struct fields f;
	struct oath_cred c, old;
	const uint8_t *key;
	uint8_t type, algo;
	uint16_t sw = SW_WRONG_DATA;
	int slot;

	if (!parse(cmd->data, cmd->lc, BIT(F_NAME) | BIT(F_KEY) | BIT(F_PROP) |
			BIT(F_IMF), &f))
		return SW_WRONG_DATA;
	/* The key object: type and algorithm, digits, key */
	if (!name_ok(&f, F_NAME) || !(f.present & BIT(F_KEY)) ||
			f.len[F_KEY] < 3)
		return SW_WRONG_DATA;

	memset(&c, 0, sizeof(c));
	key = f.val[F_KEY];
	type = key[0] & OATH_TYPE_MASK;
	algo = key[0] & OATH_ALGO_MASK;
	c.type_algo = key[0];
	c.digits = key[1];
	c.name_len = (uint8_t)f.len[F_NAME];
	if (type != OATH_TYPE_HOTP && type != OATH_TYPE_TOTP)
		goto out;
	if (!oath_algo_valid(algo))
		goto out;
	if (c.digits < OATH_DIGITS_MIN || c.digits > OATH_DIGITS_MAX)
		goto out;
	/* Hosts hash keys that are longer than a block of the hash */
	if (f.len[F_KEY] - 2 > (algo == OATH_ALGO_SHA512 ? 128 : 64))
		goto out;
	c.key_len = (uint8_t)(f.len[F_KEY] - 2);
	memcpy(c.data, f.val[F_NAME], c.name_len);
	memcpy(c.data + c.name_len, key + 2, c.key_len);

	if (f.present & BIT(F_PROP)) {
		c.props = f.val[F_PROP][0];
		if (c.props & ~(OATH_PROP_TOUCH | OATH_PROP_SHOW))
			goto out;
		/* Stand-alone codes come from the clock */
		if ((c.props & OATH_PROP_SHOW) && type != OATH_TYPE_TOTP)
			goto out;
	}
	if (f.present & BIT(F_IMF)) {
		if (type != OATH_TYPE_HOTP || f.len[F_IMF] != 4)
			goto out;
		memcpy(c.counter, f.val[F_IMF], 4);
	}

	/* The same name again replaces the credential */
	slot = oath_cred_find(f.val[F_NAME], c.name_len, &old);
	wipe(&old, sizeof(old));
	if (slot < 0)
		slot = oath_cred_free_slot();
	if (slot < 0)
		sw = SW_NO_SPACE;
	else if (oath_cred_save((uint8_t)slot, &c))
		sw = SW_MEMORY_FAILURE;
	else
		sw = SW_OK;
out:
	wipe(&c, sizeof(c));
	return sw;
}

static uint16_t cmd_delete(const apdu_t *cmd)
{
	struct fields f;
	struct oath_cred c;
	int slot;

	if (!parse(cmd->data, cmd->lc, BIT(F_NAME), &f) || !name_ok(&f, F_NAME))
		return SW_WRONG_DATA;
	slot = oath_cred_find(f.val[F_NAME], f.len[F_NAME], &c);
	wipe(&c, sizeof(c));
	if (slot < 0)
		return SW_NO_SUCH_OBJECT;
	return oath_cred_delete((uint8_t)slot) ? SW_MEMORY_FAILURE : SW_OK;
}

static uint16_t cmd_rename(const apdu_t *cmd)
{
	struct fields f;
	struct oath_cred c, other;
	uint16_t sw;
	int slot;

	if (!parse(cmd->data, cmd->lc, BIT(F_NAME) | BIT(F_NAME2), &f) ||
			!name_ok(&f, F_NAME) || !name_ok(&f, F_NAME2))
		return SW_WRONG_DATA;
	/* The new name must be free */
	slot = oath_cred_find(f.val[F_NAME2], f.len[F_NAME2], &other);
	wipe(&other, sizeof(other));
	if (slot >= 0)
		return SW_WRONG_DATA;
	slot = oath_cred_find(f.val[F_NAME], f.len[F_NAME], &c);
	if (slot < 0)
		return SW_NO_SUCH_OBJECT;

	/* The key moves behind the new name */
	memmove(c.data + f.len[F_NAME2], c.data + c.name_len, c.key_len);
	memcpy(c.data, f.val[F_NAME2], f.len[F_NAME2]);
	c.name_len = (uint8_t)f.len[F_NAME2];
	sw = oath_cred_save((uint8_t)slot, &c) ? SW_MEMORY_FAILURE : SW_OK;
	wipe(&c, sizeof(c));
	return sw;
}

static uint16_t cmd_set_code(const apdu_t *cmd)
{
	struct fields f;
	struct oath_cfg cfg;
	uint8_t mac[OATH_MAC_MAX];
	uint8_t algo, len;
	uint16_t sw = SW_WRONG_DATA;

	if (!parse(cmd->data, cmd->lc, BIT(F_KEY) | BIT(F_CHAL) | BIT(F_RESP),
			&f) || !(f.present & BIT(F_KEY)))
		return SW_WRONG_DATA;
	if (oath_cfg_load(&cfg))
		return SW_MEMORY_FAILURE;

	if (f.len[F_KEY] == 0) {
		/* An empty key removes the access code */
		wipe(cfg.key, sizeof(cfg.key));
		cfg.key_len = 0;
		cfg.algo = 0;
	} else {
		/* The host proves that it has the key it sets */
		algo = f.val[F_KEY][0] & OATH_ALGO_MASK;
		if (f.len[F_KEY] < 2 || f.len[F_KEY] - 1 > OATH_CODE_KEY_MAX ||
				!oath_algo_valid(algo))
			goto out;
		if ((f.present & (BIT(F_CHAL) | BIT(F_RESP))) !=
				(BIT(F_CHAL) | BIT(F_RESP)) ||
				f.len[F_CHAL] == 0 ||
				f.len[F_CHAL] > OATH_CHAL_MAX)
			goto out;
		len = oath_hmac(algo, f.val[F_KEY] + 1, f.len[F_KEY] - 1,
				f.val[F_CHAL], f.len[F_CHAL], mac);
		if (f.len[F_RESP] != len || !equal_ct(mac, f.val[F_RESP], len))
			goto out;
		cfg.algo = algo;
		cfg.key_len = (uint8_t)(f.len[F_KEY] - 1);
		memcpy(cfg.key, f.val[F_KEY] + 1, cfg.key_len);
	}
	if (oath_cfg_save(&cfg)) {
		sw = SW_MEMORY_FAILURE;
	} else {
		/* Whoever set the code may go on */
		session.locked = false;
		sw = SW_OK;
	}
out:
	wipe(&cfg, sizeof(cfg));
	wipe(mac, sizeof(mac));
	return sw;
}

static uint16_t cmd_validate(const apdu_t *cmd, uint8_t *resp,
		uint16_t *resp_len)
{
	struct fields f;
	struct oath_cfg cfg;
	uint8_t mac[OATH_MAC_MAX];
	uint8_t len;
	uint16_t sw = SW_WRONG_DATA;

	if (!parse(cmd->data, cmd->lc, BIT(F_CHAL) | BIT(F_RESP), &f) ||
			f.present != (BIT(F_CHAL) | BIT(F_RESP)) ||
			f.len[F_CHAL] == 0 || f.len[F_CHAL] > OATH_CHAL_MAX)
		return SW_WRONG_DATA;
	if (oath_cfg_load(&cfg))
		return SW_MEMORY_FAILURE;
	if (!cfg.key_len) {
		sw = SW_NO_SUCH_OBJECT;
		goto out;
	}
	len = oath_hmac(cfg.algo, cfg.key, cfg.key_len, session.chal,
			sizeof(session.chal), mac);
	if (f.len[F_RESP] != len || !equal_ct(mac, f.val[F_RESP], len))
		goto out;
	session.locked = false;

	/* The answer shows the host that the badge has the key too */
	len = oath_hmac(cfg.algo, cfg.key, cfg.key_len, f.val[F_CHAL],
			f.len[F_CHAL], mac);
	resp[0] = TAG_RESPONSE;
	resp[1] = len;
	memcpy(resp + 2, mac, len);
	*resp_len = 2 + len;
	sw = SW_OK;
out:
	wipe(&cfg, sizeof(cfg));
	wipe(mac, sizeof(mac));
	return sw;
}

static uint16_t cmd_reset(const apdu_t *cmd)
{
	struct oath_cfg cfg;
	uint16_t sw = SW_OK;

	if (cmd->p1 != 0xde || cmd->p2 != 0xad)
		return SW_WRONG_P1P2;
	/* Works without the access code, so the user is asked */
	if (ui_confirm("RESET OATH?", TOUCH_TIMEOUT_MS, ccid_keepalive) !=
			UI_YES)
		return SW_CONDITIONS_NOT_SATISFIED;

	for (uint8_t slot = 0; slot < OATH_MAX_CREDS; slot++) {
		if (oath_cred_delete(slot))
			sw = SW_MEMORY_FAILURE;
	}
	if (oath_cfg_new(&cfg))
		sw = SW_MEMORY_FAILURE;
	wipe(&cfg, sizeof(cfg));
	session.locked = false;
	return sw;
}

static uint16_t cmd_calculate(const apdu_t *cmd, uint8_t *resp,
		uint16_t *resp_len)
{
	struct fields f;
	struct oath_cred c;
	uint8_t mac[OATH_MAC_MAX];
	uint8_t counter[8] = { 0 };
	const uint8_t *chal;
	uint16_t chal_len;
	uint8_t mac_len;
	uint16_t sw = SW_WRONG_DATA;
	int slot;

	if (cmd->p2 > 1)
		return SW_WRONG_P1P2;
	if (!parse(cmd->data, cmd->lc, BIT(F_NAME) | BIT(F_CHAL), &f) ||
			!name_ok(&f, F_NAME))
		return SW_WRONG_DATA;
	slot = oath_cred_find(f.val[F_NAME], f.len[F_NAME], &c);
	if (slot < 0)
		return SW_NO_SUCH_OBJECT;

	if (oath_cred_is_totp(&c)) {
		chal = f.val[F_CHAL];
		chal_len = f.len[F_CHAL];
		if (!(f.present & BIT(F_CHAL)) || chal_len == 0 ||
				chal_len > OATH_CHAL_MAX)
			goto out;
	} else {
		/* HOTP: the challenge is the counter kept here */
		memcpy(counter + 4, c.counter, 4);
		chal = counter;
		chal_len = sizeof(counter);
	}

	if ((c.props & OATH_PROP_TOUCH) && !touch(&c)) {
		sw = SW_SECURITY_STATUS;
		goto out;
	}

	if (!oath_cred_is_totp(&c)) {
		/* The next counter is stored before this code leaves */
		uint8_t i = 4;

		while (i && ++c.counter[i - 1] == 0)
			i--;
		if (!i) {
			/* Used up */
			sw = SW_CONDITIONS_NOT_SATISFIED;
			goto out;
		}
		if (oath_cred_save((uint8_t)slot, &c)) {
			sw = SW_MEMORY_FAILURE;
			goto out;
		}
	}

	mac_len = oath_hmac(c.type_algo & OATH_ALGO_MASK, oath_cred_key(&c),
			c.key_len, chal, chal_len, mac);
	*resp_len = put_response(resp, c.digits, mac, mac_len, cmd->p2 == 1);
	if (oath_cred_is_totp(&c) && chal_len == 8)
		oath_show_host(&c, mac, mac_len, chal);
	sw = SW_OK;
out:
	wipe(&c, sizeof(c));
	wipe(mac, sizeof(mac));
	return sw;
}

static uint16_t cmd_calculate_all(const apdu_t *cmd)
{
	struct fields f;

	if (cmd->p2 > 1)
		return SW_WRONG_P1P2;
	if (!parse(cmd->data, cmd->lc, BIT(F_CHAL), &f) ||
			!(f.present & BIT(F_CHAL)) || f.len[F_CHAL] == 0 ||
			f.len[F_CHAL] > OATH_CHAL_MAX)
		return SW_WRONG_DATA;
	page.ins = INS_CALCULATE_ALL;
	page.truncate = cmd->p2 == 1;
	page.chal_len = (uint8_t)f.len[F_CHAL];
	memcpy(page.chal, f.val[F_CHAL], page.chal_len);
	return SW_OK;
}

/* Extensions */

static uint16_t ext_set_clock(const apdu_t *cmd)
{
	const uint8_t *p = cmd->data;

	if (cmd->lc != 4)
		return SW_WRONG_LENGTH;
	clock_set(((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
			((uint32_t)p[2] << 8) | p[3]);
	return SW_OK;
}

static uint16_t ext_get_clock(uint8_t *resp, uint16_t *resp_len)
{
	uint32_t now = clock_get();

	resp[0] = now >> 24;
	resp[1] = now >> 16;
	resp[2] = now >> 8;
	resp[3] = now;
	*resp_len = 4;
	return SW_OK;
}

static uint16_t ext_set_show(const apdu_t *cmd)
{
	struct fields f;
	struct oath_cred c;
	uint16_t sw = SW_OK;
	int slot;

	if (cmd->p1 > 1)
		return SW_WRONG_P1P2;
	if (!parse(cmd->data, cmd->lc, BIT(F_NAME), &f) || !name_ok(&f, F_NAME))
		return SW_WRONG_DATA;
	slot = oath_cred_find(f.val[F_NAME], f.len[F_NAME], &c);
	if (slot < 0)
		return SW_NO_SUCH_OBJECT;
	if (!oath_cred_is_totp(&c)) {
		sw = SW_CONDITIONS_NOT_SATISFIED;
	} else {
		c.props &= ~OATH_PROP_SHOW;
		if (cmd->p1)
			c.props |= OATH_PROP_SHOW;
		if (oath_cred_save((uint8_t)slot, &c))
			sw = SW_MEMORY_FAILURE;
	}
	wipe(&c, sizeof(c));
	return sw;
}

/* The applet */

static void oath_select(void)
{
	page_drop();
	session.locked = true;
	rng_bytes(session.chal, sizeof(session.chal));
}

static void oath_deselect(void)
{
	page_drop();
	session.locked = true;
	wipe(session.chal, sizeof(session.chal));
}

static uint16_t oath_process(const apdu_t *cmd, uint8_t *resp,
		uint16_t resp_max, uint16_t *resp_len)
{
	/* How much of a paged response the host takes at once */
	uint32_t le = cmd->le ? cmd->le : SHORT_LE;
	uint16_t max = le < resp_max ? (uint16_t)le : resp_max;
	uint16_t sw;

	*resp_len = 0;

	if (cmd->cla == 0x00 && cmd->ins == INS_SEND_REMAINING) {
		if (session.locked)
			return SW_SECURITY_STATUS;
		if (!page.ins)
			return SW_CONDITIONS_NOT_SATISFIED;
		return page_send(resp, max, resp_len);
	}
	/* Any other command gives up the rest of a response */
	page_drop();

	if (cmd->cla == CLA_EXT) {
		if (cmd->ins == INS_EXT_GET_CLOCK)
			return ext_get_clock(resp, resp_len);
		if (cmd->ins != INS_EXT_SET_CLOCK &&
				cmd->ins != INS_EXT_SET_SHOW)
			return SW_INS_NOT_SUPPORTED;
		if (session.locked)
			return SW_SECURITY_STATUS;
		return cmd->ins == INS_EXT_SET_CLOCK ? ext_set_clock(cmd) :
			ext_set_show(cmd);
	}
	if (cmd->cla != 0x00)
		return SW_CLA_NOT_SUPPORTED;

	/* These three work without the access code */
	if (cmd->ins == INS_CALCULATE_ALL && cmd->p1 == 0x04)
		return cmd_select(resp, resp_len);
	if (cmd->ins == INS_VALIDATE)
		return cmd_validate(cmd, resp, resp_len);
	if (cmd->ins == INS_RESET)
		return cmd_reset(cmd);

	switch (cmd->ins) {
	case INS_PUT:
	case INS_DELETE:
	case INS_SET_CODE:
	case INS_RENAME:
	case INS_LIST:
	case INS_CALCULATE:
	case INS_CALCULATE_ALL:
		break;
	default:
		return SW_INS_NOT_SUPPORTED;
	}
	if (session.locked)
		return SW_SECURITY_STATUS;

	switch (cmd->ins) {
	case INS_PUT:
		return cmd_put(cmd);
	case INS_DELETE:
		return cmd_delete(cmd);
	case INS_SET_CODE:
		return cmd_set_code(cmd);
	case INS_RENAME:
		return cmd_rename(cmd);
	case INS_LIST:
		page.ins = INS_LIST;
		return page_send(resp, max, resp_len);
	case INS_CALCULATE:
		return cmd_calculate(cmd, resp, resp_len);
	default:
		sw = cmd_calculate_all(cmd);
		if (sw != SW_OK)
			return sw;
		return page_send(resp, max, resp_len);
	}
}

const applet_t applet_oath = {
	.aid = aid,
	.aid_len = sizeof(aid),
	.select = oath_select,
	.deselect = oath_deselect,
	.process = oath_process,
};

void oath_init(void)
{
	page_drop();
	wipe(&session, sizeof(session));
	session.locked = true;
	oath_show_reset();
}
