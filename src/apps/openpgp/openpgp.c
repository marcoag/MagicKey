/*
 * OpenPGP card applet: commands, data objects, PINs and life cycle.
 * The keys are in key.c. See docs/openpgp.md.
 */
#include <string.h>

#include "core/pin.h"
#include "core/rng.h"
#include "core/store.h"
#include "core/time.h"
#include "core/ui.h"
#include "core/wipe.h"
#include "transport/ccid.h"

#include "openpgp_priv.h"

/*
 * Manufacturer id of the AID. FF00 to FFFE is the range the specification
 * leaves to cards that give themselves a random serial number.
 */
#define MANUFACTURER 0xff00

#define INS_VERIFY 0x20
#define INS_CHANGE_REFERENCE_DATA 0x24
#define INS_PSO 0x2a
#define INS_RESET_RETRY_COUNTER 0x2c
#define INS_ACTIVATE_FILE 0x44
#define INS_GENERATE 0x47
#define INS_GET_CHALLENGE 0x84
#define INS_INTERNAL_AUTHENTICATE 0x88
#define INS_SELECT 0xa4
#define INS_SELECT_DATA 0xa5
#define INS_GET_DATA 0xca
#define INS_PUT_DATA 0xda
#define INS_PUT_DATA_ODD 0xdb
#define INS_TERMINATE_DF 0xe6

/* How long the user has to confirm an operation */
#define TOUCH_TIMEOUT_MS 30000

/* Largest response APDU: the data and the status word */
#define RESP_APDU_MAX (CCID_RESP_MAX + 2)

/* Limits announced in the extended capabilities */
#define CHALLENGE_MAX 1024
#define CERT_MAX 2048
#define SPECIAL_DO_MAX 255
#define NAME_MAX 39
#define LANG_MAX 8

/*
 * A certificate is kept in two records: one of 2048 bytes would take a
 * flash block of the store for itself.
 */
#define CERT_CHUNK 1024
#define CERT_COUNT 3

/* The PINs, in the order of the PW status bytes (C4) */
enum {
	PIN_PW1,
	PIN_RC,
	PIN_PW3,
	PINS,
};

#define PIN_LEN_MAX 64

static const struct pin_cfg pins[PINS] = {
	[PIN_PW1] = { OPENPGP_REC_PIN(PIN_PW1), 6, PIN_LEN_MAX, 3 },
	[PIN_RC] = { OPENPGP_REC_PIN(PIN_RC), 8, PIN_LEN_MAX, 3 },
	[PIN_PW3] = { OPENPGP_REC_PIN(PIN_PW3), 8, PIN_LEN_MAX, 3 },
};

static const uint8_t default_pw1[] = "123456";
static const uint8_t default_pw3[] = "12345678";

/* User interaction flag: the first byte of D6, D7, D8 */
#define UIF_OFF 0
#define UIF_ON 1
#define UIF_PERMANENT 2

/* Key information (DE) */
#define KEY_NONE 0
#define KEY_GENERATED 1
#define KEY_IMPORTED 2

/* The configuration record */
#define CFG_VERSION 1

struct openpgp_cfg {
	uint8_t version;
	uint8_t serial[4];
	uint8_t terminated;
	/*
	 * CHANGE REFERENCE DATA and RESET RETRY COUNTER get two PINs in
	 * a row. The length of the first tells where to cut.
	 */
	uint8_t pin_len[PINS];
	uint8_t pw1_multi; /* PW1 stays valid for more than one signature */
	uint8_t uif[OPENPGP_KEYS];
	uint8_t alg[OPENPGP_KEYS];
	uint8_t key_info[OPENPGP_KEYS];
};

/* Fingerprints, CA fingerprints, generation dates: C5, C6, CD */
#define FPR_LEN 20
#define DATE_LEN 4

struct fpr_rec {
	uint8_t fpr[OPENPGP_KEYS][FPR_LEN];
	uint8_t ca[OPENPGP_KEYS][FPR_LEN];
	uint8_t date[OPENPGP_KEYS][DATE_LEN];
};

#define SIG_COUNT_LEN 3

/* What is forgotten when the applet is deselected */
#define V_PW1_SIGN 0x01 /* VERIFY 81 */
#define V_PW1_OTHER 0x02 /* VERIFY 82 */
#define V_PW3 0x04 /* VERIFY 83 */

static struct {
	uint8_t verified;
	uint8_t cert; /* the certificate chosen by SELECT DATA */
	uint32_t wtx_ms; /* when the host was last asked for more time */
} ses;

static const uint8_t aid_prefix[] = { 0xd2, 0x76, 0x00, 0x01, 0x24, 0x01 };

static const uint8_t oid_p256[] = {
	0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
};
static const uint8_t oid_x25519[] = {
	0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
};

/* Keep-alive */

void openpgp_keepalive(void)
{
	uint32_t now = millis();

	/* ccid_keepalive() sends under the same condition */
	if ((uint32_t)(now - ses.wtx_ms) >= CCID_WTX_MS)
		ses.wtx_ms = now;
	ccid_keepalive();
}

void openpgp_keepalive_now(void)
{
	while ((uint32_t)(millis() - ses.wtx_ms) < CCID_WTX_MS) {
		delay_ms(10);
		ccid_keepalive();
	}
	openpgp_keepalive();
}

/* BER-TLV */

bool openpgp_tlv(const uint8_t **p, const uint8_t *end, uint16_t *tag,
		uint16_t *len, const uint8_t **val)
{
	const uint8_t *q = *p;
	uint16_t t, l;

	if (end - q < 2)
		return false;
	t = *q++;
	if ((t & 0x1f) == 0x1f) {
		t = (t << 8) | *q++;
		if ((t & 0x80) || q == end)
			return false;
	}
	l = *q++;
	if (l == 0x81) {
		if (end - q < 1)
			return false;
		l = *q++;
	} else if (l == 0x82) {
		if (end - q < 2)
			return false;
		l = (q[0] << 8) | q[1];
		q += 2;
	} else if (l >= 0x80) {
		return false;
	}
	if (l > end - q)
		return false;
	*tag = t;
	*len = l;
	*val = q;
	*p = q + l;
	return true;
}

/* The response being written */
struct out {
	uint8_t *buf;
	uint16_t len, max;
	bool overflow;
};

static void put(struct out *o, const void *data, size_t n)
{
	if (n > (size_t)(o->max - o->len)) {
		o->overflow = true;
		return;
	}
	memcpy(o->buf + o->len, data, n);
	o->len += n;
}

static void put_byte(struct out *o, uint8_t b)
{
	put(o, &b, 1);
}

/* Makes what was written from start on the value of an object with tag */
static void wrap(struct out *o, uint16_t start, uint16_t tag)
{
	uint16_t len = o->len - start;
	uint8_t hdr[5];
	uint8_t n = 0;

	if (tag > 0xff)
		hdr[n++] = tag >> 8;
	hdr[n++] = tag & 0xff;
	if (len >= 0x100) {
		hdr[n++] = 0x82;
		hdr[n++] = len >> 8;
	} else if (len >= 0x80) {
		hdr[n++] = 0x81;
	}
	hdr[n++] = len & 0xff;
	if (o->overflow || n > o->max - o->len) {
		o->overflow = true;
		return;
	}
	memmove(o->buf + start + n, o->buf + start, len);
	memcpy(o->buf + start, hdr, n);
	o->len += n;
}


/* Appends the content of a record; nothing if there is none */
static void put_record(struct out *o, uint16_t id)
{
	int n = store_read(id, o->buf + o->len, o->max - o->len);

	if (n > 0)
		o->len += n;
	else if (n != 0 && n != STORE_ERR_NOT_FOUND)
		o->overflow = true;
}

/* Records */

static uint16_t cfg_save(const struct openpgp_cfg *cfg)
{
	if (store_write(OPENPGP_REC_CFG, cfg, sizeof(*cfg)) != 0)
		return OPENPGP_SW_MEMORY;
	return SW_OK;
}

/*
 * Brings the card into the state of delivery, keeping the serial number
 * in cfg. The configuration is written last: if the power fails before,
 * this is done again.
 */
static uint16_t card_reset(struct openpgp_cfg *cfg)
{
	uint8_t serial[sizeof(cfg->serial)];

	for (int n = OPENPGP_REC_FIRST; n <= OPENPGP_REC_LAST; n++)
		(void)store_delete(OPENPGP_REC(n));
	if (pin_set(&pins[PIN_PW1], default_pw1, sizeof(default_pw1) - 1) ||
			pin_set(&pins[PIN_PW3], default_pw3,
				sizeof(default_pw3) - 1))
		return OPENPGP_SW_MEMORY;

	memcpy(serial, cfg->serial, sizeof(serial));
	memset(cfg, 0, sizeof(*cfg));
	cfg->version = CFG_VERSION;
	memcpy(cfg->serial, serial, sizeof(serial));
	cfg->pin_len[PIN_PW1] = sizeof(default_pw1) - 1;
	cfg->pin_len[PIN_PW3] = sizeof(default_pw3) - 1;
	for (int i = 0; i < OPENPGP_KEYS; i++) {
		cfg->uif[i] = UIF_ON;
		cfg->alg[i] = OPENPGP_ALG_RSA2048;
	}
	return cfg_save(cfg);
}

static uint16_t cfg_load(struct openpgp_cfg *cfg)
{
	int n = store_read(OPENPGP_REC_CFG, cfg, sizeof(*cfg));

	if (n == (int)sizeof(*cfg) && cfg->version == CFG_VERSION)
		return SW_OK;
	if (n != STORE_ERR_NOT_FOUND)
		return OPENPGP_SW_MEMORY;
	/* First use */
	rng_bytes(cfg->serial, sizeof(cfg->serial));
	return card_reset(cfg);
}

static void fpr_load(struct fpr_rec *f)
{
	if (store_read(OPENPGP_REC_FPR, f, sizeof(*f)) != (int)sizeof(*f))
		memset(f, 0, sizeof(*f));
}

static uint16_t fpr_save(const struct fpr_rec *f)
{
	if (store_write(OPENPGP_REC_FPR, f, sizeof(*f)) != 0)
		return OPENPGP_SW_MEMORY;
	return SW_OK;
}

static void sig_count_load(uint8_t count[SIG_COUNT_LEN])
{
	if (store_read(OPENPGP_REC_SIG_COUNT, count, SIG_COUNT_LEN) !=
			SIG_COUNT_LEN)
		memset(count, 0, SIG_COUNT_LEN);
}

/* Counts one signature. The counter stops at its highest value. */
static uint16_t sig_count_step(void)
{
	uint8_t count[SIG_COUNT_LEN];

	sig_count_load(count);
	for (int i = SIG_COUNT_LEN - 1; i >= 0; i--) {
		if (++count[i] != 0)
			break;
		if (i == 0)
			return SW_OK; /* was ff ff ff: stays */
	}
	if (store_write(OPENPGP_REC_SIG_COUNT, count, SIG_COUNT_LEN) != 0)
		return OPENPGP_SW_MEMORY;
	return SW_OK;
}

/* Writes a record, or removes it when the content is empty */
static uint16_t record_set(uint16_t id, const uint8_t *data, uint16_t len)
{
	if (len == 0) {
		(void)store_delete(id);
		return SW_OK;
	}
	if (store_write(id, data, len) != 0)
		return OPENPGP_SW_MEMORY;
	return SW_OK;
}

/*
 * The slot has a new key or none any more: its fingerprint and date no
 * longer apply, and a new signature key starts counting at 0.
 */
static uint16_t key_changed(struct openpgp_cfg *cfg, int slot, uint8_t info)
{
	struct fpr_rec f;
	uint16_t sw;

	fpr_load(&f);
	memset(f.fpr[slot], 0, FPR_LEN);
	memset(f.date[slot], 0, DATE_LEN);
	sw = fpr_save(&f);
	if (sw != SW_OK)
		return sw;
	if (slot == OPENPGP_KEY_SIG)
		(void)store_delete(OPENPGP_REC_SIG_COUNT);
	cfg->key_info[slot] = info;
	return cfg_save(cfg);
}

/* Algorithm attributes */

static void put_attr(struct out *o, int slot, uint8_t alg)
{
	/* 2048 bit modulus, 32 bit exponent, import with CRT values */
	static const uint8_t rsa[] = { 0x01, 0x08, 0x00, 0x00, 0x20, 0x02 };

	switch (alg) {
	case OPENPGP_ALG_P256:
		/* ECDH for decryption, ECDSA otherwise */
		put_byte(o, slot == OPENPGP_KEY_DEC ? 0x12 : 0x13);
		put(o, oid_p256, sizeof(oid_p256));
		break;
	case OPENPGP_ALG_X25519:
		put_byte(o, 0x12);
		put(o, oid_x25519, sizeof(oid_x25519));
		break;
	default:
		put(o, rsa, sizeof(rsa));
		break;
	}
}

/* The algorithm that attributes sent by the host ask for, 0 if none */
static uint8_t attr_parse(int slot, const uint8_t *a, uint16_t len)
{
	if (len < 2)
		return 0;
	if (a[0] == 0x01) {
		/*
		 * Any exponent length and import format is taken; what
		 * is reported afterwards is what put_attr() says.
		 */
		if (len != 6 || a[1] != 0x08 || a[2] != 0x00)
			return 0;
		return OPENPGP_ALG_RSA2048;
	}
	if (a[0] != (slot == OPENPGP_KEY_DEC ? 0x12 : 0x13))
		return 0;
	a++;
	len--;
	/* A trailing FF asks for import with public key: accepted */
	if (len == sizeof(oid_p256) + 1 || len == sizeof(oid_x25519) + 1) {
		if (a[len - 1] != 0xff)
			return 0;
		len--;
	}
	if (len == sizeof(oid_p256) && !memcmp(a, oid_p256, len))
		return OPENPGP_ALG_P256;
	if (slot == OPENPGP_KEY_DEC && len == sizeof(oid_x25519) &&
			!memcmp(a, oid_x25519, len))
		return OPENPGP_ALG_X25519;
	return 0;
}

/* Data objects: reading */

static int tries_left(int pin)
{
	int n = pin_tries(&pins[pin]);

	return n < 0 ? 0 : n;
}

static void put_aid(struct out *o, const struct openpgp_cfg *cfg)
{
	put(o, aid_prefix, sizeof(aid_prefix));
	put_byte(o, 0x03); /* version 3.4 */
	put_byte(o, 0x04);
	put_byte(o, MANUFACTURER >> 8);
	put_byte(o, MANUFACTURER & 0xff);
	put(o, cfg->serial, sizeof(cfg->serial));
	put_byte(o, 0x00);
	put_byte(o, 0x00);
}

static void put_cert(struct out *o, uint8_t occ)
{
	uint16_t start = o->len;

	put_record(o, OPENPGP_REC_CERT(occ, 0));
	if (o->len - start == CERT_CHUNK)
		put_record(o, OPENPGP_REC_CERT(occ, 1));
}

/* Appends the value of the object; false if there is no such object */
static bool do_value(const struct openpgp_cfg *cfg, uint16_t tag,
		struct out *o);

static void put_do(const struct openpgp_cfg *cfg, uint16_t tag,
		struct out *o)
{
	uint16_t start = o->len;

	(void)do_value(cfg, tag, o);
	wrap(o, start, tag);
}

static bool do_value(const struct openpgp_cfg *cfg, uint16_t tag,
		struct out *o)
{
	/*
	 * Historical bytes: as in the ATR of the transport (selection by
	 * full and partial name; command chaining, extended Lc and Le),
	 * with the life cycle status in place of the category indicator
	 * 80: 05 operational, and 90 00.
	 */
	static const uint8_t historical[] = {
		0x00, 0x31, 0xc1, 0x73, 0xc0, 0x01, 0xc0, 0x05, 0x90, 0x00,
	};
	/*
	 * Extended capabilities: GET CHALLENGE, key import, PW status
	 * changeable, private use objects, algorithm attributes
	 * changeable; no secure messaging, no AES, no KDF.
	 */
	static const uint8_t ext_cap[] = {
		0x7c, 0x00,
		CHALLENGE_MAX >> 8, CHALLENGE_MAX & 0xff,
		CERT_MAX >> 8, CERT_MAX & 0xff,
		SPECIAL_DO_MAX >> 8, SPECIAL_DO_MAX & 0xff,
		0x00, /* no PIN block 2 format */
		0x00, /* no MANAGE SECURITY ENVIRONMENT */
	};
	/* Largest command and response APDU */
	static const uint8_t ext_len[] = {
		0x02, 0x02, CCID_APDU_MAX >> 8, CCID_APDU_MAX & 0xff,
		0x02, 0x02, RESP_APDU_MAX >> 8, RESP_APDU_MAX & 0xff,
	};
	/* General feature management: the card has a button */
	static const uint8_t features[] = { 0x81, 0x01, 0x20 };
	struct fpr_rec f;
	uint8_t count[SIG_COUNT_LEN];

	switch (tag) {
	case 0x4f:
		put_aid(o, cfg);
		break;
	case 0x5e:
		put_record(o, OPENPGP_REC_LOGIN);
		break;
	case 0x5b:
		put_record(o, OPENPGP_REC_NAME);
		break;
	case 0x5f2d:
		put_record(o, OPENPGP_REC_LANG);
		break;
	case 0x5f35:
		put_record(o, OPENPGP_REC_SEX);
		break;
	case 0x5f50:
		put_record(o, OPENPGP_REC_URL);
		break;
	case 0x5f52:
		put(o, historical, sizeof(historical));
		break;
	case 0x65:
		put_do(cfg, 0x5b, o);
		put_do(cfg, 0x5f2d, o);
		put_do(cfg, 0x5f35, o);
		break;
	case 0x6e:
		put_do(cfg, 0x4f, o);
		put_do(cfg, 0x5f52, o);
		put_do(cfg, 0x7f66, o);
		put_do(cfg, 0x7f74, o);
		put_do(cfg, 0x73, o);
		break;
	case 0x73:
		put_do(cfg, 0xc0, o);
		put_do(cfg, 0xc1, o);
		put_do(cfg, 0xc2, o);
		put_do(cfg, 0xc3, o);
		put_do(cfg, 0xc4, o);
		put_do(cfg, 0xc5, o);
		put_do(cfg, 0xc6, o);
		put_do(cfg, 0xcd, o);
		put_do(cfg, 0xde, o);
		put_do(cfg, 0xd6, o);
		put_do(cfg, 0xd7, o);
		put_do(cfg, 0xd8, o);
		break;
	case 0x7a:
		put_do(cfg, 0x93, o);
		break;
	case 0x93:
		sig_count_load(count);
		put(o, count, sizeof(count));
		break;
	case 0xc0:
		put(o, ext_cap, sizeof(ext_cap));
		break;
	case 0xc1:
	case 0xc2:
	case 0xc3:
		put_attr(o, tag - 0xc1, cfg->alg[tag - 0xc1]);
		break;
	case 0xc4:
		put_byte(o, cfg->pw1_multi);
		for (int i = 0; i < PINS; i++)
			put_byte(o, PIN_LEN_MAX);
		for (int i = 0; i < PINS; i++)
			put_byte(o, tries_left(i));
		break;
	case 0xc5:
		fpr_load(&f);
		put(o, f.fpr, sizeof(f.fpr));
		break;
	case 0xc6:
		fpr_load(&f);
		put(o, f.ca, sizeof(f.ca));
		break;
	case 0xcd:
		fpr_load(&f);
		put(o, f.date, sizeof(f.date));
		break;
	case 0xd6:
	case 0xd7:
	case 0xd8:
		put_byte(o, cfg->uif[tag - 0xd6]);
		put_byte(o, 0x20); /* by button */
		break;
	case 0xde:
		for (int i = 0; i < OPENPGP_KEYS; i++) {
			put_byte(o, i + 1);
			put_byte(o, cfg->key_info[i]);
		}
		break;
	case 0xfa:
		/* Algorithm information: what C1, C2, C3 may be set to */
		for (int i = 0; i < OPENPGP_KEYS; i++) {
			uint16_t start = o->len;

			put_attr(o, i, OPENPGP_ALG_RSA2048);
			wrap(o, start, 0xc1 + i);
			start = o->len;
			put_attr(o, i, OPENPGP_ALG_P256);
			wrap(o, start, 0xc1 + i);
			if (i != OPENPGP_KEY_DEC)
				continue;
			start = o->len;
			put_attr(o, i, OPENPGP_ALG_X25519);
			wrap(o, start, 0xc1 + i);
		}
		break;
	case 0x0101:
	case 0x0102:
	case 0x0103:
	case 0x0104:
		put_record(o, OPENPGP_REC_PRIVATE(tag - 0x0101));
		break;
	case 0x7f21:
		put_cert(o, ses.cert);
		break;
	case 0x7f66:
		put(o, ext_len, sizeof(ext_len));
		break;
	case 0x7f74:
		put(o, features, sizeof(features));
		break;
	default:
		return false;
	}
	return true;
}

static uint16_t cmd_get_data(const struct openpgp_cfg *cfg, const apdu_t *cmd,
		struct out *o)
{
	uint16_t tag = (cmd->p1 << 8) | cmd->p2;

	if (cmd->lc)
		return SW_WRONG_LENGTH;
	if (tag == 0x0103 && !(ses.verified & V_PW1_OTHER))
		return SW_SECURITY_STATUS;
	if (tag == 0x0104 && !(ses.verified & V_PW3))
		return SW_SECURITY_STATUS;
	if (!do_value(cfg, tag, o))
		return OPENPGP_SW_REF_NOT_FOUND;
	/*
	 * A constructed object comes with its tag and length, a simple one
	 * as its value alone; so does the certificate, whatever its tag.
	 */
	if (((tag > 0xff ? tag >> 8 : tag) & 0x20) && tag != 0x7f21)
		wrap(o, 0, tag);
	return SW_OK;
}

/* 00 A5 <occurrence> 04, data: 60 xx 5C 02 7F 21 */
static uint16_t cmd_select_data(const apdu_t *cmd)
{
	static const uint8_t cert_tag[] = { 0x5c, 0x02, 0x7f, 0x21 };

	if (cmd->p2 != 0x04)
		return SW_WRONG_P1P2;
	if (cmd->lc < 2 + sizeof(cert_tag) || cmd->data[0] != 0x60 ||
			cmd->data[1] != cmd->lc - 2 ||
			memcmp(cmd->data + 2, cert_tag, sizeof(cert_tag)))
		return SW_WRONG_DATA;
	if (cmd->p1 >= CERT_COUNT)
		return SW_WRONG_P1P2;
	ses.cert = cmd->p1;
	return SW_OK;
}

/* PINs */

static uint16_t pin_sw(int err)
{
	switch (err) {
	case PIN_OK:
		return SW_OK;
	case PIN_ERR_WRONG:
		return SW_SECURITY_STATUS;
	case PIN_ERR_BLOCKED:
		return OPENPGP_SW_AUTH_BLOCKED;
	case PIN_ERR_LENGTH:
		return SW_WRONG_DATA;
	case PIN_ERR_NOT_SET:
		return SW_CONDITIONS_NOT_SATISFIED;
	default:
		return OPENPGP_SW_MEMORY;
	}
}

static uint16_t cmd_verify(struct openpgp_cfg *cfg, const apdu_t *cmd)
{
	uint8_t flag;
	int pin, err;

	switch (cmd->p2) {
	case 0x81:
		pin = PIN_PW1;
		flag = V_PW1_SIGN;
		break;
	case 0x82:
		pin = PIN_PW1;
		flag = V_PW1_OTHER;
		break;
	case 0x83:
		pin = PIN_PW3;
		flag = V_PW3;
		break;
	default:
		return SW_WRONG_P1P2;
	}
	if (cmd->p1 == 0xff) {
		if (cmd->lc)
			return SW_WRONG_LENGTH;
		ses.verified &= ~flag;
		return SW_OK;
	}
	if (cmd->p1 != 0x00)
		return SW_WRONG_P1P2;
	if (cmd->lc == 0) {
		if (ses.verified & flag)
			return SW_OK;
		return 0x63c0 | tries_left(pin);
	}

	ses.verified &= ~flag;
	err = pin_verify(&pins[pin], cmd->data, cmd->lc);
	if (err)
		return pin_sw(err);
	ses.verified |= flag;
	/* Puts the length right if a change was cut short by a power loss */
	if (cfg->pin_len[pin] != cmd->lc) {
		cfg->pin_len[pin] = cmd->lc;
		(void)cfg_save(cfg);
	}
	return SW_OK;
}

/*
 * data is a PIN whose stored length is first_len, followed by a new PIN.
 * Returns the length of the first part. When the data is too short for
 * both, all of it is the first part and the new PIN is refused as empty.
 */
static uint16_t split(uint8_t first_len, uint16_t lc)
{
	return lc > first_len ? first_len : lc;
}

static uint16_t cmd_change(struct openpgp_cfg *cfg, const apdu_t *cmd)
{
	uint16_t old_len;
	uint8_t flags;
	int pin, err;

	if (cmd->p1 != 0x00)
		return SW_WRONG_P1P2;
	if (cmd->p2 == 0x81) {
		pin = PIN_PW1;
		flags = V_PW1_SIGN | V_PW1_OTHER;
	} else if (cmd->p2 == 0x83) {
		pin = PIN_PW3;
		flags = V_PW3;
	} else {
		return SW_WRONG_P1P2;
	}
	old_len = split(cfg->pin_len[pin], cmd->lc);
	ses.verified &= ~flags;
	err = pin_change(&pins[pin], cmd->data, old_len, cmd->data + old_len,
			cmd->lc - old_len);
	if (err)
		return pin_sw(err);
	cfg->pin_len[pin] = cmd->lc - old_len;
	return cfg_save(cfg);
}

static uint16_t cmd_reset_retry(struct openpgp_cfg *cfg, const apdu_t *cmd)
{
	uint16_t rc_len = 0;
	int err;

	if (cmd->p2 != 0x81)
		return SW_WRONG_P1P2;
	if (cmd->p1 == 0x00) {
		/* Resetting code, then the new PW1 */
		rc_len = split(cfg->pin_len[PIN_RC], cmd->lc);
		err = pin_unblock(&pins[PIN_PW1], &pins[PIN_RC], cmd->data,
				rc_len, cmd->data + rc_len, cmd->lc - rc_len);
	} else if (cmd->p1 == 0x02) {
		if (!(ses.verified & V_PW3))
			return SW_SECURITY_STATUS;
		err = pin_set(&pins[PIN_PW1], cmd->data, cmd->lc);
	} else {
		return SW_WRONG_P1P2;
	}
	if (err)
		return pin_sw(err);
	ses.verified &= ~(V_PW1_SIGN | V_PW1_OTHER);
	cfg->pin_len[PIN_PW1] = cmd->lc - rc_len;
	return cfg_save(cfg);
}

/* Data objects: writing */

static uint16_t put_attributes(struct openpgp_cfg *cfg, int slot,
		const apdu_t *cmd)
{
	uint8_t alg = attr_parse(slot, cmd->data, cmd->lc);

	if (!alg)
		return SW_WRONG_DATA;
	if (alg == cfg->alg[slot])
		return SW_OK;
	/* The key of the old algorithm goes */
	(void)openpgp_key_delete(slot);
	cfg->alg[slot] = alg;
	return key_changed(cfg, slot, KEY_NONE);
}

static uint16_t put_cert_data(uint8_t occ, const uint8_t *data, uint16_t len)
{
	uint16_t first = len < CERT_CHUNK ? len : CERT_CHUNK;
	uint16_t sw;

	if (len > CERT_MAX)
		return SW_WRONG_LENGTH;
	/* Without its first part there is no certificate */
	(void)store_delete(OPENPGP_REC_CERT(occ, 0));
	sw = record_set(OPENPGP_REC_CERT(occ, 1), data + first, len - first);
	if (sw != SW_OK)
		return sw;
	return record_set(OPENPGP_REC_CERT(occ, 0), data, first);
}

static uint16_t put_resetting_code(struct openpgp_cfg *cfg, const apdu_t *cmd)
{
	int err;

	if (cmd->lc == 0)
		err = pin_clear(&pins[PIN_RC]);
	else
		err = pin_set(&pins[PIN_RC], cmd->data, cmd->lc);
	if (err)
		return pin_sw(err);
	cfg->pin_len[PIN_RC] = cmd->lc;
	return cfg_save(cfg);
}

static uint16_t put_string(uint16_t id, const apdu_t *cmd, uint16_t max)
{
	if (cmd->lc > max)
		return SW_WRONG_LENGTH;
	return record_set(id, cmd->data, cmd->lc);
}

static uint16_t cmd_put_data(struct openpgp_cfg *cfg, const apdu_t *cmd)
{
	uint16_t tag = (cmd->p1 << 8) | cmd->p2;
	uint8_t need = V_PW3;
	struct fpr_rec f;
	uint8_t *field;
	uint16_t size;
	int slot;

	if (tag == 0x0101 || tag == 0x0103)
		need = V_PW1_OTHER;
	if (!(ses.verified & need))
		return SW_SECURITY_STATUS;

	switch (tag) {
	case 0x5b:
		return put_string(OPENPGP_REC_NAME, cmd, NAME_MAX);
	case 0x5e:
		return put_string(OPENPGP_REC_LOGIN, cmd, SPECIAL_DO_MAX);
	case 0x5f2d:
		return put_string(OPENPGP_REC_LANG, cmd, LANG_MAX);
	case 0x5f35:
		return put_string(OPENPGP_REC_SEX, cmd, 1);
	case 0x5f50:
		return put_string(OPENPGP_REC_URL, cmd, SPECIAL_DO_MAX);
	case 0x0101:
	case 0x0102:
	case 0x0103:
	case 0x0104:
		return put_string(OPENPGP_REC_PRIVATE(tag - 0x0101), cmd,
				SPECIAL_DO_MAX);
	case 0x7f21:
		return put_cert_data(ses.cert, cmd->data, cmd->lc);
	case 0xc1:
	case 0xc2:
	case 0xc3:
		return put_attributes(cfg, tag - 0xc1, cmd);
	case 0xc4:
		/* Only the first byte can be changed */
		if (cmd->lc < 1)
			return SW_WRONG_LENGTH;
		if (cmd->data[0] > 1)
			return SW_WRONG_DATA;
		cfg->pw1_multi = cmd->data[0];
		return cfg_save(cfg);
	case 0xd3:
		return put_resetting_code(cfg, cmd);
	case 0xd6:
	case 0xd7:
	case 0xd8:
		slot = tag - 0xd6;
		if (cmd->lc < 1 || cmd->lc > 2)
			return SW_WRONG_LENGTH;
		if (cmd->data[0] > UIF_PERMANENT)
			return SW_WRONG_DATA;
		if (cfg->uif[slot] == UIF_PERMANENT)
			return SW_CONDITIONS_NOT_SATISFIED;
		cfg->uif[slot] = cmd->data[0];
		return cfg_save(cfg);
	default:
		break;
	}

	/* The fields of the fingerprint record */
	fpr_load(&f);
	if (tag >= 0xc7 && tag <= 0xc9) {
		field = f.fpr[tag - 0xc7];
		size = FPR_LEN;
	} else if (tag >= 0xca && tag <= 0xcc) {
		field = f.ca[tag - 0xca];
		size = FPR_LEN;
	} else if (tag >= 0xce && tag <= 0xd0) {
		field = f.date[tag - 0xce];
		size = DATE_LEN;
	} else {
		return OPENPGP_SW_REF_NOT_FOUND;
	}
	if (cmd->lc != size)
		return SW_WRONG_LENGTH;
	memcpy(field, cmd->data, size);
	return fpr_save(&f);
}

/* The slot named by a control reference template tag */
static int crt_slot(uint8_t tag)
{
	switch (tag) {
	case 0xb6:
		return OPENPGP_KEY_SIG;
	case 0xb8:
		return OPENPGP_KEY_DEC;
	case 0xa4:
		return OPENPGP_KEY_AUT;
	default:
		return -1;
	}
}

/* 00 DB 3F FF, data: 4D { B6/B8/A4 {}, 7F48 {...}, 5F48 {...} } */
static uint16_t cmd_import(struct openpgp_cfg *cfg, const apdu_t *cmd,
		uint8_t *scratch)
{
	const uint8_t *p = cmd->data, *end = cmd->data + cmd->lc, *val;
	uint16_t tag, len, sw;
	int slot;

	if (cmd->p1 != 0x3f || cmd->p2 != 0xff)
		return SW_WRONG_P1P2;
	if (!(ses.verified & V_PW3))
		return SW_SECURITY_STATUS;
	if (!openpgp_tlv(&p, end, &tag, &len, &val) || tag != 0x4d || p != end)
		return SW_WRONG_DATA;
	p = val;
	end = val + len;
	if (!openpgp_tlv(&p, end, &tag, &len, &val))
		return SW_WRONG_DATA;
	slot = crt_slot(tag);
	if (slot < 0)
		return SW_WRONG_DATA;

	sw = openpgp_key_import(slot, cfg->alg[slot], p, end - p, scratch);
	if (sw != SW_OK)
		return sw;
	return key_changed(cfg, slot, KEY_IMPORTED);
}

/* Keys */

static uint16_t cmd_generate(struct openpgp_cfg *cfg, const apdu_t *cmd,
		struct out *o)
{
	uint16_t sw;
	int slot;

	if (cmd->p2 != 0x00 || (cmd->p1 != 0x80 && cmd->p1 != 0x81))
		return SW_WRONG_P1P2;
	if (cmd->lc < 2)
		return SW_WRONG_LENGTH;
	slot = crt_slot(cmd->data[0]);
	if (slot < 0)
		return SW_WRONG_DATA;

	if (cmd->p1 == 0x80) {
		if (!(ses.verified & V_PW3))
			return SW_SECURITY_STATUS;
		sw = openpgp_key_generate(slot, cfg->alg[slot], o->buf);
		if (sw != SW_OK)
			return sw;
		sw = key_changed(cfg, slot, KEY_GENERATED);
		if (sw != SW_OK)
			return sw;
	} else if (!openpgp_key_present(slot, cfg->alg[slot])) {
		return OPENPGP_SW_REF_NOT_FOUND;
	}
	return openpgp_key_public(slot, cfg->alg[slot], o->buf, &o->len);
}

/* Asks the user if the slot wants it */
static uint16_t touch(const struct openpgp_cfg *cfg, int slot)
{
	static const char *const text[OPENPGP_KEYS] = {
		"SIGN?", "DECRYPT?", "AUTH?",
	};

	if (cfg->uif[slot] == UIF_OFF)
		return SW_OK;
	if (ui_confirm(text[slot], TOUCH_TIMEOUT_MS, openpgp_keepalive) !=
			UI_YES)
		return SW_CONDITIONS_NOT_SATISFIED;
	return SW_OK;
}

static uint16_t cmd_sign(struct openpgp_cfg *cfg, const apdu_t *cmd,
		struct out *o)
{
	uint8_t alg = cfg->alg[OPENPGP_KEY_SIG];
	uint16_t sw;

	if (!(ses.verified & V_PW1_SIGN))
		return SW_SECURITY_STATUS;
	if (!openpgp_key_present(OPENPGP_KEY_SIG, alg))
		return OPENPGP_SW_REF_NOT_FOUND;
	sw = openpgp_key_sign_check(alg, cmd->lc);
	if (sw != SW_OK)
		return sw;
	sw = touch(cfg, OPENPGP_KEY_SIG);
	if (sw != SW_OK)
		return sw;
	if (!cfg->pw1_multi)
		ses.verified &= ~V_PW1_SIGN;
	/* Counted before the signature exists */
	sw = sig_count_step();
	if (sw != SW_OK)
		return sw;
	return openpgp_key_sign(OPENPGP_KEY_SIG, alg, cmd->data, cmd->lc,
			o->buf, &o->len);
}

static uint16_t cmd_decipher(struct openpgp_cfg *cfg, const apdu_t *cmd,
		struct out *o)
{
	uint8_t alg = cfg->alg[OPENPGP_KEY_DEC];
	uint16_t sw;

	if (!(ses.verified & V_PW1_OTHER))
		return SW_SECURITY_STATUS;
	if (!openpgp_key_present(OPENPGP_KEY_DEC, alg))
		return OPENPGP_SW_REF_NOT_FOUND;
	sw = openpgp_key_decipher_check(alg, cmd->data, cmd->lc);
	if (sw != SW_OK)
		return sw;
	sw = touch(cfg, OPENPGP_KEY_DEC);
	if (sw != SW_OK)
		return sw;
	return openpgp_key_decipher(alg, cmd->data, cmd->lc, o->buf, &o->len);
}

static uint16_t cmd_authenticate(struct openpgp_cfg *cfg, const apdu_t *cmd,
		struct out *o)
{
	uint8_t alg = cfg->alg[OPENPGP_KEY_AUT];
	uint16_t sw;

	if (cmd->p1 != 0x00 || cmd->p2 != 0x00)
		return SW_WRONG_P1P2;
	if (!(ses.verified & V_PW1_OTHER))
		return SW_SECURITY_STATUS;
	if (!openpgp_key_present(OPENPGP_KEY_AUT, alg))
		return OPENPGP_SW_REF_NOT_FOUND;
	sw = openpgp_key_sign_check(alg, cmd->lc);
	if (sw != SW_OK)
		return sw;
	sw = touch(cfg, OPENPGP_KEY_AUT);
	if (sw != SW_OK)
		return sw;
	return openpgp_key_sign(OPENPGP_KEY_AUT, alg, cmd->data, cmd->lc,
			o->buf, &o->len);
}

static uint16_t cmd_challenge(const apdu_t *cmd, struct out *o)
{
	if (cmd->p1 != 0x00 || cmd->p2 != 0x00)
		return SW_WRONG_P1P2;
	if (cmd->le == 0 || cmd->le > CHALLENGE_MAX || cmd->le > o->max)
		return SW_WRONG_LENGTH;
	rng_bytes(o->buf, cmd->le);
	o->len = cmd->le;
	return SW_OK;
}

/* Life cycle */

static uint16_t cmd_terminate(struct openpgp_cfg *cfg)
{
	/* With PW3, or when PW3 is blocked and nothing else is left */
	if (!(ses.verified & V_PW3) && tries_left(PIN_PW3) != 0)
		return SW_SECURITY_STATUS;
	cfg->terminated = 1;
	ses.verified = 0;
	return cfg_save(cfg);
}

static void session_reset(void)
{
	ses.verified = 0;
	ses.cert = 0;
}

static uint16_t openpgp_process(const apdu_t *cmd, uint8_t *resp,
		uint16_t resp_max, uint16_t *resp_len)
{
	struct out o = { resp, 0, resp_max, false };
	struct openpgp_cfg cfg;
	uint16_t sw;

	*resp_len = 0;
	ses.wtx_ms = millis();
	if (resp_max < OPENPGP_SCRATCH)
		return SW_UNKNOWN;
	if (cmd->cla & 0x0c)
		return OPENPGP_SW_SM_NOT_SUPPORTED;
	if (cmd->cla)
		return SW_CLA_NOT_SUPPORTED;
	sw = cfg_load(&cfg);
	if (sw != SW_OK)
		return sw;

	if (cfg.terminated) {
		if (cmd->ins != INS_ACTIVATE_FILE)
			return OPENPGP_SW_TERMINATED;
		session_reset();
		return card_reset(&cfg);
	}

	switch (cmd->ins) {
	case INS_SELECT:
		/* By name: the dispatcher has done the work */
		sw = cmd->p1 == 0x04 ? SW_OK : SW_FILE_NOT_FOUND;
		break;
	case INS_GET_DATA:
		sw = cmd_get_data(&cfg, cmd, &o);
		break;
	case INS_SELECT_DATA:
		sw = cmd_select_data(cmd);
		break;
	case INS_VERIFY:
		sw = cmd_verify(&cfg, cmd);
		break;
	case INS_CHANGE_REFERENCE_DATA:
		sw = cmd_change(&cfg, cmd);
		break;
	case INS_RESET_RETRY_COUNTER:
		sw = cmd_reset_retry(&cfg, cmd);
		break;
	case INS_PUT_DATA:
		sw = cmd_put_data(&cfg, cmd);
		break;
	case INS_PUT_DATA_ODD:
		sw = cmd_import(&cfg, cmd, resp);
		break;
	case INS_GENERATE:
		sw = cmd_generate(&cfg, cmd, &o);
		break;
	case INS_PSO:
		if (cmd->p1 == 0x9e && cmd->p2 == 0x9a)
			sw = cmd_sign(&cfg, cmd, &o);
		else if (cmd->p1 == 0x80 && cmd->p2 == 0x86)
			sw = cmd_decipher(&cfg, cmd, &o);
		else
			sw = SW_WRONG_P1P2;
		break;
	case INS_INTERNAL_AUTHENTICATE:
		sw = cmd_authenticate(&cfg, cmd, &o);
		break;
	case INS_GET_CHALLENGE:
		sw = cmd_challenge(cmd, &o);
		break;
	case INS_TERMINATE_DF:
		sw = cmd_terminate(&cfg);
		break;
	case INS_ACTIVATE_FILE:
		/* Nothing to do on a card that is in use */
		sw = SW_OK;
		break;
	default:
		sw = SW_INS_NOT_SUPPORTED;
		break;
	}

	if (o.overflow)
		sw = SW_UNKNOWN;
	if (sw == SW_OK)
		*resp_len = o.len;
	return sw;
}

static void openpgp_select(void)
{
	session_reset();
}

const applet_t applet_openpgp = {
	.aid = aid_prefix,
	.aid_len = sizeof(aid_prefix),
	.select = openpgp_select,
	.deselect = session_reset,
	.process = openpgp_process,
};
