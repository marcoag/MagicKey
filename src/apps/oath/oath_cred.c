/* OATH: credentials in the store, HMAC and the making of codes. */
#include <string.h>

#include "bearssl.h"
#include "core/rng.h"
#include "core/store.h"
#include "core/wipe.h"
#include "apps/oath/oath_int.h"

/* Record 0 holds the settings, 1 to OATH_MAX_CREDS the credentials */
#define ID_CFG STORE_ID(STORE_OWNER_OATH, 0)
#define ID_CRED(slot) STORE_ID(STORE_OWNER_OATH, 1 + (slot))

bool oath_algo_valid(uint8_t algo)
{
	return algo >= OATH_ALGO_SHA1 && algo <= OATH_ALGO_SHA512;
}

uint8_t oath_mac_len(uint8_t algo)
{
	switch (algo) {
	case OATH_ALGO_SHA1:
		return 20;
	case OATH_ALGO_SHA256:
		return 32;
	default:
		return 64;
	}
}

static bool cred_valid(const struct oath_cred *c, int len)
{
	uint8_t type = c->type_algo & OATH_TYPE_MASK;

	if (len < OATH_CRED_HDR)
		return false;
	if (type != OATH_TYPE_HOTP && type != OATH_TYPE_TOTP)
		return false;
	if (!oath_algo_valid(c->type_algo & OATH_ALGO_MASK))
		return false;
	if (c->digits < OATH_DIGITS_MIN || c->digits > OATH_DIGITS_MAX)
		return false;
	if (c->name_len == 0 || c->name_len > OATH_NAME_MAX)
		return false;
	if (c->key_len == 0 || c->key_len > OATH_KEY_MAX)
		return false;
	return len == OATH_CRED_HDR + c->name_len + c->key_len;
}

int oath_cred_load(uint8_t slot, struct oath_cred *c)
{
	int len;

	if (slot >= OATH_MAX_CREDS)
		return -1;
	len = store_read(ID_CRED(slot), c, sizeof(*c));
	if (len < 0 || !cred_valid(c, len)) {
		wipe(c, sizeof(*c));
		return -1;
	}
	return 0;
}

int oath_cred_save(uint8_t slot, const struct oath_cred *c)
{
	if (slot >= OATH_MAX_CREDS)
		return -1;
	return store_write(ID_CRED(slot), c,
			OATH_CRED_HDR + c->name_len + c->key_len) ? -1 : 0;
}

int oath_cred_delete(uint8_t slot)
{
	int r;

	if (slot >= OATH_MAX_CREDS)
		return -1;
	r = store_delete(ID_CRED(slot));
	return r == 0 || r == STORE_ERR_NOT_FOUND ? 0 : -1;
}

int oath_cred_find(const uint8_t *name, size_t len, struct oath_cred *c)
{
	for (uint8_t slot = 0; slot < OATH_MAX_CREDS; slot++) {
		if (oath_cred_load(slot, c))
			continue;
		if (c->name_len == len && memcmp(c->data, name, len) == 0)
			return slot;
	}
	wipe(c, sizeof(*c));
	return -1;
}

int oath_cred_free_slot(void)
{
	for (uint8_t slot = 0; slot < OATH_MAX_CREDS; slot++) {
		int r = store_read(ID_CRED(slot), NULL, 0);

		if (r == STORE_ERR_NOT_FOUND)
			return slot;
	}
	return -1;
}

int oath_cfg_save(const struct oath_cfg *cfg)
{
	return store_write(ID_CFG, cfg, OATH_CFG_HDR + cfg->key_len) ? -1 : 0;
}

/* Fresh settings: a new device name and no access code. */
int oath_cfg_new(struct oath_cfg *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	rng_bytes(cfg->salt, sizeof(cfg->salt));
	return oath_cfg_save(cfg);
}

/* Made at first use. */
int oath_cfg_load(struct oath_cfg *cfg)
{
	int len = store_read(ID_CFG, cfg, sizeof(*cfg));

	if (len >= OATH_CFG_HDR && cfg->key_len <= OATH_CODE_KEY_MAX &&
			len == OATH_CFG_HDR + cfg->key_len &&
			(cfg->key_len == 0 || oath_algo_valid(cfg->algo)))
		return 0;
	wipe(cfg, sizeof(*cfg));
	if (len != STORE_ERR_NOT_FOUND && len < 0)
		return -1;
	return oath_cfg_new(cfg);
}

uint8_t oath_hmac(uint8_t algo, const uint8_t *key, size_t key_len,
		const uint8_t *msg, size_t msg_len, uint8_t mac[OATH_MAC_MAX])
{
	const br_hash_class *hash;
	br_hmac_key_context kc;
	br_hmac_context hc;
	uint8_t len;

	switch (algo) {
	case OATH_ALGO_SHA1:
		hash = &br_sha1_vtable;
		break;
	case OATH_ALGO_SHA256:
		hash = &br_sha256_vtable;
		break;
	default:
		hash = &br_sha512_vtable;
		break;
	}
	br_hmac_key_init(&kc, hash, key, key_len);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, msg, msg_len);
	len = (uint8_t)br_hmac_out(&hc, mac);
	wipe(&kc, sizeof(kc));
	wipe(&hc, sizeof(hc));
	/* What the hash functions left behind */
	wipe_stack();
	return len;
}

uint32_t oath_truncate(const uint8_t *mac, uint8_t mac_len)
{
	const uint8_t *p = mac + (mac[mac_len - 1] & 0x0f);

	return ((uint32_t)(p[0] & 0x7f) << 24) | ((uint32_t)p[1] << 16) |
		((uint32_t)p[2] << 8) | p[3];
}

void oath_code_digits(uint32_t truncated, uint8_t digits,
		char out[OATH_DIGITS_MAX + 1])
{
	if (digits > OATH_DIGITS_MAX)
		digits = OATH_DIGITS_MAX;
	out[digits] = '\0';
	while (digits--) {
		out[digits] = '0' + truncated % 10;
		truncated /= 10;
	}
}

/* The digits in front of a '/' at the start of the name; 0 if none. */
static uint8_t period_prefix(const struct oath_cred *c, uint32_t *period)
{
	uint32_t p = 0;
	uint8_t i;

	for (i = 0; i < c->name_len && i < 6; i++) {
		uint8_t ch = c->data[i];

		if (ch == '/' && i > 0 && p > 0) {
			*period = p;
			return i + 1;
		}
		if (ch < '0' || ch > '9')
			break;
		p = p * 10 + (ch - '0');
	}
	return 0;
}

uint32_t oath_cred_period(const struct oath_cred *c)
{
	uint32_t period = OATH_DEFAULT_PERIOD;

	if (oath_cred_is_totp(c))
		period_prefix(c, &period);
	return period;
}

void oath_cred_label(const struct oath_cred *c, char out[OATH_LABEL_MAX + 1])
{
	uint32_t period;
	uint8_t start = oath_cred_is_totp(c) ? period_prefix(c, &period) : 0;
	uint8_t n = 0;

	for (uint8_t i = start; i < c->name_len && n < OATH_LABEL_MAX; i++) {
		uint8_t ch = c->data[i];

		/* "issuer:account": the issuer says enough */
		if (ch == ':' && n > 0)
			break;
		out[n++] = ch >= 0x20 && ch <= 0x7e ? (char)ch : '?';
	}
	out[n] = '\0';
}
