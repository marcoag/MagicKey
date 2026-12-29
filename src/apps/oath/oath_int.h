#ifndef APPS_OATH_INT_H
#define APPS_OATH_INT_H

/* Shared by the files of the OATH feature only. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "apps/oath/oath.h"

#define OATH_TYPE_MASK 0xf0
#define OATH_TYPE_HOTP 0x10
#define OATH_TYPE_TOTP 0x20
#define OATH_ALGO_MASK 0x0f
#define OATH_ALGO_SHA1 0x01
#define OATH_ALGO_SHA256 0x02
#define OATH_ALGO_SHA512 0x03

/* Property bits of a credential */
#define OATH_PROP_INCREASING 0x01 /* of the protocol; not supported */
#define OATH_PROP_TOUCH 0x02
#define OATH_PROP_SHOW 0x80 /* extension: show on badge */

#define OATH_KEY_MAX 128 /* block size of SHA-512 */
#define OATH_MAC_MAX 64
#define OATH_CHAL_MAX 64
#define OATH_DIGITS_MIN 6
#define OATH_DIGITS_MAX 8
#define OATH_CODE_KEY_MAX 64
#define OATH_SALT_LEN 8
#define OATH_LABEL_MAX 16
#define OATH_DEFAULT_PERIOD 30

/*
 * A credential, as it is stored: the first OATH_CRED_HDR bytes, then the
 * name, then the key. Only bytes, so there is no padding.
 */
struct oath_cred {
	uint8_t props;
	uint8_t type_algo;
	uint8_t digits;
	uint8_t name_len;
	uint8_t key_len;
	uint8_t counter[4]; /* HOTP: the next counter, big-endian */
	uint8_t data[OATH_NAME_MAX + OATH_KEY_MAX];
};

#define OATH_CRED_HDR 9

/* The settings of the applet, stored the same way. */
struct oath_cfg {
	uint8_t salt[OATH_SALT_LEN]; /* the name of the device */
	uint8_t algo; /* of the access code */
	uint8_t key_len; /* 0: no access code */
	uint8_t key[OATH_CODE_KEY_MAX];
};

#define OATH_CFG_HDR (OATH_SALT_LEN + 2)

static inline const uint8_t *oath_cred_name(const struct oath_cred *c)
{
	return c->data;
}

static inline const uint8_t *oath_cred_key(const struct oath_cred *c)
{
	return c->data + c->name_len;
}

static inline bool oath_cred_is_totp(const struct oath_cred *c)
{
	return (c->type_algo & OATH_TYPE_MASK) == OATH_TYPE_TOTP;
}

/* oath_cred.c: 0 or -1; find and free_slot return the slot or -1 */
int oath_cred_load(uint8_t slot, struct oath_cred *c);
int oath_cred_save(uint8_t slot, const struct oath_cred *c);
int oath_cred_delete(uint8_t slot);
int oath_cred_find(const uint8_t *name, size_t len, struct oath_cred *c);
int oath_cred_free_slot(void);
int oath_cfg_load(struct oath_cfg *cfg);
int oath_cfg_save(const struct oath_cfg *cfg);
int oath_cfg_new(struct oath_cfg *cfg);

bool oath_algo_valid(uint8_t algo);
uint8_t oath_mac_len(uint8_t algo);
/* HMAC with the hash of algo; returns the length written to mac */
uint8_t oath_hmac(uint8_t algo, const uint8_t *key, size_t key_len,
		const uint8_t *msg, size_t msg_len, uint8_t mac[OATH_MAC_MAX]);
/* Dynamic truncation of RFC 4226: 31 bits */
uint32_t oath_truncate(const uint8_t *mac, uint8_t mac_len);
/* The code as digits characters and a terminating 0 */
void oath_code_digits(uint32_t truncated, uint8_t digits,
		char out[OATH_DIGITS_MAX + 1]);
/* The period that hosts put in front of the name ("60/..."), else 30 */
uint32_t oath_cred_period(const struct oath_cred *c);
/* A short printable text for the display: the issuer, or the name */
void oath_cred_label(const struct oath_cred *c, char out[OATH_LABEL_MAX + 1]);

/* oath_show.c */
void oath_show_reset(void);
/* A host calculated a TOTP code with this 8-byte challenge */
void oath_show_host(const struct oath_cred *c, const uint8_t *mac,
		uint8_t mac_len, const uint8_t *chal);

#endif /* APPS_OATH_INT_H */
