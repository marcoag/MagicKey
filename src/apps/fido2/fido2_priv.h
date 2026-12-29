#ifndef APPS_FIDO2_PRIV_H
#define APPS_FIDO2_PRIV_H

/* Shared by the files of the FIDO2 feature; nothing here is for others. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/store.h"
#include "fido2_cbor.h"

/* CTAP2 commands */
#define CTAP2_MAKE_CREDENTIAL 0x01
#define CTAP2_GET_ASSERTION 0x02
#define CTAP2_GET_INFO 0x04
#define CTAP2_CLIENT_PIN 0x06
#define CTAP2_RESET 0x07
#define CTAP2_GET_NEXT_ASSERTION 0x08
#define CTAP2_CREDENTIAL_MANAGEMENT 0x0a
#define CTAP2_SELECTION 0x0b

/* Status codes */
#define CTAP2_OK 0x00
#define CTAP2_ERR_CBOR_UNEXPECTED_TYPE 0x11
#define CTAP2_ERR_INVALID_CBOR 0x12
#define CTAP2_ERR_MISSING_PARAMETER 0x14
#define CTAP2_ERR_CREDENTIAL_EXCLUDED 0x19
#define CTAP2_ERR_UNSUPPORTED_ALGORITHM 0x26
#define CTAP2_ERR_OPERATION_DENIED 0x27
#define CTAP2_ERR_KEY_STORE_FULL 0x28
#define CTAP2_ERR_UNSUPPORTED_OPTION 0x2b
#define CTAP2_ERR_INVALID_OPTION 0x2c
#define CTAP2_ERR_KEEPALIVE_CANCEL 0x2d
#define CTAP2_ERR_NO_CREDENTIALS 0x2e
#define CTAP2_ERR_USER_ACTION_TIMEOUT 0x2f
#define CTAP2_ERR_NOT_ALLOWED 0x30
#define CTAP2_ERR_PIN_INVALID 0x31
#define CTAP2_ERR_PIN_BLOCKED 0x32
#define CTAP2_ERR_PIN_AUTH_INVALID 0x33
#define CTAP2_ERR_PIN_AUTH_BLOCKED 0x34
#define CTAP2_ERR_PIN_NOT_SET 0x35
#define CTAP2_ERR_PUAT_REQUIRED 0x36
#define CTAP2_ERR_PIN_POLICY_VIOLATION 0x37
#define CTAP2_ERR_REQUEST_TOO_LARGE 0x39
#define CTAP2_ERR_INVALID_SUBCOMMAND 0x3e
#define CTAP2_ERR_UNAUTHORIZED_PERMISSION 0x40

/* Store records of the feature */
#define FIDO2_ID_PIN STORE_ID(STORE_OWNER_FIDO2, 0x01)
#define FIDO2_ID_HMAC STORE_ID(STORE_OWNER_FIDO2, 0x02)
#define FIDO2_ID_RK(slot) STORE_ID(STORE_OWNER_FIDO2, 0x20 + (slot))

/* Discoverable credentials the badge keeps */
#define FIDO2_RK_MAX 24

#define FIDO2_PIN_RETRIES 8
#define FIDO2_PIN_MIN_LEN 4

/* How long the user has to answer a question */
#define FIDO2_UP_TIMEOUT_MS 30000
/* How long a getNextAssertion or an enumeration may follow its start */
#define FIDO2_STATE_TIMEOUT_MS 30000
/* authenticatorReset is accepted this long after power-up */
#define FIDO2_RESET_WINDOW_MS 10000

/* Permissions of a pinUvAuthToken */
#define FIDO2_PERM_MC 0x01
#define FIDO2_PERM_GA 0x02
#define FIDO2_PERM_CM 0x04
#define FIDO2_PERM_BE 0x08
#define FIDO2_PERM_LBW 0x10
#define FIDO2_PERM_ACFG 0x20

/* Longest shared secret of a PIN protocol (protocol 2: HMAC key, AES key) */
#define FIDO2_SHARED_MAX 64

/* A piece of the request; p is NULL when the parameter is absent */
struct fido2_slice {
	const uint8_t *p;
	uint16_t len;
};

/*
 * Walks over the parameter map of a request, whose keys are unsigned
 * integers in ascending order.
 */
struct fido2_top {
	struct fido2_cbor_rd rd;
	uint32_t left;
	uint32_t last;
	bool bad;
};

/*
 * Checks that the parameters are one well-formed map and nothing else, and
 * starts the walk. Returns a status. No parameters at all count as an
 * empty map.
 */
uint8_t fido2_top_begin(struct fido2_top *t, const uint8_t *buf, size_t len);
/*
 * Returns the next key, with t->rd standing at its value, which the caller
 * has to read; 0 at the end or when the map is not in order, t->bad
 * telling which.
 */
uint32_t fido2_top_next(struct fido2_top *t);

/* The next item as it stands, if it has the given major type */
bool fido2_raw_item(struct fido2_cbor_rd *r, uint8_t major,
		struct fido2_slice *out);

/* fido2_pin.c */
void fido2_pin_init(void);
bool fido2_pin_is_set(void);
uint8_t fido2_client_pin(const uint8_t *req, size_t len,
		struct fido2_cbor_wr *w);
/*
 * Checks a pinUvAuthParam over m1 | m2 with the pinUvAuthToken and the
 * permission. With rp_hash, the token must be bound to that RP or to
 * none, and is bound to it from then on. Returns a status.
 */
uint8_t fido2_token_verify(uint32_t proto, const struct fido2_slice *param,
		const uint8_t *m1, size_t l1, const uint8_t *m2, size_t l2,
		uint8_t perm, const uint8_t *rp_hash);
/* True if the token is bound to this RP or to none; NULL: to none. */
bool fido2_token_rp_ok(const uint8_t *rp_hash);
/* Takes the permissions off the token after the user has been asked. */
void fido2_token_spent(void);
/* The pinUvAuthParam and protocol checks every command starts with */
uint8_t fido2_proto_check(const struct fido2_slice *param, bool has_proto,
		uint32_t proto);

/* PIN protocol primitives; shared holds FIDO2_SHARED_MAX bytes */
uint8_t fido2_pp_shared(uint32_t proto, const struct fido2_slice *cose,
		uint8_t *shared);
bool fido2_pp_verify(uint32_t proto, const uint8_t *key,
		const uint8_t *m1, size_t l1, const uint8_t *m2, size_t l2,
		const struct fido2_slice *sig);
/* Both return the length written, or -1; out may be 16 bytes longer */
int fido2_pp_encrypt(uint32_t proto, const uint8_t *shared,
		const uint8_t *in, size_t len, uint8_t *out);
int fido2_pp_decrypt(uint32_t proto, const uint8_t *shared,
		const uint8_t *in, size_t len, uint8_t *out, size_t max);

/* fido2_cred.c */
void fido2_cred_forget(void);
void fido2_cred_tick(void);
int fido2_cred_wipe(void);
unsigned fido2_cred_count(void);
uint8_t fido2_make_credential(const uint8_t *req, size_t len,
		struct fido2_cbor_wr *w);
uint8_t fido2_get_assertion(const uint8_t *req, size_t len,
		struct fido2_cbor_wr *w);
uint8_t fido2_get_next_assertion(struct fido2_cbor_wr *w);
uint8_t fido2_cred_mgmt(const uint8_t *req, size_t len,
		struct fido2_cbor_wr *w);

/* fido2.c */
/*
 * Asks the user "<verb> <name>?" and turns the answer into a status. name
 * may be NULL.
 */
uint8_t fido2_ask(const char *verb, const uint8_t *name, size_t name_len);
/* The COSE form of a P-256 public key (0x04 | X | Y) */
void fido2_put_cose_key(struct fido2_cbor_wr *w, int32_t alg,
		const uint8_t *pub);
extern const uint8_t fido2_aaguid[16];

#endif /* APPS_FIDO2_PRIV_H */
