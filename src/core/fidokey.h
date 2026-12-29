#ifndef CORE_FIDOKEY_H
#define CORE_FIDOKEY_H

#include <stddef.h>
#include <stdint.h>

#include "core/store.h"

/*
 * Keys of the FIDO features (U2F and FIDO2), see docs/core.md.
 *
 * Credentials are not stored. The badge keeps one master secret; the key
 * handle given to the site holds a random nonce and a MAC:
 *
 *   handle      = version (1) | nonce (32) | mac (32)
 *   private key = HMAC-SHA256(master, 0x01 | version | n | appid | nonce),
 *                 for the smallest n = 0, 1, ... that gives a valid P-256
 *                 scalar (n is 0 but for one case in 2^32)
 *   mac         = HMAC-SHA256(master, 0x02 | version | appid | nonce)
 *
 * appid is the 32-byte application parameter of U2F, the rpIdHash of
 * FIDO2. The MAC ties the handle to this badge and to the appid: a handle
 * of another badge or another site is rejected before any key is derived.
 *
 * The master secret and the attestation key are made on first use and
 * live in the store, readable by anyone who can read the flash.
 */

#define STORE_ID_FIDO_MASTER STORE_ID(STORE_OWNER_CORE, 0x03)
#define STORE_ID_FIDO_ATTEST_KEY STORE_ID(STORE_OWNER_CORE, 0x04)
#define STORE_ID_FIDO_ATTEST_CERT STORE_ID(STORE_OWNER_CORE, 0x05)

#define FIDOKEY_APPID_LEN 32
#define FIDOKEY_HASH_LEN 32
#define FIDOKEY_HANDLE_VERSION 0x01
#define FIDOKEY_NONCE_LEN 32
#define FIDOKEY_MAC_LEN 32
#define FIDOKEY_HANDLE_LEN (1 + FIDOKEY_NONCE_LEN + FIDOKEY_MAC_LEN)
#define FIDOKEY_PUBKEY_LEN 65 /* 0x04 | X | Y */
#define FIDOKEY_SIG_RAW_LEN 64 /* r | s */
#define FIDOKEY_SIG_DER_MAX 72
#define FIDOKEY_CERT_MAX 320

/* Error codes, all negative. */
#define FIDOKEY_ERR_HANDLE (-1) /* not a handle of this badge and appid */
#define FIDOKEY_ERR_STORE (-2) /* the store failed */
#define FIDOKEY_ERR_CRYPTO (-3) /* key derivation or signing failed */
#define FIDOKEY_ERR_SIZE (-4) /* buffer too small */

/*
 * Makes a new credential for appid: writes its handle
 * (FIDOKEY_HANDLE_LEN bytes) and its public key. Returns 0 or an error.
 */
int fidokey_create(const uint8_t appid[FIDOKEY_APPID_LEN],
		uint8_t handle[FIDOKEY_HANDLE_LEN],
		uint8_t pubkey[FIDOKEY_PUBKEY_LEN]);

/* Returns 0 if handle was made by this badge for appid, else an error. */
int fidokey_check(const uint8_t appid[FIDOKEY_APPID_LEN],
		const uint8_t *handle, size_t handle_len);

/* The public key of a credential. Returns 0 or an error. */
int fidokey_pubkey(const uint8_t appid[FIDOKEY_APPID_LEN],
		const uint8_t *handle, size_t handle_len,
		uint8_t pubkey[FIDOKEY_PUBKEY_LEN]);

/*
 * Signs the SHA-256 hash with the key of the credential (ECDSA P-256,
 * deterministic nonce). The handle is checked first.
 * _der: ASN.1 signature, at most FIDOKEY_SIG_DER_MAX bytes; returns its
 *       length or an error.
 * _raw: r | s, FIDOKEY_SIG_RAW_LEN bytes; returns 0 or an error.
 */
int fidokey_sign_der(const uint8_t appid[FIDOKEY_APPID_LEN],
		const uint8_t *handle, size_t handle_len,
		const uint8_t hash[FIDOKEY_HASH_LEN],
		uint8_t sig[FIDOKEY_SIG_DER_MAX]);
int fidokey_sign_raw(const uint8_t appid[FIDOKEY_APPID_LEN],
		const uint8_t *handle, size_t handle_len,
		const uint8_t hash[FIDOKEY_HASH_LEN],
		uint8_t sig[FIDOKEY_SIG_RAW_LEN]);

/*
 * Attestation: a P-256 key made on this badge and a self-signed X.509
 * certificate for it (subject and issuer "CN=MagicKey U2F"). It proves
 * nothing about the device, and it is the same for every site.
 *
 * fidokey_attest_cert() copies the DER certificate to cert and returns
 * its length (at most FIDOKEY_CERT_MAX), or an error. Give it a buffer of
 * FIDOKEY_CERT_MAX bytes: with less it may return FIDOKEY_ERR_SIZE. The
 * signing functions work like the ones above.
 */
int fidokey_attest_cert(uint8_t *cert, size_t max);
int fidokey_attest_sign_der(const uint8_t hash[FIDOKEY_HASH_LEN],
		uint8_t sig[FIDOKEY_SIG_DER_MAX]);
int fidokey_attest_sign_raw(const uint8_t hash[FIDOKEY_HASH_LEN],
		uint8_t sig[FIDOKEY_SIG_RAW_LEN]);

/*
 * Throws away the master secret and the attestation key. Every credential
 * made so far stops working, for good; new secrets are made on next use.
 * Returns 0 or FIDOKEY_ERR_STORE.
 */
int fidokey_reset(void);

#endif /* CORE_FIDOKEY_H */
