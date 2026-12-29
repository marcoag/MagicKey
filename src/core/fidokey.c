/* Keys of the FIDO features: see fidokey.h and docs/core.md. */
#include <stdbool.h>
#include <string.h>

#include "bearssl.h"

#include "core/fidokey.h"
#include "core/rng.h"
#include "core/wipe.h"

#define MASTER_LEN 32
#define KEY_LEN 32

#define TAG_KEY 0x01
#define TAG_MAC 0x02

/* Order of the P-256 group, big-endian */
static const uint8_t p256_n[KEY_LEN] = {
	0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
	0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
};

/* Is 0 < k < n? In constant time. */
static bool scalar_valid(const uint8_t k[KEY_LEN])
{
	unsigned borrow = 0;
	uint8_t any = 0;

	for (int i = KEY_LEN - 1; i >= 0; i--) {
		borrow = ((unsigned)k[i] - p256_n[i] - borrow) >> 31;
		any |= k[i];
	}
	return borrow & (any != 0);
}

/* Reads the master secret; makes it if create is set and there is none. */
static int master_get(uint8_t master[MASTER_LEN], bool create)
{
	int len = store_read(STORE_ID_FIDO_MASTER, master, MASTER_LEN);

	if (len == MASTER_LEN)
		return 0;
	if (len != STORE_ERR_NOT_FOUND)
		return FIDOKEY_ERR_STORE;
	if (!create)
		return FIDOKEY_ERR_HANDLE;
	rng_bytes(master, MASTER_LEN);
	if (store_write(STORE_ID_FIDO_MASTER, master, MASTER_LEN) != 0) {
		wipe(master, MASTER_LEN);
		return FIDOKEY_ERR_STORE;
	}
	return 0;
}

static void mac_start(br_hmac_context *hc, const uint8_t master[MASTER_LEN])
{
	br_hmac_key_context kc;

	br_hmac_key_init(&kc, &br_sha256_vtable, master, MASTER_LEN);
	br_hmac_init(hc, &kc, 0);
	wipe(&kc, sizeof(kc));
}

static void handle_mac(const uint8_t master[MASTER_LEN], const uint8_t *appid,
		const uint8_t *handle, uint8_t mac[FIDOKEY_MAC_LEN])
{
	static const uint8_t tag = TAG_MAC;
	br_hmac_context hc;

	mac_start(&hc, master);
	br_hmac_update(&hc, &tag, 1);
	br_hmac_update(&hc, handle, 1);
	br_hmac_update(&hc, appid, FIDOKEY_APPID_LEN);
	br_hmac_update(&hc, handle + 1, FIDOKEY_NONCE_LEN);
	br_hmac_out(&hc, mac);
	wipe(&hc, sizeof(hc));
}

static int derive_key(const uint8_t master[MASTER_LEN], const uint8_t *appid,
		const uint8_t *handle, uint8_t key[KEY_LEN])
{
	for (unsigned n = 0; n < 256; n++) {
		uint8_t head[3] = { TAG_KEY, handle[0], (uint8_t)n };
		br_hmac_context hc;

		mac_start(&hc, master);
		br_hmac_update(&hc, head, sizeof(head));
		br_hmac_update(&hc, appid, FIDOKEY_APPID_LEN);
		br_hmac_update(&hc, handle + 1, FIDOKEY_NONCE_LEN);
		br_hmac_out(&hc, key);
		wipe(&hc, sizeof(hc));
		if (scalar_valid(key))
			return 0;
	}
	wipe(key, KEY_LEN);
	return FIDOKEY_ERR_CRYPTO;
}

/*
 * Checks the handle and, if key is not NULL, derives its private key.
 * Returns 0 or an error.
 */
static int open_handle(const uint8_t *appid, const uint8_t *handle,
		size_t handle_len, uint8_t key[KEY_LEN])
{
	uint8_t master[MASTER_LEN];
	uint8_t mac[FIDOKEY_MAC_LEN];
	int err;

	if (handle_len != FIDOKEY_HANDLE_LEN ||
			handle[0] != FIDOKEY_HANDLE_VERSION)
		return FIDOKEY_ERR_HANDLE;
	err = master_get(master, false);
	if (err)
		return err;
	handle_mac(master, appid, handle, mac);
	if (!equal_ct(mac, handle + 1 + FIDOKEY_NONCE_LEN, FIDOKEY_MAC_LEN))
		err = FIDOKEY_ERR_HANDLE;
	else if (key)
		err = derive_key(master, appid, handle, key);
	wipe(master, sizeof(master));
	wipe(mac, sizeof(mac));
	return err;
}

static int public_of(uint8_t key[KEY_LEN], uint8_t pubkey[FIDOKEY_PUBKEY_LEN])
{
	br_ec_private_key sk = { BR_EC_secp256r1, key, KEY_LEN };

	if (br_ec_compute_pub(&br_ec_p256_m31, NULL, pubkey, &sk) !=
			FIDOKEY_PUBKEY_LEN)
		return FIDOKEY_ERR_CRYPTO;
	return 0;
}

/* Signs and wipes the key. der: ASN.1 output, returns the length. */
static int sign(uint8_t key[KEY_LEN], const uint8_t *hash, uint8_t *sig,
		bool der)
{
	br_ec_private_key sk = { BR_EC_secp256r1, key, KEY_LEN };
	size_t len;

	if (der)
		len = br_ecdsa_i31_sign_asn1(&br_ec_p256_m31,
			&br_sha256_vtable, hash, &sk, sig);
	else
		len = br_ecdsa_i31_sign_raw(&br_ec_p256_m31,
			&br_sha256_vtable, hash, &sk, sig);
	wipe(key, KEY_LEN);
	wipe_stack();
	if (len == 0 || (!der && len != FIDOKEY_SIG_RAW_LEN))
		return FIDOKEY_ERR_CRYPTO;
	return der ? (int)len : 0;
}

int fidokey_create(const uint8_t appid[FIDOKEY_APPID_LEN],
		uint8_t handle[FIDOKEY_HANDLE_LEN],
		uint8_t pubkey[FIDOKEY_PUBKEY_LEN])
{
	uint8_t master[MASTER_LEN];
	uint8_t key[KEY_LEN];
	int err = master_get(master, true);

	if (err)
		return err;
	handle[0] = FIDOKEY_HANDLE_VERSION;
	rng_bytes(handle + 1, FIDOKEY_NONCE_LEN);
	handle_mac(master, appid, handle, handle + 1 + FIDOKEY_NONCE_LEN);
	err = derive_key(master, appid, handle, key);
	if (!err)
		err = public_of(key, pubkey);
	wipe(master, sizeof(master));
	wipe(key, sizeof(key));
	wipe_stack();
	return err;
}

int fidokey_check(const uint8_t appid[FIDOKEY_APPID_LEN],
		const uint8_t *handle, size_t handle_len)
{
	return open_handle(appid, handle, handle_len, NULL);
}

int fidokey_pubkey(const uint8_t appid[FIDOKEY_APPID_LEN],
		const uint8_t *handle, size_t handle_len,
		uint8_t pubkey[FIDOKEY_PUBKEY_LEN])
{
	uint8_t key[KEY_LEN];
	int err = open_handle(appid, handle, handle_len, key);

	if (!err)
		err = public_of(key, pubkey);
	wipe(key, sizeof(key));
	wipe_stack();
	return err;
}

int fidokey_sign_der(const uint8_t appid[FIDOKEY_APPID_LEN],
		const uint8_t *handle, size_t handle_len,
		const uint8_t hash[FIDOKEY_HASH_LEN],
		uint8_t sig[FIDOKEY_SIG_DER_MAX])
{
	uint8_t key[KEY_LEN];
	int err = open_handle(appid, handle, handle_len, key);

	return err ? err : sign(key, hash, sig, true);
}

int fidokey_sign_raw(const uint8_t appid[FIDOKEY_APPID_LEN],
		const uint8_t *handle, size_t handle_len,
		const uint8_t hash[FIDOKEY_HASH_LEN],
		uint8_t sig[FIDOKEY_SIG_RAW_LEN])
{
	uint8_t key[KEY_LEN];
	int err = open_handle(appid, handle, handle_len, key);

	return err ? err : sign(key, hash, sig, false);
}

/* Attestation */

/*
 * The certificate. Everything is fixed but the serial number, the public
 * key and the signature:
 *
 *   Certificate ::= SEQUENCE {
 *     tbsCertificate SEQUENCE {
 *       [0] version v3, serialNumber (8 bytes),
 *       signature ecdsa-with-SHA256,
 *       issuer CN=MagicKey U2F,
 *       validity 2025-01-01 00:00:00 to 9999-12-31 23:59:59,
 *       subject CN=MagicKey U2F,
 *       subjectPublicKeyInfo id-ecPublicKey, prime256v1, the point,
 *       [3] extensions: basicConstraints critical, cA FALSE },
 *     signatureAlgorithm ecdsa-with-SHA256,
 *     signatureValue BIT STRING }
 */
static const uint8_t tbs_head[] = {
	0x30, 0x81, 0xdc, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08,
};

#define SERIAL_LEN 8

static const uint8_t tbs_mid[] = {
	/* signature algorithm */
	0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
	/* issuer */
	0x30, 0x17, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
	0x0c, 'M', 'a', 'g', 'i', 'c', 'K', 'e', 'y', ' ', 'U', '2', 'F',
	/* validity */
	0x30, 0x20,
	0x17, 0x0d, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0',
	'Z',
	0x18, 0x0f, '9', '9', '9', '9', '1', '2', '3', '1', '2', '3', '5', '9',
	'5', '9', 'Z',
	/* subject */
	0x30, 0x17, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
	0x0c, 'M', 'a', 'g', 'i', 'c', 'K', 'e', 'y', ' ', 'U', '2', 'F',
	/* public key: algorithm, curve, start of the bit string */
	0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
	0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
	0x42, 0x00,
};

static const uint8_t tbs_tail[] = {
	0xa3, 0x10, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01,
	0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
};

#define TBS_LEN (sizeof(tbs_head) + SERIAL_LEN + sizeof(tbs_mid) + \
	FIDOKEY_PUBKEY_LEN + sizeof(tbs_tail))
#define SIG_ALG_LEN 12 /* the first 12 bytes of tbs_mid */

/* Writes the certificate for key to cert. Returns its length. */
static int make_cert(const uint8_t key[KEY_LEN], uint8_t cert[FIDOKEY_CERT_MAX])
{
	uint8_t body[TBS_LEN + SIG_ALG_LEN + 3 + FIDOKEY_SIG_DER_MAX];
	uint8_t hash[32];
	uint8_t copy[KEY_LEN];
	br_sha256_context sha;
	uint8_t *p = body;
	uint8_t *pubkey, *serial;
	size_t len;
	int sig_len;

	memcpy(p, tbs_head, sizeof(tbs_head));
	p += sizeof(tbs_head);
	serial = p;
	p += SERIAL_LEN;
	memcpy(p, tbs_mid, sizeof(tbs_mid));
	p += sizeof(tbs_mid);
	pubkey = p;
	p += FIDOKEY_PUBKEY_LEN;
	memcpy(p, tbs_tail, sizeof(tbs_tail));
	p += sizeof(tbs_tail);

	memcpy(copy, key, KEY_LEN);
	if (public_of(copy, pubkey)) {
		wipe(copy, sizeof(copy));
		return FIDOKEY_ERR_CRYPTO;
	}

	/* Serial number: from the key, positive, always 8 bytes */
	br_sha256_init(&sha);
	br_sha256_update(&sha, pubkey, FIDOKEY_PUBKEY_LEN);
	br_sha256_out(&sha, hash);
	memcpy(serial, hash, SERIAL_LEN);
	serial[0] = (serial[0] & 0x7f) | 0x40;

	br_sha256_init(&sha);
	br_sha256_update(&sha, body, TBS_LEN);
	br_sha256_out(&sha, hash);

	memcpy(p, tbs_mid, SIG_ALG_LEN);
	p += SIG_ALG_LEN;
	sig_len = sign(copy, hash, p + 3, true);
	if (sig_len < 0)
		return sig_len;
	p[0] = 0x03;
	p[1] = (uint8_t)(sig_len + 1);
	p[2] = 0x00;
	p += 3 + sig_len;

	len = (size_t)(p - body);
	p = cert;
	*p++ = 0x30;
	if (len >= 256) {
		*p++ = 0x82;
		*p++ = (uint8_t)(len >> 8);
	} else {
		*p++ = 0x81;
	}
	*p++ = (uint8_t)len;
	memcpy(p, body, len);
	return (int)(p - cert + len);
}

/* Reads the attestation key; makes it if there is none. */
static int attest_key(uint8_t key[KEY_LEN])
{
	int len = store_read(STORE_ID_FIDO_ATTEST_KEY, key, KEY_LEN);

	if (len == KEY_LEN)
		return 0;
	if (len != STORE_ERR_NOT_FOUND)
		return FIDOKEY_ERR_STORE;
	do {
		rng_bytes(key, KEY_LEN);
	} while (!scalar_valid(key));
	/* A certificate left from an earlier key must not survive */
	len = store_delete(STORE_ID_FIDO_ATTEST_CERT);
	if ((len != 0 && len != STORE_ERR_NOT_FOUND) ||
			store_write(STORE_ID_FIDO_ATTEST_KEY, key, KEY_LEN) != 0) {
		wipe(key, KEY_LEN);
		return FIDOKEY_ERR_STORE;
	}
	return 0;
}

int fidokey_attest_cert(uint8_t *cert, size_t max)
{
	uint8_t key[KEY_LEN];
	int len, err;

	/* The key first: making it removes a stale certificate */
	err = attest_key(key);
	if (err)
		return err;
	len = store_read(STORE_ID_FIDO_ATTEST_CERT, cert, max);
	if (len == STORE_ERR_SIZE) {
		len = FIDOKEY_ERR_SIZE;
	} else if (len == STORE_ERR_NOT_FOUND) {
		if (max < FIDOKEY_CERT_MAX) {
			len = FIDOKEY_ERR_SIZE;
		} else {
			/* Kept in the store to save a signature each time */
			len = make_cert(key, cert);
			if (len > 0)
				(void)store_write(STORE_ID_FIDO_ATTEST_CERT,
					cert, (size_t)len);
		}
	} else if (len < 0) {
		len = FIDOKEY_ERR_STORE;
	}
	wipe(key, sizeof(key));
	return len;
}

int fidokey_attest_sign_der(const uint8_t hash[FIDOKEY_HASH_LEN],
		uint8_t sig[FIDOKEY_SIG_DER_MAX])
{
	uint8_t key[KEY_LEN];
	int err = attest_key(key);

	return err ? err : sign(key, hash, sig, true);
}

int fidokey_attest_sign_raw(const uint8_t hash[FIDOKEY_HASH_LEN],
		uint8_t sig[FIDOKEY_SIG_RAW_LEN])
{
	uint8_t key[KEY_LEN];
	int err = attest_key(key);

	return err ? err : sign(key, hash, sig, false);
}

int fidokey_reset(void)
{
	/*
	 * The master secret first: once it is gone, no credential works.
	 * The certificate before its key, so that it never outlives it.
	 */
	static const uint16_t ids[] = {
		STORE_ID_FIDO_MASTER,
		STORE_ID_FIDO_ATTEST_CERT,
		STORE_ID_FIDO_ATTEST_KEY,
	};
	int err = 0;

	for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
		int r = store_delete(ids[i]);

		if (r != 0 && r != STORE_ERR_NOT_FOUND)
			err = FIDOKEY_ERR_STORE;
	}
	return err;
}
