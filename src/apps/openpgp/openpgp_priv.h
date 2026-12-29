#ifndef APPS_OPENPGP_PRIV_H
#define APPS_OPENPGP_PRIV_H

/* Shared by the files of the OpenPGP card applet. See docs/openpgp.md. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/store.h"

/* Store records */
#define OPENPGP_REC(n) STORE_ID(STORE_OWNER_OPENPGP, (n))
#define OPENPGP_REC_CFG OPENPGP_REC(0x01)
#define OPENPGP_REC_SIG_COUNT OPENPGP_REC(0x02)
#define OPENPGP_REC_FPR OPENPGP_REC(0x03)
#define OPENPGP_REC_NAME OPENPGP_REC(0x04)
#define OPENPGP_REC_LANG OPENPGP_REC(0x05)
#define OPENPGP_REC_SEX OPENPGP_REC(0x06)
#define OPENPGP_REC_URL OPENPGP_REC(0x07)
#define OPENPGP_REC_LOGIN OPENPGP_REC(0x08)
#define OPENPGP_REC_PRIVATE(i) OPENPGP_REC(0x09 + (i)) /* i: 0 to 3 */
#define OPENPGP_REC_PIN(i) OPENPGP_REC(0x10 + (i))
#define OPENPGP_REC_KEY(slot) OPENPGP_REC(0x18 + (slot))
#define OPENPGP_REC_CERT(occ, chunk) OPENPGP_REC(0x20 + 2 * (occ) + (chunk))
/* Everything but the configuration lies in this range */
#define OPENPGP_REC_FIRST 0x02
#define OPENPGP_REC_LAST 0x2f

/* Key slots, in the order of the data objects C1, C2, C3 */
enum {
	OPENPGP_KEY_SIG,
	OPENPGP_KEY_DEC,
	OPENPGP_KEY_AUT,
	OPENPGP_KEYS,
};

/* Algorithms, as kept in the configuration and in the key records */
enum {
	OPENPGP_ALG_RSA2048 = 1,
	OPENPGP_ALG_P256 = 2, /* ECDSA, or ECDH in the decryption slot */
	OPENPGP_ALG_X25519 = 3, /* decryption slot only */
};

/* Status words beyond those of transport/ccid.h */
#define OPENPGP_SW_TERMINATED 0x6285
#define OPENPGP_SW_MEMORY 0x6581
#define OPENPGP_SW_SM_NOT_SUPPORTED 0x6882
#define OPENPGP_SW_AUTH_BLOCKED 0x6983
#define OPENPGP_SW_REF_NOT_FOUND 0x6a88

/*
 * Scratch space the key functions need in the buffer they write their
 * result to. The response buffer of the dispatcher is larger.
 */
#define OPENPGP_SCRATCH 1024

/* Largest input of an RSA 2048 signature: 40% of the modulus length */
#define OPENPGP_RSA_SIGN_MAX 102

/*
 * BER-TLV: reads one object at *p (tags of one or two bytes, lengths up
 * to 65535) and moves *p behind it. False if it does not fit before end.
 */
bool openpgp_tlv(const uint8_t **p, const uint8_t *end, uint16_t *tag,
		uint16_t *len, const uint8_t **val);

/*
 * Keeps the host waiting: ccid_keepalive(), and remembers when a time
 * extension went out. openpgp_keepalive_now() waits until the next one may
 * be sent and sends it, so that what follows has a full waiting time.
 */
void openpgp_keepalive(void);
void openpgp_keepalive_now(void);

/*
 * Keys. All return a status word. out must have room for OPENPGP_SCRATCH
 * bytes; what it held besides the result is wiped.
 */

/* True if the slot holds a key of this algorithm. */
bool openpgp_key_present(int slot, uint8_t alg);

int openpgp_key_delete(int slot);

/* Makes a new key in the slot. Takes long for RSA. */
uint16_t openpgp_key_generate(int slot, uint8_t alg, uint8_t *out);

/*
 * Stores a key from an extended header list (the content of the data
 * object 4D, behind the control reference template).
 */
uint16_t openpgp_key_import(int slot, uint8_t alg, const uint8_t *tmpl,
		uint16_t len, uint8_t *out);

/* Writes the public key as the data object 7F49. */
uint16_t openpgp_key_public(int slot, uint8_t alg, uint8_t *out,
		uint16_t *out_len);

/*
 * Whether the input of a signature or of a decipher operation can be
 * right at all, to tell before the user is asked: SW_OK or the reason.
 */
uint16_t openpgp_key_sign_check(uint8_t alg, uint16_t len);
uint16_t openpgp_key_decipher_check(uint8_t alg, const uint8_t *in,
		uint16_t len);

/*
 * Signs: RSA puts in (a DigestInfo) into a PKCS#1 v1.5 block, ECDSA
 * takes in as the hash and returns r | s.
 */
uint16_t openpgp_key_sign(int slot, uint8_t alg, const uint8_t *in,
		uint16_t len, uint8_t *out, uint16_t *out_len);

/*
 * Decryption slot. RSA: in is 00 and the cryptogram, the result is the
 * message without its PKCS#1 v1.5 padding. ECDH: in is the template A6
 * with the public key of the other side, the result is the x coordinate
 * of the shared point (the shared secret for X25519).
 */
uint16_t openpgp_key_decipher(uint8_t alg, const uint8_t *in, uint16_t len,
		uint8_t *out, uint16_t *out_len);

#endif /* APPS_OPENPGP_PRIV_H */
