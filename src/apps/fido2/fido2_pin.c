/*
 * FIDO2: authenticatorClientPIN, PIN protocols 1 and 2 and the
 * pinUvAuthToken. See docs/fido2.md.
 */
#include <string.h>

#include "bearssl.h"

#include "core/crypto_rng.h"
#include "core/pin.h"
#include "core/rng.h"
#include "core/time.h"
#include "core/wipe.h"
#include "transport/ctaphid.h"

#include "fido2_priv.h"

/* authenticatorClientPIN subcommands */
#define SUB_GET_RETRIES 0x01
#define SUB_GET_KEY_AGREEMENT 0x02
#define SUB_SET_PIN 0x03
#define SUB_CHANGE_PIN 0x04
#define SUB_GET_PIN_TOKEN 0x05
#define SUB_GET_TOKEN_PERMISSIONS 0x09

#define PIN_HASH_LEN 16
#define PADDED_PIN_LEN 64
#define TOKEN_LEN 32
#define AES_BLOCK 16

/* Lifetime of a pinUvAuthToken: unused, and in all */
#define TOKEN_INITIAL_MS 30000
#define TOKEN_MAX_MS 600000

/* Wrong PINs in a row until the badge wants a power cycle */
#define MISMATCH_MAX 3

/*
 * What core/pin keeps is a salted hash of the 16 bytes that CTAP2 has the
 * authenticator store, the left half of the SHA-256 of the PIN.
 */
static const struct pin_cfg pin_cfg = {
	.id = FIDO2_ID_PIN,
	.min_len = PIN_HASH_LEN,
	.max_len = PIN_HASH_LEN,
	.tries = FIDO2_PIN_RETRIES,
};

static struct {
	uint8_t ka[32]; /* key agreement key, one for both protocols */
	uint8_t token[TOKEN_LEN];
	uint8_t rp_hash[32]; /* the RP the token is bound to */
	uint32_t issued;
	uint8_t proto; /* protocol the token was issued under, 0: none */
	uint8_t perms;
	bool ka_valid;
	bool rp_bound;
	bool used;
	uint8_t mismatches;
} pst;

static void token_drop(void)
{
	wipe(pst.token, sizeof(pst.token));
	pst.proto = 0;
	pst.perms = 0;
	pst.rp_bound = false;
	pst.used = false;
}

static void ka_new(void)
{
	br_ec_private_key sk;
	uint8_t buf[BR_EC_KBUF_PRIV_MAX_SIZE];

	pst.ka_valid = br_ec_keygen(crypto_rng(), &br_ec_p256_m31, &sk, buf,
			BR_EC_secp256r1) == sizeof(pst.ka);
	if (pst.ka_valid)
		memcpy(pst.ka, sk.x, sizeof(pst.ka));
	wipe(buf, sizeof(buf));
}

static bool ka_get(void)
{
	if (!pst.ka_valid)
		ka_new();
	return pst.ka_valid;
}

/* Power-up state. The key agreement key is made when first needed. */
void fido2_pin_init(void)
{
	wipe(&pst, sizeof(pst));
}

bool fido2_pin_is_set(void)
{
	return pin_tries(&pin_cfg) != PIN_ERR_NOT_SET;
}

static bool proto_ok(uint32_t proto)
{
	return proto == 1 || proto == 2;
}

static void hmac_start(br_hmac_context *hc, const uint8_t *key)
{
	br_hmac_key_context kc;

	br_hmac_key_init(&kc, &br_sha256_vtable, key, 32);
	br_hmac_init(hc, &kc, 0);
	wipe(&kc, sizeof(kc));
}

uint8_t fido2_pp_shared(uint32_t proto, const struct fido2_slice *cose,
		uint8_t *shared)
{
	struct fido2_cbor_rd r;
	uint8_t point[65];
	uint32_t n;
	uint8_t have = 0;
	uint8_t st = CTAP1_ERR_INVALID_PARAMETER;

	fido2_cbor_rd_init(&r, cose->p, cose->len);
	if (!fido2_cbor_map(&r, &n))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	point[0] = 0x04;
	while (n--) {
		const uint8_t *p;
		uint16_t len;
		int32_t key;

		if (!fido2_cbor_int(&r, &key)) {
			if (!fido2_cbor_skip(&r) || !fido2_cbor_skip(&r))
				return CTAP2_ERR_INVALID_CBOR;
			continue;
		}
		if (key != -2 && key != -3) {
			if (!fido2_cbor_skip(&r))
				return CTAP2_ERR_INVALID_CBOR;
			continue;
		}
		if (!fido2_cbor_bytes(&r, &p, &len))
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
		if (len != 32)
			return CTAP1_ERR_INVALID_PARAMETER;
		memcpy(point + (key == -2 ? 1 : 33), p, 32);
		have |= key == -2 ? 1 : 2;
	}
	if (have != 3)
		return CTAP2_ERR_MISSING_PARAMETER;
	if (!ka_get())
		return CTAP1_ERR_OTHER;

	/* Fails for a point that is not on the curve */
	if (br_ec_p256_m31.mul(point, sizeof(point), pst.ka, sizeof(pst.ka),
			BR_EC_secp256r1) == 1) {
		if (proto == 1) {
			br_sha256_context sc;

			br_sha256_init(&sc);
			br_sha256_update(&sc, point + 1, 32);
			br_sha256_out(&sc, shared);
			wipe(&sc, sizeof(sc));
		} else {
			static const uint8_t zero[32];
			br_hkdf_context hc;

			br_hkdf_init(&hc, &br_sha256_vtable, zero, sizeof(zero));
			br_hkdf_inject(&hc, point + 1, 32);
			br_hkdf_flip(&hc);
			br_hkdf_produce(&hc, "CTAP2 HMAC key", 14, shared, 32);
			br_hkdf_init(&hc, &br_sha256_vtable, zero, sizeof(zero));
			br_hkdf_inject(&hc, point + 1, 32);
			br_hkdf_flip(&hc);
			br_hkdf_produce(&hc, "CTAP2 AES key", 13, shared + 32, 32);
			wipe(&hc, sizeof(hc));
		}
		st = CTAP2_OK;
	}
	wipe(point, sizeof(point));
	wipe_stack();
	return st;
}

bool fido2_pp_verify(uint32_t proto, const uint8_t *key,
		const uint8_t *m1, size_t l1, const uint8_t *m2, size_t l2,
		const struct fido2_slice *sig)
{
	br_hmac_context hc;
	uint8_t mac[32];
	size_t want = proto == 1 ? 16 : 32;
	bool ok;

	hmac_start(&hc, key);
	br_hmac_update(&hc, m1, l1);
	if (l2)
		br_hmac_update(&hc, m2, l2);
	br_hmac_out(&hc, mac);
	ok = sig->len == want && equal_ct(mac, sig->p, want);
	wipe(&hc, sizeof(hc));
	wipe(mac, sizeof(mac));
	return ok;
}

/* The AES key inside a shared secret */
static const uint8_t *aes_key(uint32_t proto, const uint8_t *shared)
{
	return proto == 1 ? shared : shared + 32;
}

int fido2_pp_encrypt(uint32_t proto, const uint8_t *shared,
		const uint8_t *in, size_t len, uint8_t *out)
{
	br_aes_ct_cbcenc_keys ctx;
	uint8_t iv[AES_BLOCK] = { 0 };
	uint8_t *body = out;

	if (len == 0 || len % AES_BLOCK)
		return -1;
	if (proto != 1) {
		rng_bytes(iv, sizeof(iv));
		memcpy(out, iv, sizeof(iv));
		body += AES_BLOCK;
	}
	memmove(body, in, len);
	br_aes_ct_cbcenc_init(&ctx, aes_key(proto, shared), 32);
	br_aes_ct_cbcenc_run(&ctx, iv, body, len);
	wipe(&ctx, sizeof(ctx));
	return (int)(len + (size_t)(body - out));
}

int fido2_pp_decrypt(uint32_t proto, const uint8_t *shared,
		const uint8_t *in, size_t len, uint8_t *out, size_t max)
{
	br_aes_ct_cbcdec_keys ctx;
	uint8_t iv[AES_BLOCK] = { 0 };

	if (proto != 1) {
		if (len < AES_BLOCK)
			return -1;
		memcpy(iv, in, AES_BLOCK);
		in += AES_BLOCK;
		len -= AES_BLOCK;
	}
	if (len == 0 || len % AES_BLOCK || len > max)
		return -1;
	memmove(out, in, len);
	br_aes_ct_cbcdec_init(&ctx, aes_key(proto, shared), 32);
	br_aes_ct_cbcdec_run(&ctx, iv, out, len);
	wipe(&ctx, sizeof(ctx));
	return (int)len;
}

static bool token_alive(void)
{
	uint32_t age;

	if (pst.proto == 0)
		return false;
	age = (uint32_t)(millis() - pst.issued);
	if (age >= TOKEN_MAX_MS || (!pst.used && age >= TOKEN_INITIAL_MS)) {
		token_drop();
		return false;
	}
	return true;
}

uint8_t fido2_proto_check(const struct fido2_slice *param, bool has_proto,
		uint32_t proto)
{
	if (!param->p)
		return CTAP2_OK;
	if (!has_proto)
		return CTAP2_ERR_MISSING_PARAMETER;
	if (!proto_ok(proto))
		return CTAP1_ERR_INVALID_PARAMETER;
	return CTAP2_OK;
}

uint8_t fido2_token_verify(uint32_t proto, const struct fido2_slice *param,
		const uint8_t *m1, size_t l1, const uint8_t *m2, size_t l2,
		uint8_t perm, const uint8_t *rp_hash)
{
	if (!token_alive() || proto != pst.proto)
		return CTAP2_ERR_PIN_AUTH_INVALID;
	if (!fido2_pp_verify(proto, pst.token, m1, l1, m2, l2, param))
		return CTAP2_ERR_PIN_AUTH_INVALID;
	if (!(pst.perms & perm))
		return CTAP2_ERR_PIN_AUTH_INVALID;
	if (rp_hash) {
		if (!fido2_token_rp_ok(rp_hash))
			return CTAP2_ERR_PIN_AUTH_INVALID;
		memcpy(pst.rp_hash, rp_hash, 32);
		pst.rp_bound = true;
	}
	pst.used = true;
	return CTAP2_OK;
}

bool fido2_token_rp_ok(const uint8_t *rp_hash)
{
	if (!pst.rp_bound)
		return true;
	return rp_hash && equal_ct(pst.rp_hash, rp_hash, 32);
}

void fido2_token_spent(void)
{
	pst.perms = 0;
}

/* The parameters of authenticatorClientPIN */
struct pin_req {
	struct fido2_slice ka, param, new_enc, hash_enc, rp_id;
	uint32_t proto, sub, perms;
	bool has_proto, has_sub, has_perms;
};

static uint8_t parse(struct pin_req *q, const uint8_t *req, size_t len)
{
	struct fido2_top t;
	uint32_t key;
	bool ok;
	uint8_t st = fido2_top_begin(&t, req, len);

	if (st)
		return st;
	memset(q, 0, sizeof(*q));
	while ((key = fido2_top_next(&t)) != 0) {
		struct fido2_cbor_rd *r = &t.rd;

		switch (key) {
		case 0x01:
			ok = q->has_proto = fido2_cbor_uint(r, &q->proto);
			break;
		case 0x02:
			ok = q->has_sub = fido2_cbor_uint(r, &q->sub);
			break;
		case 0x03:
			ok = fido2_raw_item(r, FIDO2_CBOR_MAP, &q->ka);
			break;
		case 0x04:
			ok = fido2_cbor_bytes(r, &q->param.p, &q->param.len);
			break;
		case 0x05:
			ok = fido2_cbor_bytes(r, &q->new_enc.p, &q->new_enc.len);
			break;
		case 0x06:
			ok = fido2_cbor_bytes(r, &q->hash_enc.p, &q->hash_enc.len);
			break;
		case 0x09:
			ok = q->has_perms = fido2_cbor_uint(r, &q->perms);
			break;
		case 0x0a:
			ok = fido2_cbor_text(r, &q->rp_id.p, &q->rp_id.len);
			break;
		default:
			ok = fido2_cbor_skip(r);
			break;
		}
		if (!ok)
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	}
	return t.bad ? CTAP2_ERR_INVALID_CBOR : CTAP2_OK;
}

/*
 * Decrypts newPinEnc, checks the PIN against the policy and stores what
 * CTAP2 wants stored of it.
 */
static uint8_t store_new_pin(const struct pin_req *q, const uint8_t *shared)
{
	uint8_t padded[PADDED_PIN_LEN];
	uint8_t hash[br_sha256_SIZE];
	br_sha256_context sc;
	size_t len = PADDED_PIN_LEN, points = 0;
	uint8_t st;

	if (fido2_pp_decrypt(q->proto, shared, q->new_enc.p, q->new_enc.len,
			padded, sizeof(padded)) != PADDED_PIN_LEN)
		return CTAP1_ERR_INVALID_PARAMETER;
	while (len && padded[len - 1] == 0)
		len--;
	/* Code points, not bytes: UTF-8 continuation bytes do not count */
	for (size_t i = 0; i < len; i++)
		points += (padded[i] & 0xc0) != 0x80;
	if (len == PADDED_PIN_LEN || points < FIDO2_PIN_MIN_LEN) {
		st = CTAP2_ERR_PIN_POLICY_VIOLATION;
	} else {
		br_sha256_init(&sc);
		br_sha256_update(&sc, padded, len);
		br_sha256_out(&sc, hash);
		st = pin_set(&pin_cfg, hash, PIN_HASH_LEN) == PIN_OK ?
				CTAP2_OK : CTAP1_ERR_OTHER;
		wipe(&sc, sizeof(sc));
		wipe(hash, sizeof(hash));
	}
	wipe(padded, sizeof(padded));
	return st;
}

/*
 * Compares pinHashEnc with the PIN. The try is taken off the counter in
 * the store before anything is compared.
 */
static uint8_t check_pin(const struct pin_req *q, const uint8_t *shared)
{
	uint8_t hash[PIN_HASH_LEN];
	int res;

	if (fido2_pp_decrypt(q->proto, shared, q->hash_enc.p, q->hash_enc.len,
			hash, sizeof(hash)) != PIN_HASH_LEN)
		return CTAP1_ERR_INVALID_PARAMETER;
	res = pin_verify(&pin_cfg, hash, sizeof(hash));
	wipe(hash, sizeof(hash));
	if (res == PIN_OK) {
		pst.mismatches = 0;
		return CTAP2_OK;
	}
	if (res == PIN_ERR_BLOCKED)
		return CTAP2_ERR_PIN_BLOCKED;
	if (res != PIN_ERR_WRONG)
		return CTAP1_ERR_OTHER;
	/* The next attempt needs a new key agreement */
	ka_new();
	if (pst.mismatches < MISMATCH_MAX)
		pst.mismatches++;
	if (pin_tries(&pin_cfg) <= 0)
		return CTAP2_ERR_PIN_BLOCKED;
	if (pst.mismatches >= MISMATCH_MAX)
		return CTAP2_ERR_PIN_AUTH_BLOCKED;
	return CTAP2_ERR_PIN_INVALID;
}

/* What stands in the way of a PIN check before it is tried */
static uint8_t pin_usable(void)
{
	int tries = pin_tries(&pin_cfg);

	if (tries == PIN_ERR_NOT_SET)
		return CTAP2_ERR_PIN_NOT_SET;
	if (tries < 0)
		return CTAP1_ERR_OTHER;
	if (tries == 0)
		return CTAP2_ERR_PIN_BLOCKED;
	if (pst.mismatches >= MISMATCH_MAX)
		return CTAP2_ERR_PIN_AUTH_BLOCKED;
	return CTAP2_OK;
}

static uint8_t get_retries(struct fido2_cbor_wr *w)
{
	int tries = pin_tries(&pin_cfg);

	if (tries == PIN_ERR_NOT_SET)
		tries = FIDO2_PIN_RETRIES;
	if (tries < 0)
		return CTAP1_ERR_OTHER;
	fido2_cbor_put_map(w, 2);
	fido2_cbor_put_uint(w, 0x03); /* pinRetries */
	fido2_cbor_put_uint(w, (uint32_t)tries);
	fido2_cbor_put_uint(w, 0x04); /* powerCycleState */
	fido2_cbor_put_bool(w, pst.mismatches >= MISMATCH_MAX);
	return CTAP2_OK;
}

static uint8_t get_key_agreement(struct fido2_cbor_wr *w)
{
	br_ec_private_key sk = { BR_EC_secp256r1, pst.ka, sizeof(pst.ka) };
	uint8_t pub[65];

	if (!ka_get() || br_ec_compute_pub(&br_ec_p256_m31, NULL, pub, &sk) !=
			sizeof(pub))
		return CTAP1_ERR_OTHER;
	wipe_stack();
	fido2_cbor_put_map(w, 1);
	fido2_cbor_put_uint(w, 0x01);
	/* -25: ECDH-ES + HKDF-256, as the specification has it */
	fido2_put_cose_key(w, -25, pub);
	return CTAP2_OK;
}

static uint8_t set_pin(const struct pin_req *q, const uint8_t *shared)
{
	if (fido2_pin_is_set())
		return CTAP2_ERR_PIN_AUTH_INVALID;
	if (!fido2_pp_verify(q->proto, shared, q->new_enc.p, q->new_enc.len,
			NULL, 0, &q->param))
		return CTAP2_ERR_PIN_AUTH_INVALID;
	return store_new_pin(q, shared);
}

static uint8_t change_pin(const struct pin_req *q, const uint8_t *shared)
{
	uint8_t st;

	if (!fido2_pp_verify(q->proto, shared, q->new_enc.p, q->new_enc.len,
			q->hash_enc.p, q->hash_enc.len, &q->param))
		return CTAP2_ERR_PIN_AUTH_INVALID;
	st = check_pin(q, shared);
	if (st)
		return st;
	st = store_new_pin(q, shared);
	if (st == CTAP2_OK)
		token_drop();
	return st;
}

static uint8_t get_token(const struct pin_req *q, const uint8_t *shared,
		uint8_t perms, struct fido2_cbor_wr *w)
{
	uint8_t enc[TOKEN_LEN + AES_BLOCK];
	uint8_t st = check_pin(q, shared);
	int len;

	if (st)
		return st;
	token_drop();
	rng_bytes(pst.token, sizeof(pst.token));
	pst.proto = (uint8_t)q->proto;
	pst.perms = perms;
	pst.issued = millis();
	if (q->rp_id.p) {
		br_sha256_context sc;

		br_sha256_init(&sc);
		br_sha256_update(&sc, q->rp_id.p, q->rp_id.len);
		br_sha256_out(&sc, pst.rp_hash);
		pst.rp_bound = true;
	}
	len = fido2_pp_encrypt(q->proto, shared, pst.token, sizeof(pst.token),
			enc);
	fido2_cbor_put_map(w, 1);
	fido2_cbor_put_uint(w, 0x02); /* pinUvAuthToken */
	fido2_cbor_put_bytes(w, enc, (size_t)len);
	return CTAP2_OK;
}

uint8_t fido2_client_pin(const uint8_t *req, size_t len,
		struct fido2_cbor_wr *w)
{
	struct pin_req q;
	uint8_t shared[FIDO2_SHARED_MAX];
	uint8_t st = parse(&q, req, len);

	if (st)
		return st;
	if (!q.has_sub)
		return CTAP2_ERR_MISSING_PARAMETER;

	switch (q.sub) {
	case SUB_GET_RETRIES:
		return get_retries(w);
	case SUB_GET_KEY_AGREEMENT:
	case SUB_SET_PIN:
	case SUB_CHANGE_PIN:
	case SUB_GET_PIN_TOKEN:
	case SUB_GET_TOKEN_PERMISSIONS:
		break;
	default:
		return CTAP2_ERR_INVALID_SUBCOMMAND;
	}
	if (!q.has_proto)
		return CTAP2_ERR_MISSING_PARAMETER;
	if (!proto_ok(q.proto))
		return CTAP1_ERR_INVALID_PARAMETER;
	if (q.sub == SUB_GET_KEY_AGREEMENT)
		return get_key_agreement(w);

	/* What each of the others needs, before anything is computed */
	if (!q.ka.p)
		return CTAP2_ERR_MISSING_PARAMETER;
	if (q.sub == SUB_SET_PIN || q.sub == SUB_CHANGE_PIN) {
		if (!q.new_enc.p || !q.param.p)
			return CTAP2_ERR_MISSING_PARAMETER;
	}
	if (q.sub != SUB_SET_PIN) {
		if (!q.hash_enc.p)
			return CTAP2_ERR_MISSING_PARAMETER;
	}
	if (q.sub == SUB_GET_PIN_TOKEN) {
		if (q.has_perms || q.rp_id.p)
			return CTAP1_ERR_INVALID_PARAMETER;
		q.perms = FIDO2_PERM_MC | FIDO2_PERM_GA;
	}
	if (q.sub == SUB_GET_TOKEN_PERMISSIONS) {
		if (!q.has_perms)
			return CTAP2_ERR_MISSING_PARAMETER;
		if (q.perms == 0)
			return CTAP1_ERR_INVALID_PARAMETER;
		/* Bio enrolment, large blobs, authenticator configuration */
		if (q.perms & (FIDO2_PERM_BE | FIDO2_PERM_LBW | FIDO2_PERM_ACFG))
			return CTAP2_ERR_UNAUTHORIZED_PERMISSION;
		q.perms &= FIDO2_PERM_MC | FIDO2_PERM_GA | FIDO2_PERM_CM;
	}
	if (q.sub != SUB_SET_PIN) {
		st = pin_usable();
		if (st)
			return st;
	}

	st = fido2_pp_shared(q.proto, &q.ka, shared);
	if (st == CTAP2_OK) {
		if (q.sub == SUB_SET_PIN)
			st = set_pin(&q, shared);
		else if (q.sub == SUB_CHANGE_PIN)
			st = change_pin(&q, shared);
		else
			st = get_token(&q, shared, (uint8_t)q.perms, w);
	}
	wipe(shared, sizeof(shared));
	return st;
}
