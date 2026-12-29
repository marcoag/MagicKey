/*
 * PIV key slots: generation, import and the private key operations of
 * GENERAL AUTHENTICATE. A key is one store record:
 *
 *   algorithm | PIN policy | touch policy | origin | key
 *   P-256:    private key (32) | public point (65)
 *   RSA 2048: p | q | dp | dq | qinv (128 each) | n (256) | e (4)
 *
 * The record is read to the stack for one operation and wiped afterwards.
 */
#include <string.h>

#include "bearssl.h"

#include "core/crypto_rng.h"
#include "core/rng.h"
#include "core/ui.h"
#include "core/wipe.h"
#include "piv_internal.h"

#define OFF_ALG 0
#define OFF_PIN_POLICY 1
#define OFF_TOUCH_POLICY 2
#define OFF_ORIGIN 3
#define OFF_KEY 4

#define EC_PRIV 32
#define EC_PUB 65
#define OFF_EC_PRIV OFF_KEY
#define OFF_EC_PUB (OFF_EC_PRIV + EC_PRIV)
#define EC_REC (OFF_EC_PUB + EC_PUB)

#define RSA_BITS 2048
#define RSA_LEN 256 /* modulus */
#define RSA_HALF 128 /* each of the five private parts */
#define RSA_ELEN 4
#define OFF_RSA_PRIV OFF_KEY
#define OFF_RSA_N (OFF_RSA_PRIV + 5 * RSA_HALF)
#define OFF_RSA_E (OFF_RSA_N + RSA_LEN)
#define RSA_REC (OFF_RSA_E + RSA_ELEN)

#define KEY_REC_MAX RSA_REC

/*
 * How old the last sign of life to the host may be when a step starts
 * that cannot be interrupted, see piv_keepalive_before(): a private key
 * operation (two exponentiations), one exponentiation of the key
 * generation.
 */
#define RSA_OP_FRESH_MS 100
#define RSA_GEN_FRESH_MS 900

static const uint8_t retired_first = 0x82;

/* The order of the P-256 group */
static const uint8_t p256_order[EC_PRIV] = {
	0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
	0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
};

/* The slot index of a key reference, or -1 */
int piv_key_index(uint8_t ref)
{
	switch (ref) {
	case 0x9a:
		return 0;
	case 0x9c:
		return 1;
	case 0x9d:
		return 2;
	case 0x9e:
		return 3;
	default:
		break;
	}
	if (ref >= retired_first && ref < retired_first + PIV_RETIRED_SLOTS)
		return 4 + (ref - retired_first);
	return -1;
}

static uint16_t key_id(int idx)
{
	return PIV_ID(PIV_REC_KEY + idx);
}

void piv_key_delete_all(void)
{
	for (int i = 0; i < PIV_KEY_SLOTS; i++)
		(void)store_delete(key_id(i));
}

/* Reads the record of a slot; rec is wiped unless SW_OK is returned */
static uint16_t key_load(int idx, uint8_t rec[KEY_REC_MAX])
{
	int n = store_read(key_id(idx), rec, KEY_REC_MAX);

	if (n == STORE_ERR_NOT_FOUND)
		return SW_REF_NOT_FOUND;
	if ((n == EC_REC && rec[OFF_ALG] == PIV_ALG_P256)
			|| (n == RSA_REC && rec[OFF_ALG] == PIV_ALG_RSA2048))
		return SW_OK;
	wipe(rec, KEY_REC_MAX);
	return SW_MEMORY_FAILURE;
}

static uint16_t key_save(int idx, const uint8_t *rec)
{
	size_t len = rec[OFF_ALG] == PIV_ALG_P256 ? EC_REC : RSA_REC;
	int r = store_write(key_id(idx), rec, len);

	if (r == STORE_ERR_FULL)
		return SW_FILE_FULL;
	return r ? SW_MEMORY_FAILURE : SW_OK;
}

static bool policies_valid(uint8_t pin_policy, uint8_t touch_policy)
{
	return pin_policy <= PIV_PIN_ALWAYS && touch_policy <= PIV_TOUCH_CACHED;
}

static uint8_t pin_policy_of(const uint8_t *rec, int idx)
{
	if (rec[OFF_PIN_POLICY] != PIV_PIN_DEFAULT)
		return rec[OFF_PIN_POLICY];
	if (idx == 1) /* 9C: digital signature */
		return PIV_PIN_ALWAYS;
	if (idx == 3) /* 9E: card authentication */
		return PIV_PIN_NEVER;
	return PIV_PIN_ONCE;
}

static uint8_t touch_policy_of(const uint8_t *rec)
{
	if (PIV_TOUCH_ENFORCE)
		return PIV_TOUCH_ALWAYS;
	if (rec[OFF_TOUCH_POLICY] != PIV_TOUCH_UNSET)
		return rec[OFF_TOUCH_POLICY];
	return PIV_TOUCH_DEFAULT;
}

/* Copies a big-endian number into a field of flen bytes, right-aligned */
static bool put_number(uint8_t *field, size_t flen, const uint8_t *val,
		size_t vlen)
{
	while (vlen > 0 && *val == 0) {
		val++;
		vlen--;
	}
	if (vlen > flen)
		return false;
	memset(field, 0, flen - vlen);
	memcpy(field + flen - vlen, val, vlen);
	return true;
}

/* The public key as in the template 7F49; returns the length */
static size_t put_pubkey(const uint8_t *rec, uint8_t *out)
{
	size_t n = 0;

	if (rec[OFF_ALG] == PIV_ALG_P256) {
		n += piv_tlv_head(out + n, 0x86, EC_PUB);
		memcpy(out + n, rec + OFF_EC_PUB, EC_PUB);
		n += EC_PUB;
	} else {
		const uint8_t *e = rec + OFF_RSA_E;
		size_t elen = RSA_ELEN;

		n += piv_tlv_head(out + n, 0x81, RSA_LEN);
		memcpy(out + n, rec + OFF_RSA_N, RSA_LEN);
		n += RSA_LEN;
		while (elen > 1 && *e == 0) {
			e++;
			elen--;
		}
		n += piv_tlv_head(out + n, 0x82, elen);
		memcpy(out + n, e, elen);
		n += elen;
	}
	return n;
}

static void rsa_private_key(uint8_t *rec, br_rsa_private_key *sk)
{
	uint8_t *p = rec + OFF_RSA_PRIV;

	sk->n_bitlen = RSA_BITS;
	sk->p = p;
	sk->plen = RSA_HALF;
	sk->q = p + RSA_HALF;
	sk->qlen = RSA_HALF;
	sk->dp = p + 2 * RSA_HALF;
	sk->dplen = RSA_HALF;
	sk->dq = p + 3 * RSA_HALF;
	sk->dqlen = RSA_HALF;
	sk->iq = p + 4 * RSA_HALF;
	sk->iqlen = RSA_HALF;
}

/*
 * The random source of the RSA key generation. The generator asks for
 * random numbers before every long step (a candidate, a round of the
 * primality test), which is where the host gets its time extension and
 * the display its mark.
 */
static void gen_rng_init(const br_prng_class **ctx, const void *params,
		const void *seed, size_t seed_len)
{
}

static void gen_rng_generate(const br_prng_class **ctx, void *out, size_t len)
{
	piv_keepalive_before(RSA_GEN_FRESH_MS);
	piv_keepalive();
	rng_bytes(out, len);
}

static void gen_rng_update(const br_prng_class **ctx, const void *seed,
		size_t seed_len)
{
}

static const br_prng_class gen_rng_vtable = {
	.context_size = sizeof(const br_prng_class *),
	.init = gen_rng_init,
	.generate = gen_rng_generate,
	.update = gen_rng_update,
};

static const br_prng_class *const gen_rng = &gen_rng_vtable;

static bool generate_rsa(uint8_t *rec)
{
	uint8_t kpriv[BR_RSA_KBUF_PRIV_SIZE(RSA_BITS)];
	uint8_t kpub[BR_RSA_KBUF_PUB_SIZE(RSA_BITS)];
	br_rsa_private_key sk;
	br_rsa_public_key pk;
	uint8_t *p = rec + OFF_RSA_PRIV;
	bool ok;

	ui_show("RSA GEN");
	ok = br_rsa_i31_keygen((const br_prng_class **)&gen_rng, &sk, kpriv,
			&pk, kpub, RSA_BITS, 65537) == 1;
	ui_idle();
	ok = ok && sk.n_bitlen == RSA_BITS
		&& put_number(p, RSA_HALF, sk.p, sk.plen)
		&& put_number(p + RSA_HALF, RSA_HALF, sk.q, sk.qlen)
		&& put_number(p + 2 * RSA_HALF, RSA_HALF, sk.dp, sk.dplen)
		&& put_number(p + 3 * RSA_HALF, RSA_HALF, sk.dq, sk.dqlen)
		&& put_number(p + 4 * RSA_HALF, RSA_HALF, sk.iq, sk.iqlen)
		&& put_number(rec + OFF_RSA_N, RSA_LEN, pk.n, pk.nlen)
		&& put_number(rec + OFF_RSA_E, RSA_ELEN, pk.e, pk.elen);
	wipe(kpriv, sizeof(kpriv));
	wipe(&sk, sizeof(sk));
	return ok;
}

static bool ec_public(uint8_t *rec)
{
	br_ec_private_key sk = {
		.curve = BR_EC_secp256r1,
		.x = rec + OFF_EC_PRIV,
		.xlen = EC_PRIV,
	};

	return br_ec_compute_pub(&br_ec_p256_m31, NULL, rec + OFF_EC_PUB,
			&sk) == EC_PUB;
}

static bool generate_ec(uint8_t *rec)
{
	uint8_t kbuf[BR_EC_KBUF_PRIV_MAX_SIZE];
	br_ec_private_key sk;
	bool ok;

	ok = br_ec_keygen(crypto_rng(), &br_ec_p256_m31, &sk, kbuf,
			BR_EC_secp256r1) == EC_PRIV;
	ok = ok && put_number(rec + OFF_EC_PRIV, EC_PRIV, sk.x, sk.xlen)
		&& ec_public(rec);
	wipe(kbuf, sizeof(kbuf));
	return ok;
}

/* Makes a key in the slot and returns its public key (template 7F49) */
uint16_t piv_key_generate(int idx, uint8_t alg, uint8_t pin_policy,
		uint8_t touch_policy, uint8_t *resp, uint16_t *resp_len)
{
	uint8_t rec[KEY_REC_MAX];
	uint16_t sw;
	size_t n, head;
	bool ok;

	if (alg != PIV_ALG_P256 && alg != PIV_ALG_RSA2048)
		return SW_WRONG_DATA;
	if (!policies_valid(pin_policy, touch_policy))
		return SW_WRONG_DATA;

	rec[OFF_ALG] = alg;
	rec[OFF_PIN_POLICY] = pin_policy;
	rec[OFF_TOUCH_POLICY] = touch_policy;
	rec[OFF_ORIGIN] = PIV_ORIGIN_GENERATED;
	ok = alg == PIV_ALG_P256 ? generate_ec(rec) : generate_rsa(rec);
	sw = ok ? key_save(idx, rec) : SW_UNKNOWN;
	if (sw == SW_OK) {
		/* 7F49, a length of up to three bytes, the key */
		n = put_pubkey(rec, resp + 5);
		resp[0] = 0x7f;
		head = 1 + piv_tlv_head(resp + 1, 0x49, n);
		memmove(resp + head, resp + 5, n);
		*resp_len = head + n;
	}
	wipe(rec, sizeof(rec));
	piv_wipe_stack();
	return sw;
}

/* True if 0 < d < order, in time that does not depend on d */
static bool ec_scalar_valid(const uint8_t d[EC_PRIV])
{
	unsigned borrow = 0, any = 0;

	for (int i = EC_PRIV - 1; i >= 0; i--) {
		borrow = ((unsigned)d[i] - p256_order[i] - borrow) >> 8 & 1;
		any |= d[i];
	}
	return borrow && any;
}

/*
 * Checks an imported RSA key as a whole: what the private operation does
 * to a number must be undone by the public one with e = 65537.
 */
static bool rsa_consistent(uint8_t *rec)
{
	static const uint8_t f4[] = { 0x01, 0x00, 0x01 };
	br_rsa_private_key sk;
	br_rsa_public_key pk = {
		.n = rec + OFF_RSA_N,
		.nlen = RSA_LEN,
		.e = (uint8_t *)f4,
		.elen = sizeof(f4),
	};
	uint8_t x[RSA_LEN];
	bool ok;

	/* Below the modulus, whose top bit is set */
	for (size_t i = 0; i < sizeof(x); i++)
		x[i] = (uint8_t)(i * 7 + 1) & 0x7f;
	rsa_private_key(rec, &sk);
	piv_keepalive_before(RSA_OP_FRESH_MS);
	ok = br_rsa_i31_private(x, &sk) == 1;
	piv_keepalive();
	ok = ok && br_rsa_i31_public(x, sizeof(x), &pk) == 1;
	for (size_t i = 0; ok && i < sizeof(x); i++)
		ok = x[i] == ((uint8_t)(i * 7 + 1) & 0x7f);
	wipe(x, sizeof(x));
	return ok;
}

/*
 * Import of a private key (extension). data holds the parts of the key
 * (RSA: tags 01 to 05 for p, q, dp, dq, qinv; P-256: tag 06) and
 * optionally the policies (AA: PIN, AB: touch).
 */
uint16_t piv_key_import(int idx, uint8_t alg, const uint8_t *data, size_t len)
{
	uint8_t rec[KEY_REC_MAX];
	uint16_t sw = SW_WRONG_DATA;
	unsigned seen = 0, need;
	size_t pos = 0;

	if (alg != PIV_ALG_P256 && alg != PIV_ALG_RSA2048)
		return SW_WRONG_DATA;
	need = alg == PIV_ALG_P256 ? 1u << 6 : 0x3e;

	memset(rec, 0, OFF_KEY);
	rec[OFF_ALG] = alg;
	rec[OFF_ORIGIN] = PIV_ORIGIN_IMPORTED;
	while (pos < len) {
		const uint8_t *val;
		uint8_t tag;
		size_t vlen;
		unsigned bit;
		bool ok;

		if (!piv_tlv_next(data, len, &pos, &tag, &val, &vlen))
			goto out;
		if (tag >= 0x01 && tag <= 0x06) {
			bit = 1u << tag;
		} else if (tag == 0xaa || tag == 0xab) {
			bit = 1u << (tag - 0xaa + 8);
		} else {
			goto out;
		}
		if ((seen & bit) || vlen == 0)
			goto out;
		seen |= bit;

		if (tag == 0xaa) {
			ok = vlen == 1;
			rec[OFF_PIN_POLICY] = val[0];
		} else if (tag == 0xab) {
			ok = vlen == 1;
			rec[OFF_TOUCH_POLICY] = val[0];
		} else if (tag == 0x06) {
			ok = put_number(rec + OFF_EC_PRIV, EC_PRIV, val, vlen);
		} else {
			ok = put_number(rec + OFF_RSA_PRIV
					+ (tag - 1) * RSA_HALF, RSA_HALF,
					val, vlen);
		}
		if (!ok)
			goto out;
	}
	if ((seen & 0x7e) != need)
		goto out;
	if (!policies_valid(rec[OFF_PIN_POLICY], rec[OFF_TOUCH_POLICY]))
		goto out;

	if (alg == PIV_ALG_P256) {
		if (!ec_scalar_valid(rec + OFF_EC_PRIV) || !ec_public(rec))
			goto out;
	} else {
		br_rsa_private_key sk;

		rsa_private_key(rec, &sk);
		if (br_rsa_i31_compute_modulus(rec + OFF_RSA_N, &sk) != RSA_LEN
				|| !(rec[OFF_RSA_N] & 0x80))
			goto out;
		rec[OFF_RSA_E + 0] = 0x00;
		rec[OFF_RSA_E + 1] = 0x01;
		rec[OFF_RSA_E + 2] = 0x00;
		rec[OFF_RSA_E + 3] = 0x01;
		if (!rsa_consistent(rec))
			goto out;
	}
	sw = key_save(idx, rec);
out:
	wipe(rec, sizeof(rec));
	piv_wipe_stack();
	return sw;
}

static bool pin_allows(uint8_t policy)
{
	switch (policy) {
	case PIV_PIN_NEVER:
		return true;
	case PIV_PIN_ALWAYS:
		return piv_session.pin_ok && piv_session.pin_now;
	default:
		return piv_session.pin_ok;
	}
}

/*
 * A private key operation: challenge and empty response for a signature
 * or an RSA decryption, the point of the other side and empty response
 * for ECDH.
 */
uint16_t piv_key_auth(int idx, uint8_t ref, uint8_t alg,
		const struct piv_ga *ga, uint8_t *resp, uint16_t *resp_len)
{
	uint8_t rec[KEY_REC_MAX];
	const uint8_t *in;
	const char *verb;
	uint16_t sw;
	size_t in_len, n, head;
	bool ecdh;

	if (ga->has == ((1u << PIV_GA_RESPONSE) | (1u << PIV_GA_CHALLENGE))) {
		ecdh = false;
		in = ga->val[PIV_GA_CHALLENGE];
		in_len = ga->len[PIV_GA_CHALLENGE];
	} else if (ga->has == ((1u << PIV_GA_RESPONSE) | (1u << PIV_GA_EXP))) {
		ecdh = true;
		in = ga->val[PIV_GA_EXP];
		in_len = ga->len[PIV_GA_EXP];
	} else {
		return SW_WRONG_DATA;
	}
	if (ga->len[PIV_GA_RESPONSE] != 0)
		return SW_WRONG_DATA;

	sw = key_load(idx, rec);
	if (sw != SW_OK)
		return sw;
	sw = SW_WRONG_P1P2;
	if (rec[OFF_ALG] != alg)
		goto out;

	sw = SW_WRONG_DATA;
	if (alg == PIV_ALG_RSA2048) {
		if (ecdh || in_len != RSA_LEN)
			goto out;
		verb = idx == 2 ? "DECRYPT" : idx < 4 ? "SIGN" : "RSA";
	} else if (ecdh) {
		if (in_len != EC_PUB || in[0] != 0x04)
			goto out;
		verb = "ECDH";
	} else {
		if (in_len == 0 || in_len > EC_PRIV)
			goto out;
		verb = "SIGN";
	}

	sw = SW_SECURITY_STATUS;
	if (!pin_allows(pin_policy_of(rec, idx)))
		goto out;
	if (!piv_touch(verb, ref, touch_policy_of(rec)))
		goto out;

	sw = SW_WRONG_DATA;
	if (alg == PIV_ALG_RSA2048) {
		br_rsa_private_key sk;

		/* 7C 82 01 04 82 82 01 00, then the result */
		memcpy(resp + 8, in, RSA_LEN);
		rsa_private_key(rec, &sk);
		piv_keepalive_before(RSA_OP_FRESH_MS);
		if (br_rsa_i31_private(resp + 8, &sk) != 1) {
			wipe(resp + 8, RSA_LEN);
			goto out;
		}
		n = RSA_LEN;
		head = piv_tlv_head(resp, 0x7c, n + 4);
		head += piv_tlv_head(resp + head, 0x82, n);
	} else if (ecdh) {
		uint8_t point[EC_PUB];

		memcpy(point, in, EC_PUB);
		if (br_ec_p256_m31.mul(point, EC_PUB, rec + OFF_EC_PRIV,
				EC_PRIV, BR_EC_secp256r1) != 1) {
			wipe(point, sizeof(point));
			goto out;
		}
		n = 32;
		head = piv_tlv_head(resp, 0x7c, n + 2);
		head += piv_tlv_head(resp + head, 0x82, n);
		memcpy(resp + head, point + 1, n);
		wipe(point, sizeof(point));
	} else {
		br_ec_private_key sk = {
			.curve = BR_EC_secp256r1,
			.x = rec + OFF_EC_PRIV,
			.xlen = EC_PRIV,
		};
		uint8_t hash[EC_PRIV];
		uint8_t sig[72];

		/* A shorter hash is the same number with leading zeros */
		memset(hash, 0, sizeof(hash));
		memcpy(hash + sizeof(hash) - in_len, in, in_len);
		n = br_ecdsa_i31_sign_asn1(&br_ec_p256_m31, &br_sha256_vtable,
				hash, &sk, sig);
		if (n == 0 || n > sizeof(sig))
			goto out;
		head = piv_tlv_head(resp, 0x7c, n + 2);
		head += piv_tlv_head(resp + head, 0x82, n);
		memcpy(resp + head, sig, n);
	}
	*resp_len = head + n;
	sw = SW_OK;
out:
	wipe(rec, sizeof(rec));
	piv_wipe_stack();
	return sw;
}

/* Metadata of a key slot (extension): algorithm, policies, origin, key */
uint16_t piv_key_metadata(int idx, uint8_t ref, uint8_t *resp,
		uint16_t *resp_len)
{
	uint8_t rec[KEY_REC_MAX];
	uint16_t sw = key_load(idx, rec);
	size_t n = 0, klen, start;

	if (sw != SW_OK)
		return sw;
	resp[n++] = 0x01;
	resp[n++] = 1;
	resp[n++] = rec[OFF_ALG];
	resp[n++] = 0x02;
	resp[n++] = 2;
	resp[n++] = pin_policy_of(rec, idx);
	resp[n++] = touch_policy_of(rec);
	resp[n++] = 0x03;
	resp[n++] = 1;
	resp[n++] = rec[OFF_ORIGIN];
	/* Tag 04 with a length of up to three bytes, then the key */
	start = n;
	klen = put_pubkey(rec, resp + start + 4);
	n += piv_tlv_head(resp + n, 0x04, klen);
	memmove(resp + n, resp + start + 4, klen);
	wipe(rec, sizeof(rec));
	*resp_len = n + klen;
	return SW_OK;
}
