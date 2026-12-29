/* OpenPGP card applet: the keys and what is computed with them. */
#include <string.h>

#include "bearssl.h"

#include "core/crypto_rng.h"
#include "core/rng.h"
#include "core/store.h"
#include "core/ui.h"
#include "core/wipe.h"
#include "transport/ccid.h"

#include "openpgp_priv.h"

/*
 * Key records. The first byte is the algorithm.
 *
 * RSA 2048: e (4) | n (256) | p | q | dp | dq | iq (128 each), big-endian,
 * padded with zeros at the front.
 * EC: private key (32, big-endian) | public key (65 for P-256: 04 | X | Y,
 * 32 for X25519: the u coordinate as in RFC 7748).
 */
#define RSA_BITS 2048
#define RSA_LEN 256
#define RSA_HALF 128
#define RSA_E_LEN 4
#define RSA_OFF_E 1
#define RSA_OFF_N (RSA_OFF_E + RSA_E_LEN)
#define RSA_OFF_P (RSA_OFF_N + RSA_LEN)
#define RSA_OFF_Q (RSA_OFF_P + RSA_HALF)
#define RSA_OFF_DP (RSA_OFF_Q + RSA_HALF)
#define RSA_OFF_DQ (RSA_OFF_DP + RSA_HALF)
#define RSA_OFF_IQ (RSA_OFF_DQ + RSA_HALF)
#define RSA_REC_LEN (RSA_OFF_IQ + RSA_HALF)

#define EC_LEN 32
#define EC_OFF_D 1
#define EC_OFF_PUB (EC_OFF_D + EC_LEN)
#define P256_PUB_LEN 65
#define X25519_PUB_LEN 32
#define EC_REC_MAX (EC_OFF_PUB + P256_PUB_LEN)

#if OPENPGP_SCRATCH < 3 * RSA_LEN || \
	OPENPGP_SCRATCH < BR_RSA_KBUF_PRIV_SIZE(RSA_BITS) + \
		BR_RSA_KBUF_PUB_SIZE(RSA_BITS)
#error "OPENPGP_SCRATCH is too small"
#endif

/* The public exponent of generated keys */
#define RSA_PUBEXP 65537

/*
 * A private key operation cannot be interrupted and is estimated at up
 * to 2.5 s on the chip, which nobody has measured. The host is asked for
 * this many block waiting times (11.4 s each) right before it.
 */
#define RSA_OP_WTX 2

/*
 * Overwrites the stack below the caller. wipe_stack() of the core covers
 * 4K; RSA key generation with the random number generator below it goes
 * deeper (tools/openpgp/stackdepth.py: just under 5K). A fixed frame, not
 * wipe_stack_bytes(), so that the compiler can report its size.
 */
#define STACK_WIPE_BYTES 5120

static __attribute__((noinline)) void stack_wipe(void)
{
	volatile uint8_t area[STACK_WIPE_BYTES];

	for (size_t i = 0; i < sizeof(area); i++)
		area[i] = 0;
}

/* Copies len bytes to the end of a field of size bytes, zeros before. */
static void put_padded(uint8_t *field, size_t size, const uint8_t *src,
		size_t len)
{
	memset(field, 0, size - len);
	memcpy(field + size - len, src, len);
}

static void skip_zeros(const uint8_t **p, uint16_t *len)
{
	while (*len && **p == 0) {
		(*p)++;
		(*len)--;
	}
}

bool openpgp_key_present(int slot, uint8_t alg)
{
	uint8_t rec[EC_REC_MAX];
	int n = store_read(OPENPGP_REC_KEY(slot), rec, sizeof(rec));
	bool yes;

	/* An RSA record does not fit: it is not read to find that out */
	if (alg == OPENPGP_ALG_RSA2048)
		yes = n == STORE_ERR_SIZE;
	else
		yes = n > EC_OFF_PUB && rec[0] == alg;
	wipe(rec, sizeof(rec));
	return yes;
}

int openpgp_key_delete(int slot)
{
	return store_delete(OPENPGP_REC_KEY(slot));
}

/* RSA */

static void rsa_keys(uint8_t *rec, br_rsa_private_key *sk,
		br_rsa_public_key *pk)
{
	sk->n_bitlen = RSA_BITS;
	sk->p = rec + RSA_OFF_P;
	sk->plen = RSA_HALF;
	sk->q = rec + RSA_OFF_Q;
	sk->qlen = RSA_HALF;
	sk->dp = rec + RSA_OFF_DP;
	sk->dplen = RSA_HALF;
	sk->dq = rec + RSA_OFF_DQ;
	sk->dqlen = RSA_HALF;
	sk->iq = rec + RSA_OFF_IQ;
	sk->iqlen = RSA_HALF;
	pk->n = rec + RSA_OFF_N;
	pk->nlen = RSA_LEN;
	pk->e = rec + RSA_OFF_E;
	pk->elen = RSA_E_LEN;
}

static uint16_t rsa_load(int slot, uint8_t rec[RSA_REC_LEN],
		br_rsa_private_key *sk, br_rsa_public_key *pk)
{
	int n = store_read(OPENPGP_REC_KEY(slot), rec, RSA_REC_LEN);

	if (n == STORE_ERR_NOT_FOUND)
		return OPENPGP_SW_REF_NOT_FOUND;
	if (n != RSA_REC_LEN || rec[0] != OPENPGP_ALG_RSA2048)
		return OPENPGP_SW_MEMORY;
	rsa_keys(rec, sk, pk);
	return SW_OK;
}

static uint16_t rsa_store(int slot, uint8_t rec[RSA_REC_LEN])
{
	rec[0] = OPENPGP_ALG_RSA2048;
	if (store_write(OPENPGP_REC_KEY(slot), rec, RSA_REC_LEN) != 0)
		return OPENPGP_SW_MEMORY;
	return SW_OK;
}

/*
 * The random numbers of the key generation. BearSSL asks for some before
 * every candidate and every primality test, which is often enough to keep
 * the host and the display informed from here.
 */
static void keygen_rng_init(const br_prng_class **ctx, const void *params,
		const void *seed, size_t seed_len)
{
}

static void keygen_rng_generate(const br_prng_class **ctx, void *out,
		size_t len)
{
	ccid_keepalive();
	rng_bytes(out, len);
}

static void keygen_rng_update(const br_prng_class **ctx, const void *seed,
		size_t seed_len)
{
}

static const br_prng_class keygen_rng_vtable = {
	sizeof(const br_prng_class *),
	keygen_rng_init,
	keygen_rng_generate,
	keygen_rng_update,
};

static uint16_t rsa_generate(int slot, uint8_t *out)
{
	const br_prng_class *rng = &keygen_rng_vtable;
	uint8_t rec[RSA_REC_LEN];
	uint8_t *kpriv = out;
	uint8_t *kpub = out + BR_RSA_KBUF_PRIV_SIZE(RSA_BITS);
	br_rsa_private_key sk;
	br_rsa_public_key pk;
	uint16_t sw = OPENPGP_SW_MEMORY;

	ui_show("KEYGEN");
	if (!br_rsa_i31_keygen(&rng, &sk, kpriv, &pk, kpub, RSA_BITS,
			RSA_PUBEXP))
		goto out;
	if (pk.nlen != RSA_LEN || pk.elen > RSA_E_LEN ||
			sk.plen > RSA_HALF || sk.qlen > RSA_HALF ||
			sk.dplen > RSA_HALF || sk.dqlen > RSA_HALF ||
			sk.iqlen > RSA_HALF)
		goto out;
	put_padded(rec + RSA_OFF_E, RSA_E_LEN, pk.e, pk.elen);
	memcpy(rec + RSA_OFF_N, pk.n, RSA_LEN);
	put_padded(rec + RSA_OFF_P, RSA_HALF, sk.p, sk.plen);
	put_padded(rec + RSA_OFF_Q, RSA_HALF, sk.q, sk.qlen);
	put_padded(rec + RSA_OFF_DP, RSA_HALF, sk.dp, sk.dplen);
	put_padded(rec + RSA_OFF_DQ, RSA_HALF, sk.dq, sk.dqlen);
	put_padded(rec + RSA_OFF_IQ, RSA_HALF, sk.iq, sk.iqlen);
	sw = rsa_store(slot, rec);
out:
	wipe(rec, sizeof(rec));
	wipe(out, OPENPGP_SCRATCH);
	stack_wipe();
	ui_idle();
	return sw;
}

/* One component of an imported key into its field; false if too long. */
static bool rsa_field(uint8_t *field, size_t size, const uint8_t *val,
		uint16_t len)
{
	skip_zeros(&val, &len);
	if (len == 0 || len > size)
		return false;
	put_padded(field, size, val, len);
	return true;
}

/*
 * A private key template: the tags and lengths in 7F48, the values one
 * after the other in 5F48. Calls take() for every component.
 */
static bool template_walk(const uint8_t *tmpl, uint16_t len,
		bool (*take)(void *ctx, uint8_t tag, const uint8_t *val,
			uint16_t len), void *ctx)
{
	const uint8_t *p = tmpl, *end = tmpl + len;
	const uint8_t *hdr, *hdr_end, *val, *val_end, *v;
	uint16_t tag, l;

	if (!openpgp_tlv(&p, end, &tag, &l, &v) || tag != 0x7f48)
		return false;
	hdr = v;
	hdr_end = v + l;
	if (!openpgp_tlv(&p, end, &tag, &l, &v) || tag != 0x5f48 || p != end)
		return false;
	val = v;
	val_end = v + l;

	while (hdr < hdr_end) {
		uint8_t t = *hdr++;

		if (hdr == hdr_end)
			return false;
		l = *hdr++;
		if (l == 0x81) {
			if (hdr_end - hdr < 1)
				return false;
			l = *hdr++;
		} else if (l == 0x82) {
			if (hdr_end - hdr < 2)
				return false;
			l = (hdr[0] << 8) | hdr[1];
			hdr += 2;
		} else if (l >= 0x80) {
			return false;
		}
		if (l > val_end - val)
			return false;
		if (!take(ctx, t, val, l))
			return false;
		val += l;
	}
	return val == val_end;
}

struct rsa_import {
	uint8_t *rec;
	uint8_t seen;
};

static bool rsa_take(void *ctx, uint8_t tag, const uint8_t *val, uint16_t len)
{
	struct rsa_import *imp = ctx;
	uint8_t *rec = imp->rec;
	bool ok;

	switch (tag) {
	case 0x91:
		ok = rsa_field(rec + RSA_OFF_E, RSA_E_LEN, val, len);
		break;
	case 0x92:
		ok = rsa_field(rec + RSA_OFF_P, RSA_HALF, val, len);
		break;
	case 0x93:
		ok = rsa_field(rec + RSA_OFF_Q, RSA_HALF, val, len);
		break;
	case 0x94:
		ok = rsa_field(rec + RSA_OFF_IQ, RSA_HALF, val, len);
		break;
	case 0x95:
		ok = rsa_field(rec + RSA_OFF_DP, RSA_HALF, val, len);
		break;
	case 0x96:
		ok = rsa_field(rec + RSA_OFF_DQ, RSA_HALF, val, len);
		break;
	case 0x97:
		/* The modulus is computed here, not taken from the host */
		return true;
	default:
		return false;
	}
	if (imp->seen & (1 << (tag - 0x91)))
		return false;
	imp->seen |= 1 << (tag - 0x91);
	return ok;
}

/*
 * The key has to come with its CRT values (import format 2 or 3 of the
 * algorithm attributes): BearSSL offers no way to compute them.
 */
static uint16_t rsa_import(int slot, const uint8_t *tmpl, uint16_t len)
{
	uint8_t rec[RSA_REC_LEN];
	struct rsa_import imp = { rec, 0 };
	br_rsa_private_key sk;
	br_rsa_public_key pk;
	uint16_t sw = SW_WRONG_DATA;

	if (!template_walk(tmpl, len, rsa_take, &imp) || imp.seen != 0x3f)
		goto out;
	/* Two odd primes of 1024 bits, an odd exponent above 1 */
	if (!(rec[RSA_OFF_P] & 0x80) || !(rec[RSA_OFF_Q] & 0x80) ||
			!(rec[RSA_OFF_P + RSA_HALF - 1] & 1) ||
			!(rec[RSA_OFF_Q + RSA_HALF - 1] & 1) ||
			!(rec[RSA_OFF_E + RSA_E_LEN - 1] & 1))
		goto out;
	if (rec[RSA_OFF_E] == 0 && rec[RSA_OFF_E + 1] == 0 &&
			rec[RSA_OFF_E + 2] == 0 && rec[RSA_OFF_E + 3] == 1)
		goto out;
	rsa_keys(rec, &sk, &pk);
	if (br_rsa_i31_compute_modulus(rec + RSA_OFF_N, &sk) != RSA_LEN ||
			!(rec[RSA_OFF_N] & 0x80))
		goto out;
	sw = rsa_store(slot, rec);
out:
	wipe(rec, sizeof(rec));
	stack_wipe();
	return sw;
}

static uint16_t rsa_public(int slot, uint8_t *out, uint16_t *out_len)
{
	static const uint8_t head[] = {
		0x7f, 0x49, 0x82, 0x01, 0x00, /* length patched below */
		0x81, 0x82, RSA_LEN >> 8, RSA_LEN & 0xff,
	};
	uint8_t rec[RSA_REC_LEN];
	br_rsa_private_key sk;
	br_rsa_public_key pk;
	const uint8_t *e;
	uint16_t elen = RSA_E_LEN, n;
	uint16_t sw = rsa_load(slot, rec, &sk, &pk);

	if (sw == SW_OK) {
		e = rec + RSA_OFF_E;
		skip_zeros(&e, &elen);
		memcpy(out, head, sizeof(head));
		n = sizeof(head);
		memcpy(out + n, rec + RSA_OFF_N, RSA_LEN);
		n += RSA_LEN;
		out[n++] = 0x82;
		out[n++] = elen;
		memcpy(out + n, e, elen);
		n += elen;
		out[3] = (n - 5) >> 8;
		out[4] = (n - 5) & 0xff;
		*out_len = n;
	}
	wipe(rec, sizeof(rec));
	return sw;
}

/*
 * The signature is checked with the public key before it leaves: a wrong
 * result (a damaged record, a disturbed computation, CRT values that do
 * not belong to the key) would give away a factor of the modulus.
 */
static uint16_t rsa_sign(int slot, const uint8_t *in, uint16_t len,
		uint8_t *out, uint16_t *out_len)
{
	uint8_t rec[RSA_REC_LEN];
	uint8_t *em = out + RSA_LEN, *check = out + 2 * RSA_LEN;
	br_rsa_private_key sk;
	br_rsa_public_key pk;
	uint32_t ok;
	uint16_t sw;

	sw = openpgp_key_sign_check(OPENPGP_ALG_RSA2048, len);
	if (sw != SW_OK)
		return sw;
	sw = rsa_load(slot, rec, &sk, &pk);
	if (sw != SW_OK)
		goto out;

	/* 00 01 FF .. FF 00 and the data */
	em[0] = 0x00;
	em[1] = 0x01;
	memset(em + 2, 0xff, RSA_LEN - 3 - len);
	em[RSA_LEN - 1 - len] = 0x00;
	memcpy(em + RSA_LEN - len, in, len);

	memcpy(out, em, RSA_LEN);
	ccid_extend(RSA_OP_WTX);
	ok = br_rsa_i31_private(out, &sk);
	memcpy(check, out, RSA_LEN);
	ok &= br_rsa_i31_public(check, RSA_LEN, &pk);
	ok &= (uint32_t)equal_ct(check, em, RSA_LEN);
	if (ok) {
		*out_len = RSA_LEN;
	} else {
		wipe(out, RSA_LEN);
		sw = SW_UNKNOWN;
	}
out:
	wipe(rec, sizeof(rec));
	wipe(out + RSA_LEN, 2 * RSA_LEN);
	stack_wipe();
	return sw;
}

/*
 * Removes the padding 00 02 PS 00 of a decrypted block of RSA_LEN bytes
 * (PS: at least 8 bytes, none of them zero) and moves the message to the
 * front. Looks at every byte whatever the content. Returns the length of
 * the message or -1.
 */
static int rsa_unpad(uint8_t *em)
{
	uint32_t bad, found = 0, pos = 0;

	bad = em[0] | (em[1] ^ 0x02);
	for (uint32_t i = 2; i < RSA_LEN; i++) {
		/* All ones if this byte is zero */
		uint32_t zero = -(((uint32_t)em[i] - 1) >> 31);
		uint32_t first = zero & ~found;

		pos |= i & first;
		found |= zero;
	}
	/* No zero at all (pos is still 0), or fewer than 8 bytes before it */
	bad |= (pos - 10) >> 31;
	if (bad)
		return -1;
	memmove(em, em + pos + 1, RSA_LEN - pos - 1);
	return RSA_LEN - pos - 1;
}

static uint16_t rsa_decipher(const uint8_t *in, uint16_t len, uint8_t *out,
		uint16_t *out_len)
{
	uint8_t rec[RSA_REC_LEN];
	br_rsa_private_key sk;
	br_rsa_public_key pk;
	uint16_t sw;
	int n;

	sw = openpgp_key_decipher_check(OPENPGP_ALG_RSA2048, in, len);
	if (sw != SW_OK)
		return sw;
	sw = rsa_load(OPENPGP_KEY_DEC, rec, &sk, &pk);
	if (sw != SW_OK)
		goto out;

	memcpy(out, in + 1, RSA_LEN);
	ccid_extend(RSA_OP_WTX);
	if (!br_rsa_i31_private(out, &sk)) {
		sw = SW_WRONG_DATA;
		goto out;
	}
	n = rsa_unpad(out);
	if (n < 0) {
		sw = SW_WRONG_DATA;
		goto out;
	}
	wipe(out + n, RSA_LEN - n);
	*out_len = n;
out:
	if (sw != SW_OK)
		wipe(out, RSA_LEN);
	wipe(rec, sizeof(rec));
	stack_wipe();
	return sw;
}

/* Elliptic curves */

static const br_ec_impl *ec_impl(uint8_t alg)
{
	return alg == OPENPGP_ALG_X25519 ? &br_ec_c25519_m31 : &br_ec_p256_m31;
}

static int ec_curve(uint8_t alg)
{
	return alg == OPENPGP_ALG_X25519 ? BR_EC_curve25519 : BR_EC_secp256r1;
}

static uint16_t ec_pub_len(uint8_t alg)
{
	return alg == OPENPGP_ALG_X25519 ? X25519_PUB_LEN : P256_PUB_LEN;
}

static uint16_t ec_load(int slot, uint8_t alg, uint8_t rec[EC_REC_MAX],
		br_ec_private_key *sk)
{
	int n = store_read(OPENPGP_REC_KEY(slot), rec, EC_REC_MAX);

	if (n == STORE_ERR_NOT_FOUND)
		return OPENPGP_SW_REF_NOT_FOUND;
	if (n != EC_OFF_PUB + ec_pub_len(alg) || rec[0] != alg)
		return OPENPGP_SW_MEMORY;
	sk->curve = ec_curve(alg);
	sk->x = rec + EC_OFF_D;
	sk->xlen = EC_LEN;
	return SW_OK;
}

/* Is 0 < d < order? In constant time. */
static bool p256_scalar_valid(const uint8_t d[EC_LEN])
{
	size_t nlen;
	const uint8_t *order = br_ec_p256_m31.order(BR_EC_secp256r1, &nlen);
	unsigned borrow = 0;
	uint8_t any = 0;

	if (nlen != EC_LEN)
		return false;
	for (int i = EC_LEN - 1; i >= 0; i--) {
		borrow = ((unsigned)d[i] - order[i] - borrow) >> 31;
		any |= d[i];
	}
	return borrow & (any != 0);
}

/* Completes the record in rec, which holds the private key, and stores it */
static uint16_t ec_store(int slot, uint8_t alg, uint8_t rec[EC_REC_MAX])
{
	br_ec_private_key sk;
	uint16_t sw = SW_WRONG_DATA;

	rec[0] = alg;
	sk.curve = ec_curve(alg);
	sk.x = rec + EC_OFF_D;
	sk.xlen = EC_LEN;
	if (alg == OPENPGP_ALG_P256 && !p256_scalar_valid(rec + EC_OFF_D))
		goto out;
	if (br_ec_compute_pub(ec_impl(alg), NULL, rec + EC_OFF_PUB, &sk) !=
			ec_pub_len(alg))
		goto out;
	if (store_write(OPENPGP_REC_KEY(slot), rec,
			EC_OFF_PUB + ec_pub_len(alg)) != 0)
		sw = OPENPGP_SW_MEMORY;
	else
		sw = SW_OK;
out:
	wipe(rec, EC_REC_MAX);
	stack_wipe();
	return sw;
}

static uint16_t ec_generate(int slot, uint8_t alg)
{
	uint8_t rec[EC_REC_MAX];

	if (br_ec_keygen(crypto_rng(), ec_impl(alg), NULL, rec + EC_OFF_D,
			ec_curve(alg)) != EC_LEN) {
		wipe(rec, sizeof(rec));
		return SW_UNKNOWN;
	}
	return ec_store(slot, alg, rec);
}

struct ec_import {
	uint8_t *rec;
	bool seen;
};

static bool ec_take(void *ctx, uint8_t tag, const uint8_t *val, uint16_t len)
{
	struct ec_import *imp = ctx;

	if (tag == 0x99)
		return true; /* the public key is computed here */
	if (tag != 0x92 || imp->seen)
		return false;
	imp->seen = true;
	skip_zeros(&val, &len);
	if (len == 0 || len > EC_LEN)
		return false;
	put_padded(imp->rec + EC_OFF_D, EC_LEN, val, len);
	return true;
}

static uint16_t ec_import(int slot, uint8_t alg, const uint8_t *tmpl,
		uint16_t len)
{
	uint8_t rec[EC_REC_MAX];
	struct ec_import imp = { rec, false };

	if (!template_walk(tmpl, len, ec_take, &imp) || !imp.seen) {
		wipe(rec, sizeof(rec));
		return SW_WRONG_DATA;
	}
	return ec_store(slot, alg, rec);
}

static uint16_t ec_public(int slot, uint8_t alg, uint8_t *out,
		uint16_t *out_len)
{
	uint8_t rec[EC_REC_MAX];
	br_ec_private_key sk;
	uint16_t n = ec_pub_len(alg);
	uint16_t sw = ec_load(slot, alg, rec, &sk);

	if (sw == SW_OK) {
		out[0] = 0x7f;
		out[1] = 0x49;
		out[2] = n + 2;
		out[3] = 0x86;
		out[4] = n;
		memcpy(out + 5, rec + EC_OFF_PUB, n);
		*out_len = n + 5;
	}
	wipe(rec, sizeof(rec));
	return sw;
}

/*
 * The hash function for a hash of this length. ECDSA needs it for the
 * length and for the nonce only.
 */
static const br_hash_class *ecdsa_hash(uint16_t len)
{
	switch (len) {
	case 20:
		return &br_sha1_vtable;
	case 28:
		return &br_sha224_vtable;
	case 32:
		return &br_sha256_vtable;
	case 48:
		return &br_sha384_vtable;
	case 64:
		return &br_sha512_vtable;
	default:
		return NULL;
	}
}

static uint16_t ecdsa_sign(int slot, const uint8_t *in, uint16_t len,
		uint8_t *out, uint16_t *out_len)
{
	uint8_t rec[EC_REC_MAX];
	br_ec_private_key sk;
	const br_hash_class *hf;
	uint16_t sw;

	hf = ecdsa_hash(len);
	if (!hf)
		return SW_WRONG_LENGTH;
	sw = ec_load(slot, OPENPGP_ALG_P256, rec, &sk);
	if (sw == SW_OK) {
		if (br_ecdsa_i31_sign_raw(&br_ec_p256_m31, hf, in, &sk, out) ==
				2 * EC_LEN)
			*out_len = 2 * EC_LEN;
		else
			sw = SW_UNKNOWN;
	}
	wipe(rec, sizeof(rec));
	stack_wipe();
	return sw;
}

/* in: A6 { 7F49 { 86 public key } } */
static uint16_t ecdh(uint8_t alg, const uint8_t *in, uint16_t len,
		uint8_t *out, uint16_t *out_len)
{
	const uint8_t *p = in, *end = in + len, *val;
	uint8_t rec[EC_REC_MAX];
	br_ec_private_key sk;
	uint16_t tag, l, sw;
	uint8_t any = 0;

	if (!openpgp_tlv(&p, end, &tag, &l, &val) || tag != 0xa6 || p != end)
		return SW_WRONG_DATA;
	p = val;
	end = val + l;
	if (!openpgp_tlv(&p, end, &tag, &l, &val) || tag != 0x7f49 || p != end)
		return SW_WRONG_DATA;
	p = val;
	end = val + l;
	if (!openpgp_tlv(&p, end, &tag, &l, &val) || tag != 0x86 || p != end)
		return SW_WRONG_DATA;
	if (l != ec_pub_len(alg))
		return SW_WRONG_DATA;

	sw = ec_load(OPENPGP_KEY_DEC, alg, rec, &sk);
	if (sw != SW_OK)
		goto out;
	memcpy(out, val, l);
	/* Fails for a point that is not on the curve */
	if (!ec_impl(alg)->mul(out, l, sk.x, sk.xlen, sk.curve)) {
		sw = SW_WRONG_DATA;
		goto out;
	}
	if (alg == OPENPGP_ALG_P256)
		memmove(out, out + 1, EC_LEN); /* X of 04 | X | Y */
	for (int i = 0; i < EC_LEN; i++)
		any |= out[i];
	if (!any) {
		/* X25519 with a point of small order */
		sw = SW_WRONG_DATA;
		goto out;
	}
	wipe(out + EC_LEN, P256_PUB_LEN - EC_LEN);
	*out_len = EC_LEN;
out:
	if (sw != SW_OK)
		wipe(out, P256_PUB_LEN);
	wipe(rec, sizeof(rec));
	stack_wipe();
	return sw;
}

/* By algorithm */

uint16_t openpgp_key_generate(int slot, uint8_t alg, uint8_t *out)
{
	if (alg == OPENPGP_ALG_RSA2048)
		return rsa_generate(slot, out);
	return ec_generate(slot, alg);
}

uint16_t openpgp_key_import(int slot, uint8_t alg, const uint8_t *tmpl,
		uint16_t len, uint8_t *out)
{
	if (alg == OPENPGP_ALG_RSA2048)
		return rsa_import(slot, tmpl, len);
	return ec_import(slot, alg, tmpl, len);
}

uint16_t openpgp_key_public(int slot, uint8_t alg, uint8_t *out,
		uint16_t *out_len)
{
	if (alg == OPENPGP_ALG_RSA2048)
		return rsa_public(slot, out, out_len);
	return ec_public(slot, alg, out, out_len);
}

uint16_t openpgp_key_sign_check(uint8_t alg, uint16_t len)
{
	if (alg == OPENPGP_ALG_RSA2048)
		return len && len <= OPENPGP_RSA_SIGN_MAX ?
			SW_OK : SW_WRONG_LENGTH;
	if (alg == OPENPGP_ALG_P256)
		return ecdsa_hash(len) ? SW_OK : SW_WRONG_LENGTH;
	return SW_CONDITIONS_NOT_SATISFIED;
}

uint16_t openpgp_key_decipher_check(uint8_t alg, const uint8_t *in,
		uint16_t len)
{
	if (len == 0)
		return SW_WRONG_LENGTH;
	if (alg != OPENPGP_ALG_RSA2048)
		return SW_OK; /* the template is looked at later */
	/* Padding indicator 00, then the cryptogram */
	if (len != 1 + RSA_LEN)
		return SW_WRONG_LENGTH;
	if (in[0] != 0x00)
		return SW_WRONG_DATA;
	return SW_OK;
}

uint16_t openpgp_key_sign(int slot, uint8_t alg, const uint8_t *in,
		uint16_t len, uint8_t *out, uint16_t *out_len)
{
	if (alg == OPENPGP_ALG_RSA2048)
		return rsa_sign(slot, in, len, out, out_len);
	if (alg == OPENPGP_ALG_P256)
		return ecdsa_sign(slot, in, len, out, out_len);
	return SW_CONDITIONS_NOT_SATISFIED;
}

uint16_t openpgp_key_decipher(uint8_t alg, const uint8_t *in, uint16_t len,
		uint8_t *out, uint16_t *out_len)
{
	if (alg == OPENPGP_ALG_RSA2048)
		return rsa_decipher(in, len, out, out_len);
	return ecdh(alg, in, len, out, out_len);
}
