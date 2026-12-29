#ifndef FIDO2_UTIL_H
#define FIDO2_UTIL_H

/*
 * The platform side of CTAP2 for the tests of the FIDO2 feature: requests,
 * the reading of responses, and PIN protocols 1 and 2, written against
 * BearSSL without the code under test (other AES implementation, HKDF
 * spelled out), so that a mistake there does not cancel out.
 */

#include <stdlib.h>

#include "bearssl.h"

#include "apps/fido2/fido2_cbor.h"
#include "apps/fido2/fido2_priv.h"
#include "core/app.h"
#include "core/time.h"
#include "transport/ctaphid.h"
#include "test.h"

#define UNUSED __attribute__((unused))

static uint8_t req[CTAPHID_MAX_MESSAGE], resp[CTAPHID_MAX_MESSAGE];
static uint16_t resp_len;
static struct fido2_cbor_wr rq;

/* The same clientDataHash everywhere */
static const uint8_t cdh[32] = {
	0x68, 0x71, 0x34, 0x96, 0x82, 0x22, 0xec, 0x17,
	0x20, 0x2e, 0x42, 0x50, 0x5f, 0x8e, 0xd2, 0xb1,
	0x6a, 0xe2, 0x2f, 0x16, 0xbb, 0x05, 0xb8, 0x8c,
	0x25, 0xdb, 0x9e, 0x60, 0x26, 0x45, 0xf1, 0x41,
};

/* Sends a request to the feature and returns the status. */
UNUSED static uint8_t call(const uint8_t *r, size_t len)
{
	memset(resp, 0xee, sizeof(resp));
	resp_len = ctap2_handle_cbor(r, (uint16_t)len, resp, sizeof(resp));
	CHECK(resp_len >= 1);
	if (resp[0] != 0)
		CHECK_EQ(resp_len, 1);
	return resp[0];
}

/* Starts the request in req[] and, later, sends it. */
UNUSED static void rq_begin(uint8_t cmd)
{
	req[0] = cmd;
	fido2_cbor_wr_init(&rq, req + 1, sizeof(req) - 1);
}

UNUSED static uint8_t rq_send(void)
{
	CHECK(!rq.overflow);
	return call(req, (size_t)(rq.p - req));
}

/* Start of every test: transport and feature as after power-up */
UNUSED static void setup(void)
{
	ctaphid_init();
	fido2_init();
}

/* A power cycle of the feature; the store stays. */
UNUSED static void power_cycle(void)
{
	fido2_init();
}

/* Finds a key of the response map; r then stands at its value. */
UNUSED static bool resp_find(uint32_t key, struct fido2_cbor_rd *r)
{
	uint32_t n, k;

	fido2_cbor_rd_init(r, resp + 1, (size_t)resp_len - 1);
	if (!fido2_cbor_map(r, &n))
		return false;
	while (n--) {
		if (!fido2_cbor_uint(r, &k))
			return false;
		if (k == key)
			return true;
		if (!fido2_cbor_skip(r))
			return false;
	}
	return false;
}

/* Finds a text key in the map r stands at; r then stands at its value. */
UNUSED static bool map_find(struct fido2_cbor_rd *r, const char *key)
{
	uint32_t n;

	if (!fido2_cbor_map(r, &n))
		return false;
	while (n--) {
		if (fido2_cbor_text_is(r, key))
			return true;
		if (!fido2_cbor_skip(r) || !fido2_cbor_skip(r))
			return false;
	}
	return false;
}

UNUSED static void sha256(const void *p, size_t len, uint8_t out[32])
{
	br_sha256_context sc;

	br_sha256_init(&sc);
	br_sha256_update(&sc, p, len);
	br_sha256_out(&sc, out);
}

UNUSED static void hmac256(const uint8_t *key, size_t key_len, const void *m1,
		size_t l1, const void *m2, size_t l2, uint8_t out[32])
{
	br_hmac_key_context kc;
	br_hmac_context hc;

	br_hmac_key_init(&kc, &br_sha256_vtable, key, key_len);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, m1, l1);
	br_hmac_update(&hc, m2, l2);
	br_hmac_out(&hc, out);
}

/* Reads a COSE P-256 key into 0x04 | X | Y and returns its alg. */
UNUSED static int32_t read_cose(struct fido2_cbor_rd *r, uint8_t pub[65])
{
	uint32_t n;
	int32_t alg = 0, key, v;
	const uint8_t *p;
	uint16_t len;

	pub[0] = 0x04;
	CHECK(fido2_cbor_map(r, &n));
	CHECK_EQ(n, 5);
	for (uint32_t i = 0; i < 5; i++) {
		CHECK(fido2_cbor_int(r, &key));
		switch (key) {
		case 1:
			CHECK(fido2_cbor_int(r, &v));
			CHECK_EQ(v, 2);
			break;
		case 3:
			CHECK(fido2_cbor_int(r, &alg));
			break;
		case -1:
			CHECK(fido2_cbor_int(r, &v));
			CHECK_EQ(v, 1);
			break;
		case -2:
		case -3:
			CHECK(fido2_cbor_bytes(r, &p, &len));
			CHECK_EQ(len, 32);
			memcpy(pub + (key == -2 ? 1 : 33), p, 32);
			break;
		default:
			CHECK(0);
			return 0;
		}
	}
	return alg;
}

UNUSED static void put_cose(struct fido2_cbor_wr *w, const uint8_t pub[65])
{
	fido2_cbor_put_map(w, 5);
	fido2_cbor_put_int(w, 1);
	fido2_cbor_put_int(w, 2);
	fido2_cbor_put_int(w, 3);
	fido2_cbor_put_int(w, -25);
	fido2_cbor_put_int(w, -1);
	fido2_cbor_put_int(w, 1);
	fido2_cbor_put_int(w, -2);
	fido2_cbor_put_bytes(w, pub + 1, 32);
	fido2_cbor_put_int(w, -3);
	fido2_cbor_put_bytes(w, pub + 33, 32);
}

UNUSED static bool verify_der(const uint8_t pub[65], const uint8_t hash[32],
		const uint8_t *sig, size_t len)
{
	br_ec_public_key pk = { BR_EC_secp256r1, (unsigned char *)pub, 65 };

	return br_ecdsa_i31_vrfy_asn1(&br_ec_p256_m31, hash, 32, &pk, sig,
			len) == 1;
}

/* The platform's end of a PIN protocol */

struct plat {
	int proto;
	uint8_t priv[32];
	uint8_t pub[65];
	uint8_t shared[64]; /* protocol 1: 32 bytes; 2: HMAC key, AES key */
};

UNUSED static void hkdf_one(const uint8_t z[32], const char *info, uint8_t out[32])
{
	static const uint8_t zero[32];
	uint8_t prk[32], one = 1;

	hmac256(zero, 32, z, 32, NULL, 0, prk);
	hmac256(prk, 32, info, strlen(info), &one, 1, out);
}

/* Fetches the key of the badge and agrees on a shared secret. */
UNUSED static uint8_t plat_agree(struct plat *p, int proto)
{
	br_ec_private_key sk;
	br_ec_public_key pk;
	uint8_t kbuf[BR_EC_KBUF_PRIV_MAX_SIZE], kpub[BR_EC_KBUF_PUB_MAX_SIZE];
	uint8_t dev[65];
	struct fido2_cbor_rd r;
	br_hmac_drbg_context drbg;
	uint8_t seed[32];
	uint8_t st;

	p->proto = proto;
	for (size_t i = 0; i < sizeof(seed); i++)
		seed[i] = (uint8_t)rand();
	br_hmac_drbg_init(&drbg, &br_sha256_vtable, seed, sizeof(seed));
	CHECK(br_ec_keygen(&drbg.vtable, &br_ec_p256_m31, &sk, kbuf,
			BR_EC_secp256r1) == 32);
	memcpy(p->priv, sk.x, 32);
	CHECK(br_ec_compute_pub(&br_ec_p256_m31, &pk, kpub, &sk) == 65);
	memcpy(p->pub, kpub, 65);

	rq_begin(CTAP2_CLIENT_PIN);
	fido2_cbor_put_map(&rq, 2);
	fido2_cbor_put_uint(&rq, 1);
	fido2_cbor_put_uint(&rq, (uint32_t)proto);
	fido2_cbor_put_uint(&rq, 2);
	fido2_cbor_put_uint(&rq, 2);
	st = rq_send();
	if (st)
		return st;
	CHECK(resp_find(1, &r));
	CHECK_EQ(read_cose(&r, dev), -25);
	CHECK(br_ec_p256_m31.mul(dev, 65, p->priv, 32, BR_EC_secp256r1) == 1);
	if (proto == 1) {
		sha256(dev + 1, 32, p->shared);
	} else {
		hkdf_one(dev + 1, "CTAP2 HMAC key", p->shared);
		hkdf_one(dev + 1, "CTAP2 AES key", p->shared + 32);
	}
	return 0;
}

UNUSED static const uint8_t *plat_aes_key(const struct plat *p)
{
	return p->proto == 1 ? p->shared : p->shared + 32;
}

/* Returns the length of the ciphertext. */
UNUSED static size_t plat_encrypt(const struct plat *p, const uint8_t *in,
		size_t len, uint8_t *out)
{
	br_aes_big_cbcenc_keys ctx;
	uint8_t iv[16] = { 0 };
	size_t off = 0;

	if (p->proto == 2) {
		for (int i = 0; i < 16; i++)
			out[i] = iv[i] = (uint8_t)rand();
		off = 16;
	}
	memcpy(out + off, in, len);
	br_aes_big_cbcenc_init(&ctx, plat_aes_key(p), 32);
	br_aes_big_cbcenc_run(&ctx, iv, out + off, len);
	return len + off;
}

UNUSED static size_t plat_decrypt(const struct plat *p, const uint8_t *in,
		size_t len, uint8_t *out)
{
	br_aes_big_cbcdec_keys ctx;
	uint8_t iv[16] = { 0 };

	if (p->proto == 2) {
		memcpy(iv, in, 16);
		in += 16;
		len -= 16;
	}
	memcpy(out, in, len);
	br_aes_big_cbcdec_init(&ctx, plat_aes_key(p), 32);
	br_aes_big_cbcdec_run(&ctx, iv, out, len);
	return len;
}

/* authenticate() of the protocol; returns the length, 16 or 32. */
UNUSED static size_t plat_auth(int proto, const uint8_t *key, const void *m1,
		size_t l1, const void *m2, size_t l2, uint8_t out[32])
{
	hmac256(key, 32, m1, l1, m2, l2, out);
	return proto == 1 ? 16 : 32;
}

UNUSED static void pad_pin(const char *pin, uint8_t padded[64])
{
	memset(padded, 0, 64);
	memcpy(padded, pin, strlen(pin));
}

UNUSED static uint8_t plat_set_pin(int proto, const char *pin)
{
	struct plat p;
	uint8_t padded[64], enc[80], mac[32];
	size_t enc_len, mac_len;
	uint8_t st = plat_agree(&p, proto);

	if (st)
		return st;
	pad_pin(pin, padded);
	enc_len = plat_encrypt(&p, padded, 64, enc);
	mac_len = plat_auth(proto, p.shared, enc, enc_len, NULL, 0, mac);
	rq_begin(CTAP2_CLIENT_PIN);
	fido2_cbor_put_map(&rq, 5);
	fido2_cbor_put_uint(&rq, 1);
	fido2_cbor_put_uint(&rq, (uint32_t)proto);
	fido2_cbor_put_uint(&rq, 2);
	fido2_cbor_put_uint(&rq, 3);
	fido2_cbor_put_uint(&rq, 3);
	put_cose(&rq, p.pub);
	fido2_cbor_put_uint(&rq, 4);
	fido2_cbor_put_bytes(&rq, mac, mac_len);
	fido2_cbor_put_uint(&rq, 5);
	fido2_cbor_put_bytes(&rq, enc, enc_len);
	return rq_send();
}

UNUSED static void pin_hash_enc(const struct plat *p, const char *pin,
		uint8_t *out, size_t *len)
{
	uint8_t h[32];

	sha256(pin, strlen(pin), h);
	*len = plat_encrypt(p, h, 16, out);
}

UNUSED static uint8_t plat_change_pin(int proto, const char *old_pin,
		const char *new_pin)
{
	struct plat p;
	uint8_t padded[64], enc[80], henc[32], both[112], mac[32];
	size_t enc_len, henc_len, mac_len;
	uint8_t st = plat_agree(&p, proto);

	if (st)
		return st;
	pad_pin(new_pin, padded);
	enc_len = plat_encrypt(&p, padded, 64, enc);
	pin_hash_enc(&p, old_pin, henc, &henc_len);
	memcpy(both, enc, enc_len);
	memcpy(both + enc_len, henc, henc_len);
	mac_len = plat_auth(proto, p.shared, both, enc_len + henc_len, NULL, 0,
			mac);
	rq_begin(CTAP2_CLIENT_PIN);
	fido2_cbor_put_map(&rq, 6);
	fido2_cbor_put_uint(&rq, 1);
	fido2_cbor_put_uint(&rq, (uint32_t)proto);
	fido2_cbor_put_uint(&rq, 2);
	fido2_cbor_put_uint(&rq, 4);
	fido2_cbor_put_uint(&rq, 3);
	put_cose(&rq, p.pub);
	fido2_cbor_put_uint(&rq, 4);
	fido2_cbor_put_bytes(&rq, mac, mac_len);
	fido2_cbor_put_uint(&rq, 5);
	fido2_cbor_put_bytes(&rq, enc, enc_len);
	fido2_cbor_put_uint(&rq, 6);
	fido2_cbor_put_bytes(&rq, henc, henc_len);
	return rq_send();
}

/*
 * Gets a pinUvAuthToken. perms 0: the old getPinToken; otherwise
 * getPinUvAuthTokenUsingPinWithPermissions, with rp_id unless NULL.
 */
UNUSED static uint8_t plat_get_token(int proto, const char *pin, unsigned perms,
		const char *rp_id, uint8_t token[32])
{
	struct plat p;
	struct fido2_cbor_rd r;
	uint8_t henc[32], plain[48];
	const uint8_t *enc;
	uint16_t enc_len;
	size_t henc_len;
	uint8_t st = plat_agree(&p, proto);

	if (st)
		return st;
	pin_hash_enc(&p, pin, henc, &henc_len);
	rq_begin(CTAP2_CLIENT_PIN);
	fido2_cbor_put_map(&rq, 4 + (perms != 0) + (rp_id != NULL));
	fido2_cbor_put_uint(&rq, 1);
	fido2_cbor_put_uint(&rq, (uint32_t)proto);
	fido2_cbor_put_uint(&rq, 2);
	fido2_cbor_put_uint(&rq, perms ? 9 : 5);
	fido2_cbor_put_uint(&rq, 3);
	put_cose(&rq, p.pub);
	fido2_cbor_put_uint(&rq, 6);
	fido2_cbor_put_bytes(&rq, henc, henc_len);
	if (perms) {
		fido2_cbor_put_uint(&rq, 9);
		fido2_cbor_put_uint(&rq, perms);
	}
	if (rp_id) {
		fido2_cbor_put_uint(&rq, 10);
		fido2_cbor_put_str(&rq, rp_id);
	}
	st = rq_send();
	if (st)
		return st;
	CHECK(resp_find(2, &r));
	CHECK(fido2_cbor_bytes(&r, &enc, &enc_len));
	CHECK_EQ(enc_len, proto == 1 ? 32 : 48);
	CHECK_EQ(plat_decrypt(&p, enc, enc_len, plain), 32);
	memcpy(token, plain, 32);
	return 0;
}

UNUSED static int pin_retries(void)
{
	struct fido2_cbor_rd r;
	uint32_t n;

	rq_begin(CTAP2_CLIENT_PIN);
	fido2_cbor_put_map(&rq, 1);
	fido2_cbor_put_uint(&rq, 2);
	fido2_cbor_put_uint(&rq, 1);
	CHECK_EQ(rq_send(), 0);
	CHECK(resp_find(3, &r));
	CHECK(fido2_cbor_uint(&r, &n));
	return (int)n;
}

/* authenticatorMakeCredential */

struct mc {
	const char *rp;
	const uint8_t *uid;
	size_t uid_len;
	const char *name, *display;
	int rk, up, uv; /* 0: absent, 1: true, -1: false */
	int alg; /* 0: ES256 */
	unsigned cred_protect;
	bool hmac;
	const uint8_t *excl[3];
	size_t excl_len[3];
	const uint8_t *token; /* signs the request when set */
	int proto;
	const char *format; /* attestationFormatsPreference */
};

/* What a makeCredential or getAssertion returned */
struct result {
	uint8_t id[80];
	size_t id_len;
	uint8_t pub[65];
	uint8_t flags;
	uint32_t count;
	const uint8_t *ad; /* authenticator data, in resp[] */
	size_t ad_len;
	const uint8_t *ext; /* its extensions, or NULL */
	size_t ext_len;
	const uint8_t *sig;
	size_t sig_len;
	bool sig_ok;
	/* getAssertion only */
	bool has_user;
	uint8_t uid[64];
	size_t uid_len;
	char name[65], display[65];
	unsigned total;
};

UNUSED static void put_desc_list(struct fido2_cbor_wr *w, const uint8_t *const *ids,
		const size_t *lens, int max)
{
	int n = 0;

	while (n < max && ids[n])
		n++;
	fido2_cbor_put_array(w, (uint32_t)n);
	for (int i = 0; i < n; i++) {
		fido2_cbor_put_map(w, 2);
		fido2_cbor_put_str(w, "id");
		fido2_cbor_put_bytes(w, ids[i], lens[i]);
		fido2_cbor_put_str(w, "type");
		fido2_cbor_put_str(w, "public-key");
	}
}

UNUSED static void put_options(struct fido2_cbor_wr *w, int rk, int up, int uv)
{
	fido2_cbor_put_map(w, (uint32_t)((rk != 0) + (up != 0) + (uv != 0)));
	if (rk) {
		fido2_cbor_put_str(w, "rk");
		fido2_cbor_put_bool(w, rk > 0);
	}
	if (up) {
		fido2_cbor_put_str(w, "up");
		fido2_cbor_put_bool(w, up > 0);
	}
	if (uv) {
		fido2_cbor_put_str(w, "uv");
		fido2_cbor_put_bool(w, uv > 0);
	}
}

UNUSED static void put_token_auth(struct fido2_cbor_wr *w, uint32_t key_param,
		const uint8_t *token, int proto)
{
	uint8_t mac[32];
	size_t n = plat_auth(proto, token, cdh, 32, NULL, 0, mac);

	fido2_cbor_put_uint(w, key_param);
	fido2_cbor_put_bytes(w, mac, n);
	fido2_cbor_put_uint(w, key_param + 1);
	fido2_cbor_put_uint(w, (uint32_t)proto);
}

UNUSED static void build_mc(const struct mc *m)
{
	bool opts = m->rk || m->up || m->uv;
	bool ext = m->cred_protect || m->hmac;

	rq_begin(CTAP2_MAKE_CREDENTIAL);
	fido2_cbor_put_map(&rq, (uint32_t)(4 + (m->excl[0] != NULL) + ext + opts +
			(m->token ? 2 : 0) + (m->format != NULL)));
	fido2_cbor_put_uint(&rq, 1);
	fido2_cbor_put_bytes(&rq, cdh, 32);
	fido2_cbor_put_uint(&rq, 2);
	fido2_cbor_put_map(&rq, 2);
	fido2_cbor_put_str(&rq, "id");
	fido2_cbor_put_str(&rq, m->rp);
	fido2_cbor_put_str(&rq, "name");
	fido2_cbor_put_str(&rq, "Example");
	fido2_cbor_put_uint(&rq, 3);
	fido2_cbor_put_map(&rq, (uint32_t)(1 + (m->name != NULL) +
			(m->display != NULL)));
	fido2_cbor_put_str(&rq, "id");
	fido2_cbor_put_bytes(&rq, m->uid, m->uid_len);
	if (m->name) {
		fido2_cbor_put_str(&rq, "name");
		fido2_cbor_put_str(&rq, m->name);
	}
	if (m->display) {
		fido2_cbor_put_str(&rq, "displayName");
		fido2_cbor_put_str(&rq, m->display);
	}
	fido2_cbor_put_uint(&rq, 4);
	fido2_cbor_put_array(&rq, 1);
	fido2_cbor_put_map(&rq, 2);
	fido2_cbor_put_str(&rq, "alg");
	fido2_cbor_put_int(&rq, m->alg ? m->alg : -7);
	fido2_cbor_put_str(&rq, "type");
	fido2_cbor_put_str(&rq, "public-key");
	if (m->excl[0]) {
		fido2_cbor_put_uint(&rq, 5);
		put_desc_list(&rq, m->excl, m->excl_len, 3);
	}
	if (ext) {
		fido2_cbor_put_uint(&rq, 6);
		fido2_cbor_put_map(&rq, (uint32_t)((m->cred_protect != 0) + m->hmac));
		if (m->cred_protect) {
			fido2_cbor_put_str(&rq, "credProtect");
			fido2_cbor_put_uint(&rq, m->cred_protect);
		}
		if (m->hmac) {
			fido2_cbor_put_str(&rq, "hmac-secret");
			fido2_cbor_put_bool(&rq, true);
		}
	}
	if (opts) {
		fido2_cbor_put_uint(&rq, 7);
		put_options(&rq, m->rk, m->up, m->uv);
	}
	if (m->token)
		put_token_auth(&rq, 8, m->token, m->proto);
	if (m->format) {
		fido2_cbor_put_uint(&rq, 0x0b);
		fido2_cbor_put_array(&rq, 1);
		fido2_cbor_put_str(&rq, m->format);
	}
}

/* Takes the fixed start of authenticator data apart. */
UNUSED static void read_ad_head(struct result *res, const char *rp)
{
	uint8_t h[32];

	CHECK(res->ad_len >= 37);
	sha256(rp, strlen(rp), h);
	CHECK_MEM(res->ad, h, 32);
	res->flags = res->ad[32];
	res->count = (uint32_t)res->ad[33] << 24 | (uint32_t)res->ad[34] << 16 |
			(uint32_t)res->ad[35] << 8 | res->ad[36];
}

UNUSED static bool check_sig(const struct result *res, const uint8_t pub[65])
{
	br_sha256_context sc;
	uint8_t h[32];

	br_sha256_init(&sc);
	br_sha256_update(&sc, res->ad, res->ad_len);
	br_sha256_update(&sc, cdh, 32);
	br_sha256_out(&sc, h);
	return verify_der(pub, h, res->sig, res->sig_len);
}

/*
 * Sends the makeCredential and reads the answer, checking its form and,
 * for the format "packed", the self attestation.
 */
UNUSED static uint8_t do_mc(const struct mc *m, struct result *res)
{
	static const uint8_t aaguid[16] = {
		0x58, 0x5d, 0x2d, 0x03, 0x18, 0xea, 0x0e, 0x90,
		0xf1, 0x61, 0x9e, 0x61, 0x42, 0x82, 0x14, 0xcd,
	};
	struct fido2_cbor_rd r, a;
	const uint8_t *p;
	uint16_t len;
	uint32_t n;
	int32_t alg;
	bool packed;
	uint8_t st;

	build_mc(m);
	st = rq_send();
	memset(res, 0, sizeof(*res));
	if (st)
		return st;

	fido2_cbor_rd_init(&r, resp + 1, (size_t)resp_len - 1);
	CHECK(fido2_cbor_map(&r, &n));
	CHECK_EQ(n, 3);
	CHECK(resp_find(1, &r));
	packed = fido2_cbor_text_is(&r, "packed");
	CHECK(packed || fido2_cbor_text_is(&r, "none"));

	CHECK(resp_find(2, &r));
	CHECK(fido2_cbor_bytes(&r, &res->ad, &len));
	res->ad_len = len;
	read_ad_head(res, m->rp);
	CHECK(res->flags & 0x40);
	CHECK(res->ad_len >= 55);
	CHECK_MEM(res->ad + 37, aaguid, 16);
	res->id_len = (size_t)res->ad[53] << 8 | res->ad[54];
	CHECK(res->id_len <= sizeof(res->id) && 55 + res->id_len < res->ad_len);
	memcpy(res->id, res->ad + 55, res->id_len);
	fido2_cbor_rd_init(&a, res->ad + 55 + res->id_len,
			res->ad_len - 55 - res->id_len);
	CHECK_EQ(read_cose(&a, res->pub), -7);
	if (res->flags & 0x80) {
		res->ext = a.p;
		CHECK(fido2_cbor_skip(&a));
		res->ext_len = (size_t)(a.p - res->ext);
	}
	CHECK(a.p == a.end);

	CHECK(resp_find(3, &r));
	if (!packed) {
		CHECK(fido2_cbor_map(&r, &n));
		CHECK_EQ(n, 0);
		CHECK(r.p == r.end);
		return 0;
	}
	/* {"alg": -7, "sig": ...} and no certificate */
	CHECK(fido2_cbor_map(&r, &n));
	CHECK_EQ(n, 2);
	CHECK(fido2_cbor_text_is(&r, "alg"));
	CHECK(fido2_cbor_int(&r, &alg));
	CHECK_EQ(alg, -7);
	CHECK(fido2_cbor_text_is(&r, "sig"));
	CHECK(fido2_cbor_bytes(&r, &p, &len));
	CHECK(r.p == r.end);
	res->sig = p;
	res->sig_len = len;
	res->sig_ok = check_sig(res, res->pub);
	CHECK(res->sig_ok);
	return 0;
}

/* authenticatorGetAssertion */

struct ga {
	const char *rp;
	const uint8_t *allow[3];
	size_t allow_len[3];
	int rk, up, uv;
	const uint8_t *token;
	int proto;
	/* hmac-secret: the agreed key and one or two salts */
	const struct plat *hm;
	const uint8_t *salts;
	size_t salts_len;
	bool hm_bad_auth;
};

UNUSED static void build_ga(const struct ga *g)
{
	bool opts = g->rk || g->up || g->uv;

	rq_begin(CTAP2_GET_ASSERTION);
	fido2_cbor_put_map(&rq, (uint32_t)(2 + (g->allow[0] != NULL) +
			(g->hm != NULL) + opts + (g->token ? 2 : 0)));
	fido2_cbor_put_uint(&rq, 1);
	fido2_cbor_put_str(&rq, g->rp);
	fido2_cbor_put_uint(&rq, 2);
	fido2_cbor_put_bytes(&rq, cdh, 32);
	if (g->allow[0]) {
		fido2_cbor_put_uint(&rq, 3);
		put_desc_list(&rq, g->allow, g->allow_len, 3);
	}
	if (g->hm) {
		uint8_t enc[80], mac[32];
		size_t enc_len = plat_encrypt(g->hm, g->salts, g->salts_len, enc);
		size_t mac_len = plat_auth(g->hm->proto, g->hm->shared, enc,
				enc_len, NULL, 0, mac);

		if (g->hm_bad_auth)
			mac[3] ^= 0x10;
		fido2_cbor_put_uint(&rq, 4);
		fido2_cbor_put_map(&rq, 1);
		fido2_cbor_put_str(&rq, "hmac-secret");
		fido2_cbor_put_map(&rq, g->hm->proto == 1 ? 3 : 4);
		fido2_cbor_put_uint(&rq, 1);
		put_cose(&rq, g->hm->pub);
		fido2_cbor_put_uint(&rq, 2);
		fido2_cbor_put_bytes(&rq, enc, enc_len);
		fido2_cbor_put_uint(&rq, 3);
		fido2_cbor_put_bytes(&rq, mac, mac_len);
		if (g->hm->proto != 1) {
			fido2_cbor_put_uint(&rq, 4);
			fido2_cbor_put_uint(&rq, (uint32_t)g->hm->proto);
		}
	}
	if (opts) {
		fido2_cbor_put_uint(&rq, 5);
		put_options(&rq, g->rk, g->up, g->uv);
	}
	if (g->token)
		put_token_auth(&rq, 6, g->token, g->proto);
}

/* Reads the response of a getAssertion or getNextAssertion in resp[]. */
UNUSED static void read_assertion(const char *rp, struct result *res)
{
	struct fido2_cbor_rd r, u;
	const uint8_t *p;
	uint16_t len;
	uint32_t n;

	memset(res, 0, sizeof(*res));
	CHECK(resp_find(1, &r));
	u = r;
	CHECK(map_find(&u, "type"));
	CHECK(fido2_cbor_text_is(&u, "public-key"));
	CHECK(map_find(&r, "id"));
	CHECK(fido2_cbor_bytes(&r, &p, &len));
	CHECK(len <= sizeof(res->id));
	res->id_len = len;
	memcpy(res->id, p, len);

	CHECK(resp_find(2, &r));
	CHECK(fido2_cbor_bytes(&r, &res->ad, &len));
	res->ad_len = len;
	read_ad_head(res, rp);
	CHECK(!(res->flags & 0x40));
	if (res->flags & 0x80) {
		res->ext = res->ad + 37;
		res->ext_len = res->ad_len - 37;
	} else {
		CHECK_EQ(res->ad_len, 37);
	}

	CHECK(resp_find(3, &r));
	CHECK(fido2_cbor_bytes(&r, &res->sig, &len));
	res->sig_len = len;

	if (resp_find(4, &r)) {
		res->has_user = true;
		u = r;
		CHECK(map_find(&u, "id"));
		CHECK(fido2_cbor_bytes(&u, &p, &len));
		CHECK(len <= 64);
		res->uid_len = len;
		memcpy(res->uid, p, len);
		u = r;
		if (map_find(&u, "name")) {
			CHECK(fido2_cbor_text(&u, &p, &len));
			CHECK(len <= 64);
			memcpy(res->name, p, len);
		}
		u = r;
		if (map_find(&u, "displayName")) {
			CHECK(fido2_cbor_text(&u, &p, &len));
			CHECK(len <= 64);
			memcpy(res->display, p, len);
		}
	}
	if (resp_find(5, &r)) {
		CHECK(fido2_cbor_uint(&r, &n));
		res->total = n;
	}
}

UNUSED static uint8_t do_ga(const struct ga *g, struct result *res)
{
	uint8_t st;

	build_ga(g);
	st = rq_send();
	memset(res, 0, sizeof(*res));
	if (st == 0)
		read_assertion(g->rp, res);
	return st;
}

UNUSED static uint8_t do_gna(const char *rp, struct result *res)
{
	uint8_t cmd = CTAP2_GET_NEXT_ASSERTION;
	uint8_t st = call(&cmd, 1);

	memset(res, 0, sizeof(*res));
	if (st == 0)
		read_assertion(rp, res);
	return st;
}

/*
 * The decrypted output of hmac-secret in a result: 32 or 64 bytes.
 * Returns the length, 0 if there is none.
 */
UNUSED static size_t hmac_result(const struct result *res, const struct plat *p,
		uint8_t out[64])
{
	struct fido2_cbor_rd r;
	const uint8_t *enc;
	uint16_t len;

	if (!res->ext)
		return 0;
	fido2_cbor_rd_init(&r, res->ext, res->ext_len);
	if (!map_find(&r, "hmac-secret"))
		return 0;
	CHECK(fido2_cbor_bytes(&r, &enc, &len));
	CHECK(r.p == r.end);
	return plat_decrypt(p, enc, len, out);
}

#endif /* FIDO2_UTIL_H */
