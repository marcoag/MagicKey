/* BearSSL smoke tests: known answers for the primitives the features use. */
#include "bearssl.h"

#include "core/crypto_rng.h"
#include "test.h"

static void unhex(uint8_t *out, const char *hex)
{
	for (; hex[0] && hex[1]; hex += 2) {
		unsigned v;

		sscanf(hex, "%2x", &v);
		*out++ = (uint8_t)v;
	}
}

/* FIPS 180-2, "abc" */
TEST(sha256_known_answer)
{
	br_sha256_context ctx;
	uint8_t out[32], want[32];

	unhex(want, "ba7816bf8f01cfea414140de5dae2223"
		"b00361a396177a9cb410ff61f20015ad");
	br_sha256_init(&ctx);
	br_sha256_update(&ctx, "abc", 3);
	br_sha256_out(&ctx, out);
	CHECK_MEM(out, want, 32);
}

TEST(sha1_sha512_known_answer)
{
	br_sha1_context c1;
	br_sha512_context c5;
	uint8_t out[64], want[64];

	unhex(want, "a9993e364706816aba3e25717850c26c9cd0d89d");
	br_sha1_init(&c1);
	br_sha1_update(&c1, "abc", 3);
	br_sha1_out(&c1, out);
	CHECK_MEM(out, want, 20);

	unhex(want, "ddaf35a193617abacc417349ae204131"
		"12e6fa4e89a97ea20a9eeee64b55d39a"
		"2192992a274fc1a836ba3c23a3feebbd"
		"454d4423643ce80e2a9ac94fa54ca49f");
	br_sha512_init(&c5);
	br_sha512_update(&c5, "abc", 3);
	br_sha512_out(&c5, out);
	CHECK_MEM(out, want, 64);
}

/* RFC 4231, test case 2 */
TEST(hmac_sha256_known_answer)
{
	br_hmac_key_context kc;
	br_hmac_context ctx;
	uint8_t out[32], want[32];

	unhex(want, "5bdcc146bf60754e6a042426089575c7"
		"5a003f089d2739839dec58b964ec3843");
	br_hmac_key_init(&kc, &br_sha256_vtable, "Jefe", 4);
	br_hmac_init(&ctx, &kc, 0);
	br_hmac_update(&ctx, "what do ya want for nothing?", 28);
	CHECK_EQ(br_hmac_out(&ctx, out), 32);
	CHECK_MEM(out, want, 32);
}

/* FIPS 197, appendix C.1, through CBC with a zero IV */
TEST(aes128_known_answer)
{
	br_aes_ct_cbcenc_keys enc;
	br_aes_ct_cbcdec_keys dec;
	uint8_t key[16], iv[16], block[16], plain[16], want[16];

	unhex(key, "000102030405060708090a0b0c0d0e0f");
	unhex(plain, "00112233445566778899aabbccddeeff");
	unhex(want, "69c4e0d86a7b0430d8cdb78070b4c55a");

	memcpy(block, plain, 16);
	memset(iv, 0, 16);
	br_aes_ct_cbcenc_init(&enc, key, 16);
	br_aes_ct_cbcenc_run(&enc, iv, block, 16);
	CHECK_MEM(block, want, 16);

	memset(iv, 0, 16);
	br_aes_ct_cbcdec_init(&dec, key, 16);
	br_aes_ct_cbcdec_run(&dec, iv, block, 16);
	CHECK_MEM(block, plain, 16);
}

/*
 * RFC 6979, A.2.5: ECDSA on P-256 with SHA-256, message "sample". BearSSL
 * signs deterministically as in that RFC, so the signature is fixed.
 */
TEST(ecdsa_p256_known_answer)
{
	const br_ec_impl *ec = &br_ec_p256_m31;
	br_sha256_context ctx;
	br_ec_private_key sk;
	br_ec_public_key pk;
	uint8_t x[32], q[65], hash[32], sig[64], want[64];

	unhex(x, "c9afa9d845ba75166b5c215767b1d693"
		"4e50c3db36e89b127b8a622b120f6721");
	q[0] = 0x04;
	unhex(q + 1, "60fed4ba255a9d31c961eb74c6356d68"
		"c049b8923b61fa6ce669622e60f29fb6"
		"7903fe1008b8bc99a41ae9e95628bc64"
		"f2f1b20c2d7e9f5177a3c294d4462299");
	unhex(want, "efd48b2aacb6a8fd1140dd9cd45e81d6"
		"9d2c877b56aaf991c34d0ea84eaf3716"
		"f7cb1c942d657c41d436c7a1b6e29f65"
		"f3e900dbb9aff4064dc4ab2f843acda8");

	sk.curve = BR_EC_secp256r1;
	sk.x = x;
	sk.xlen = sizeof(x);
	pk.curve = BR_EC_secp256r1;
	pk.q = q;
	pk.qlen = sizeof(q);

	br_sha256_init(&ctx);
	br_sha256_update(&ctx, "sample", 6);
	br_sha256_out(&ctx, hash);

	CHECK_EQ(br_ecdsa_i31_sign_raw(ec, &br_sha256_vtable, hash, &sk, sig), 64);
	CHECK_MEM(sig, want, 64);
	CHECK_EQ(br_ecdsa_i31_vrfy_raw(ec, hash, sizeof(hash), &pk, sig, 64), 1);

	/* The public key belongs to the private key */
	uint8_t q2[65];
	CHECK_EQ(br_ec_compute_pub(ec, NULL, q2, &sk), 65);
	CHECK_MEM(q2, q, 65);

	/* A changed hash or signature does not verify */
	hash[0] ^= 1;
	CHECK_EQ(br_ecdsa_i31_vrfy_raw(ec, hash, sizeof(hash), &pk, sig, 64), 0);
	hash[0] ^= 1;
	sig[10] ^= 1;
	CHECK_EQ(br_ecdsa_i31_vrfy_raw(ec, hash, sizeof(hash), &pk, sig, 64), 0);
}

/* Key generation through crypto_rng(), ASN.1 signatures and ECDH */
TEST(ecdsa_p256_keygen_sign_verify_ecdh)
{
	const br_ec_impl *ec = &br_ec_p256_m31;
	br_ec_private_key sk1, sk2;
	br_ec_public_key pk1, pk2;
	uint8_t kbuf1[BR_EC_KBUF_PRIV_MAX_SIZE], kbuf2[BR_EC_KBUF_PRIV_MAX_SIZE];
	uint8_t pbuf1[BR_EC_KBUF_PUB_MAX_SIZE], pbuf2[BR_EC_KBUF_PUB_MAX_SIZE];
	uint8_t hash[32], sig[80], s1[65], s2[65];
	size_t sig_len;

	CHECK_EQ(br_ec_keygen(crypto_rng(), ec, &sk1, kbuf1, BR_EC_secp256r1), 32);
	CHECK_EQ(br_ec_keygen(crypto_rng(), ec, &sk2, kbuf2, BR_EC_secp256r1), 32);
	CHECK_EQ(br_ec_compute_pub(ec, &pk1, pbuf1, &sk1), 65);
	CHECK_EQ(br_ec_compute_pub(ec, &pk2, pbuf2, &sk2), 65);
	CHECK(memcmp(kbuf1, kbuf2, 32) != 0);

	memset(hash, 0x5a, sizeof(hash));
	sig_len = br_ecdsa_i31_sign_asn1(ec, &br_sha256_vtable, hash, &sk1, sig);
	CHECK(sig_len >= 8 && sig_len <= 72);
	CHECK_EQ(br_ecdsa_i31_vrfy_asn1(ec, hash, 32, &pk1, sig, sig_len), 1);
	CHECK_EQ(br_ecdsa_i31_vrfy_asn1(ec, hash, 32, &pk2, sig, sig_len), 0);

	/* ECDH: both sides get the same point */
	memcpy(s1, pbuf2, 65);
	memcpy(s2, pbuf1, 65);
	CHECK_EQ(ec->mul(s1, 65, sk1.x, sk1.xlen, BR_EC_secp256r1), 1);
	CHECK_EQ(ec->mul(s2, 65, sk2.x, sk2.xlen, BR_EC_secp256r1), 1);
	CHECK_MEM(s1, s2, 65);
}

/* RSA: generate a small key, sign and verify with PKCS#1 v1.5 */
TEST(rsa_keygen_sign_verify)
{
	static uint8_t kbuf_priv[BR_RSA_KBUF_PRIV_SIZE(1024)];
	static uint8_t kbuf_pub[BR_RSA_KBUF_PUB_SIZE(1024)];
	br_rsa_private_key sk;
	br_rsa_public_key pk;
	uint8_t hash[32], sig[128], out[32];

	mock_rng_fixed(1234);
	CHECK_EQ(br_rsa_i31_keygen(crypto_rng(), &sk, kbuf_priv, &pk, kbuf_pub,
			1024, 65537), 1);
	CHECK_EQ(sk.n_bitlen, 1024);

	memset(hash, 0xa5, sizeof(hash));
	CHECK_EQ(br_rsa_i31_pkcs1_sign(BR_HASH_OID_SHA256, hash, sizeof(hash),
			&sk, sig), 1);
	CHECK_EQ(br_rsa_i31_pkcs1_vrfy(sig, sizeof(sig), BR_HASH_OID_SHA256,
			sizeof(out), &pk, out), 1);
	CHECK_MEM(out, hash, 32);
}

TEST_MAIN()
