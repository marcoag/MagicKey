#include <stdlib.h>

#include "bearssl.h"

#include "core/fidokey.h"
#include "core/store.h"
#include "test.h"

static uint8_t appid_a[32], appid_b[32], hash[32];
static uint8_t handle[FIDOKEY_HANDLE_LEN], pubkey[FIDOKEY_PUBKEY_LEN];

static void setup(void)
{
	memset(appid_a, 0xa1, sizeof(appid_a));
	memset(appid_b, 0xb2, sizeof(appid_b));
	for (int i = 0; i < 32; i++)
		hash[i] = (uint8_t)(i * 11 + 3);
}

static bool verify_raw(const uint8_t *pub, const uint8_t *h, const uint8_t *sig)
{
	br_ec_public_key pk = { BR_EC_secp256r1, (unsigned char *)pub, 65 };

	return br_ecdsa_i31_vrfy_raw(&br_ec_p256_m31, h, 32, &pk, sig, 64) == 1;
}

static bool verify_der(const uint8_t *pub, const uint8_t *h, const uint8_t *sig,
		size_t len)
{
	br_ec_public_key pk = { BR_EC_secp256r1, (unsigned char *)pub, 65 };

	return br_ecdsa_i31_vrfy_asn1(&br_ec_p256_m31, h, 32, &pk, sig, len) == 1;
}

TEST(create_check_sign_verify)
{
	uint8_t raw[FIDOKEY_SIG_RAW_LEN], der[FIDOKEY_SIG_DER_MAX], pub2[65];
	int len;

	setup();
	CHECK_EQ(fidokey_create(appid_a, handle, pubkey), 0);
	CHECK_EQ(handle[0], FIDOKEY_HANDLE_VERSION);
	CHECK_EQ(pubkey[0], 0x04);
	CHECK_EQ(fidokey_check(appid_a, handle, sizeof(handle)), 0);

	CHECK_EQ(fidokey_sign_raw(appid_a, handle, sizeof(handle), hash, raw), 0);
	CHECK(verify_raw(pubkey, hash, raw));
	len = fidokey_sign_der(appid_a, handle, sizeof(handle), hash, der);
	CHECK(len >= 8 && len <= FIDOKEY_SIG_DER_MAX);
	CHECK_EQ(der[0], 0x30);
	CHECK(verify_der(pubkey, hash, der, (size_t)len));

	/* Another hash does not verify */
	hash[0] ^= 1;
	CHECK(!verify_raw(pubkey, hash, raw));

	CHECK_EQ(fidokey_pubkey(appid_a, handle, sizeof(handle), pub2), 0);
	CHECK_MEM(pub2, pubkey, 65);
}

TEST(every_credential_has_its_own_key)
{
	uint8_t handle2[FIDOKEY_HANDLE_LEN], pub2[65], handle3[FIDOKEY_HANDLE_LEN],
		pub3[65];

	setup();
	CHECK_EQ(fidokey_create(appid_a, handle, pubkey), 0);
	CHECK_EQ(fidokey_create(appid_a, handle2, pub2), 0);
	CHECK_EQ(fidokey_create(appid_b, handle3, pub3), 0);
	CHECK(memcmp(handle, handle2, sizeof(handle)) != 0);
	CHECK(memcmp(pubkey, pub2, 65) != 0);
	CHECK(memcmp(pubkey, pub3, 65) != 0);
	CHECK_EQ(fidokey_check(appid_a, handle2, sizeof(handle2)), 0);
	CHECK_EQ(fidokey_check(appid_b, handle3, sizeof(handle3)), 0);
}

TEST(handle_of_another_site_is_rejected)
{
	uint8_t sig[FIDOKEY_SIG_DER_MAX], pub2[65];

	setup();
	CHECK_EQ(fidokey_create(appid_a, handle, pubkey), 0);
	CHECK_EQ(fidokey_check(appid_b, handle, sizeof(handle)),
		FIDOKEY_ERR_HANDLE);
	CHECK_EQ(fidokey_sign_der(appid_b, handle, sizeof(handle), hash, sig),
		FIDOKEY_ERR_HANDLE);
	CHECK_EQ(fidokey_sign_raw(appid_b, handle, sizeof(handle), hash, sig),
		FIDOKEY_ERR_HANDLE);
	CHECK_EQ(fidokey_pubkey(appid_b, handle, sizeof(handle), pub2),
		FIDOKEY_ERR_HANDLE);
}

TEST(tampered_handle_is_rejected)
{
	uint8_t bad[FIDOKEY_HANDLE_LEN + 1], sig[FIDOKEY_SIG_RAW_LEN];

	setup();
	CHECK_EQ(fidokey_create(appid_a, handle, pubkey), 0);
	for (size_t i = 0; i < sizeof(handle); i++) {
		for (int bit = 0; bit < 8; bit += 3) {
			memcpy(bad, handle, sizeof(handle));
			bad[i] ^= (uint8_t)(1 << bit);
			CHECK_EQ(fidokey_check(appid_a, bad, sizeof(handle)),
				FIDOKEY_ERR_HANDLE);
		}
	}
	memcpy(bad, handle, sizeof(handle));
	bad[sizeof(handle)] = 0;
	CHECK_EQ(fidokey_check(appid_a, bad, sizeof(handle) + 1),
		FIDOKEY_ERR_HANDLE);
	CHECK_EQ(fidokey_check(appid_a, bad, sizeof(handle) - 1),
		FIDOKEY_ERR_HANDLE);
	CHECK_EQ(fidokey_check(appid_a, bad, 0), FIDOKEY_ERR_HANDLE);
	bad[0] = 2;
	CHECK_EQ(fidokey_sign_raw(appid_a, bad, sizeof(handle), hash, sig),
		FIDOKEY_ERR_HANDLE);
}

TEST(no_master_secret_is_made_by_checking)
{
	setup();
	memset(handle, 0x5a, sizeof(handle));
	handle[0] = FIDOKEY_HANDLE_VERSION;
	CHECK_EQ(fidokey_check(appid_a, handle, sizeof(handle)),
		FIDOKEY_ERR_HANDLE);
	CHECK_EQ(store_read(STORE_ID_FIDO_MASTER, NULL, 0), STORE_ERR_NOT_FOUND);
	CHECK_EQ(fidokey_create(appid_a, handle, pubkey), 0);
	CHECK_EQ(store_read(STORE_ID_FIDO_MASTER, NULL, 0), STORE_ERR_SIZE);
}

TEST(credentials_survive_a_reset_of_the_badge)
{
	uint8_t sig[FIDOKEY_SIG_RAW_LEN];

	setup();
	CHECK_EQ(fidokey_create(appid_a, handle, pubkey), 0);
	store_init();
	CHECK_EQ(fidokey_check(appid_a, handle, sizeof(handle)), 0);
	CHECK_EQ(fidokey_sign_raw(appid_a, handle, sizeof(handle), hash, sig), 0);
	CHECK(verify_raw(pubkey, hash, sig));
}

TEST(reset_invalidates_everything)
{
	uint8_t handle2[FIDOKEY_HANDLE_LEN], pub2[65], sig[FIDOKEY_SIG_RAW_LEN];
	uint8_t master[32];

	setup();
	CHECK_EQ(fidokey_create(appid_a, handle, pubkey), 0);
	CHECK_EQ(store_read(STORE_ID_FIDO_MASTER, master, 32), 32);
	CHECK(mock_flash_contains(master, 32));
	CHECK_EQ(fidokey_reset(), 0);
	/* The old secret is not in flash any more */
	CHECK(!mock_flash_contains(master, 32));
	CHECK(!mock_flash_contains(master + 8, 8));
	CHECK_EQ(fidokey_check(appid_a, handle, sizeof(handle)),
		FIDOKEY_ERR_HANDLE);
	CHECK_EQ(fidokey_sign_raw(appid_a, handle, sizeof(handle), hash, sig),
		FIDOKEY_ERR_HANDLE);

	CHECK_EQ(fidokey_create(appid_a, handle2, pub2), 0);
	CHECK_EQ(fidokey_check(appid_a, handle2, sizeof(handle2)), 0);
	CHECK_EQ(fidokey_check(appid_a, handle, sizeof(handle)),
		FIDOKEY_ERR_HANDLE);
	/* Reset with nothing there is fine */
	CHECK_EQ(fidokey_reset(), 0);
	CHECK_EQ(fidokey_reset(), 0);
}

TEST(handle_of_another_badge_is_rejected)
{
	uint8_t first[FIDOKEY_HANDLE_LEN];

	setup();
	CHECK_EQ(fidokey_create(appid_a, first, pubkey), 0);
	store_wipe();
	CHECK_EQ(fidokey_create(appid_a, handle, pubkey), 0);
	CHECK_EQ(fidokey_check(appid_a, first, sizeof(first)),
		FIDOKEY_ERR_HANDLE);
}

TEST(store_failure)
{
	setup();
	mock_flash_fail_next(10000);
	CHECK_EQ(fidokey_create(appid_a, handle, pubkey), FIDOKEY_ERR_STORE);
	mock_flash_fail_next(0);
	CHECK_EQ(fidokey_create(appid_a, handle, pubkey), 0);
}

TEST(deterministic_derivation)
{
	/* The same master secret, appid and nonce give the same key */
	uint8_t sig1[FIDOKEY_SIG_RAW_LEN], sig2[FIDOKEY_SIG_RAW_LEN], pub2[65];

	setup();
	CHECK_EQ(fidokey_create(appid_a, handle, pubkey), 0);
	CHECK_EQ(fidokey_sign_raw(appid_a, handle, sizeof(handle), hash, sig1), 0);
	CHECK_EQ(fidokey_sign_raw(appid_a, handle, sizeof(handle), hash, sig2), 0);
	CHECK_MEM(sig1, sig2, sizeof(sig1));
	CHECK_EQ(fidokey_pubkey(appid_a, handle, sizeof(handle), pub2), 0);
	CHECK_MEM(pub2, pubkey, 65);
}

/* A small DER reader for the certificate test */

struct der {
	const uint8_t *p, *end;
	bool bad;
};

/* Enters the element with this tag; returns its content. */
static struct der der_get(struct der *d, uint8_t tag)
{
	struct der in = { NULL, NULL, true };
	size_t len;

	if (d->bad || d->end - d->p < 2 || d->p[0] != tag) {
		d->bad = true;
		return in;
	}
	len = d->p[1];
	d->p += 2;
	if (len & 0x80) {
		size_t n = len & 0x7f;

		len = 0;
		if (n == 0 || n > 2 || (size_t)(d->end - d->p) < n) {
			d->bad = true;
			return in;
		}
		while (n--)
			len = len << 8 | *d->p++;
		/* DER wants the shortest form */
		if (len < 128)
			d->bad = true;
	}
	if ((size_t)(d->end - d->p) < len) {
		d->bad = true;
		return in;
	}
	in.p = d->p;
	in.end = d->p + len;
	in.bad = d->bad;
	d->p += len;
	return in;
}

static size_t der_len(const struct der *d)
{
	return (size_t)(d->end - d->p);
}

/* Takes the certificate apart. Returns false if it is not well formed. */
static bool parse_cert(const uint8_t *cert, size_t len, const uint8_t **tbs,
		size_t *tbs_len, const uint8_t **pub, const uint8_t **sig,
		size_t *sig_len)
{
	static const uint8_t alg[] = {
		0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
	};
	static const uint8_t name[] = {
		0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
		0x0c, 'M', 'a', 'g', 'i', 'c', 'K', 'e', 'y', ' ', 'U', '2',
		'F',
	};
	static const uint8_t ec[] = {
		0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
		0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
	};
	struct der all = { cert, cert + len, false };
	struct der c, t, x, y;
	const uint8_t *tbs_start;

	c = der_get(&all, 0x30);
	if (all.bad || der_len(&all) != 0)
		return false;

	tbs_start = c.p;
	t = der_get(&c, 0x30);
	*tbs = tbs_start;
	*tbs_len = (size_t)(c.p - tbs_start);

	x = der_get(&t, 0xa0); /* version */
	y = der_get(&x, 0x02);
	if (y.bad || der_len(&y) != 1 || y.p[0] != 2)
		return false;
	x = der_get(&t, 0x02); /* serial: positive, shortest form */
	if (x.bad || der_len(&x) < 1 || der_len(&x) > 20 || (x.p[0] & 0x80) ||
			(x.p[0] == 0 && der_len(&x) > 1 && !(x.p[1] & 0x80)))
		return false;
	x = der_get(&t, 0x30); /* signature algorithm */
	if (x.bad || der_len(&x) != sizeof(alg) || memcmp(x.p, alg, sizeof(alg)))
		return false;
	x = der_get(&t, 0x30); /* issuer */
	if (x.bad || der_len(&x) != sizeof(name) || memcmp(x.p, name, sizeof(name)))
		return false;
	x = der_get(&t, 0x30); /* validity */
	y = der_get(&x, 0x17);
	if (y.bad || der_len(&y) != 13)
		return false;
	y = der_get(&x, 0x18);
	if (y.bad || der_len(&y) != 15 || der_len(&x) != 0)
		return false;
	x = der_get(&t, 0x30); /* subject */
	if (x.bad || der_len(&x) != sizeof(name) || memcmp(x.p, name, sizeof(name)))
		return false;
	x = der_get(&t, 0x30); /* public key */
	y = der_get(&x, 0x30);
	if (y.bad || der_len(&y) != sizeof(ec) || memcmp(y.p, ec, sizeof(ec)))
		return false;
	y = der_get(&x, 0x03);
	if (y.bad || der_len(&y) != 66 || y.p[0] != 0 || y.p[1] != 4 ||
			der_len(&x) != 0)
		return false;
	*pub = y.p + 1;
	x = der_get(&t, 0xa3); /* extensions */
	y = der_get(&x, 0x30);
	if (y.bad || der_len(&x) != 0 || der_len(&t) != 0)
		return false;

	x = der_get(&c, 0x30); /* signature algorithm, again */
	if (x.bad || der_len(&x) != sizeof(alg) || memcmp(x.p, alg, sizeof(alg)))
		return false;
	x = der_get(&c, 0x03); /* signature */
	if (x.bad || der_len(&x) < 9 || x.p[0] != 0 || der_len(&c) != 0)
		return false;
	*sig = x.p + 1;
	*sig_len = der_len(&x) - 1;
	return true;
}

static void sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
	br_sha256_context c;

	br_sha256_init(&c);
	br_sha256_update(&c, data, len);
	br_sha256_out(&c, out);
}

TEST(attestation_certificate)
{
	static uint8_t cert[FIDOKEY_CERT_MAX], again[FIDOKEY_CERT_MAX];
	const uint8_t *tbs, *pub, *sig;
	size_t tbs_len, sig_len;
	uint8_t digest[32], der[FIDOKEY_SIG_DER_MAX], raw[FIDOKEY_SIG_RAW_LEN];
	const char *out = getenv("FIDOKEY_CERT_OUT");
	int len, n;

	setup();
	len = fidokey_attest_cert(cert, sizeof(cert));
	CHECK(len > 250 && len <= FIDOKEY_CERT_MAX);
	if (out) {
		/* For a look with other tools: openssl x509 -inform der ... */
		FILE *f = fopen(out, "wb");

		if (f) {
			fwrite(cert, 1, (size_t)len, f);
			fclose(f);
		}
	}
	CHECK(parse_cert(cert, (size_t)len, &tbs, &tbs_len, &pub, &sig, &sig_len));

	/* Self-signed: the signature verifies with the key inside */
	sha256(tbs, tbs_len, digest);
	CHECK(verify_der(pub, digest, sig, sig_len));

	/* The attestation signatures verify with that key too */
	n = fidokey_attest_sign_der(hash, der);
	CHECK(n > 0);
	CHECK(verify_der(pub, hash, der, (size_t)n));
	CHECK_EQ(fidokey_attest_sign_raw(hash, raw), 0);
	CHECK(verify_raw(pub, hash, raw));

	/* The same certificate every time, also after a reset of the badge */
	CHECK_EQ(fidokey_attest_cert(again, sizeof(again)), len);
	CHECK_MEM(again, cert, (size_t)len);
	store_init();
	CHECK_EQ(fidokey_attest_cert(again, sizeof(again)), len);
	CHECK_MEM(again, cert, (size_t)len);
	/* And if only the certificate is lost */
	CHECK_EQ(store_delete(STORE_ID_FIDO_ATTEST_CERT), 0);
	CHECK_EQ(fidokey_attest_cert(again, sizeof(again)), len);
	CHECK_MEM(again, cert, (size_t)len);

	CHECK_EQ(fidokey_attest_cert(again, 100), FIDOKEY_ERR_SIZE);
}

TEST(attestation_is_made_on_first_use_and_reset)
{
	static uint8_t cert[FIDOKEY_CERT_MAX], cert2[FIDOKEY_CERT_MAX];
	const uint8_t *tbs, *pub, *pub2, *sig;
	size_t tbs_len, sig_len;
	uint8_t der[FIDOKEY_SIG_DER_MAX];
	int len, len2, n;

	setup();
	CHECK_EQ(store_read(STORE_ID_FIDO_ATTEST_KEY, NULL, 0), STORE_ERR_NOT_FOUND);
	/* Signing first, certificate later: same key */
	n = fidokey_attest_sign_der(hash, der);
	CHECK(n > 0);
	len = fidokey_attest_cert(cert, sizeof(cert));
	CHECK(parse_cert(cert, (size_t)len, &tbs, &tbs_len, &pub, &sig, &sig_len));
	CHECK(verify_der(pub, hash, der, (size_t)n));

	CHECK_EQ(fidokey_reset(), 0);
	CHECK_EQ(store_read(STORE_ID_FIDO_ATTEST_KEY, NULL, 0), STORE_ERR_NOT_FOUND);
	CHECK_EQ(store_read(STORE_ID_FIDO_ATTEST_CERT, NULL, 0), STORE_ERR_NOT_FOUND);
	len2 = fidokey_attest_cert(cert2, sizeof(cert2));
	CHECK(parse_cert(cert2, (size_t)len2, &tbs, &tbs_len, &pub2, &sig, &sig_len));
	CHECK(memcmp(pub, pub2, 65) != 0);
	CHECK(!verify_der(pub2, hash, der, (size_t)n));
}

TEST(many_certificates_are_well_formed)
{
	/* The length of the signature varies: try a number of keys */
	static uint8_t cert[FIDOKEY_CERT_MAX];
	const uint8_t *tbs, *pub, *sig;
	size_t tbs_len, sig_len;
	uint8_t digest[32];
	int lens = 0;

	setup();
	mock_rng_fixed(99);
	for (int i = 0; i < 40; i++) {
		int len = fidokey_attest_cert(cert, sizeof(cert));

		CHECK(len > 0);
		if (!parse_cert(cert, (size_t)len, &tbs, &tbs_len, &pub, &sig,
				&sig_len)) {
			CHECK(0);
			break;
		}
		sha256(tbs, tbs_len, digest);
		CHECK(verify_der(pub, digest, sig, sig_len));
		lens |= 1 << (len & 7);
		CHECK_EQ(fidokey_reset(), 0);
	}
	/* More than one length was seen */
	CHECK(lens & (lens - 1));
}

TEST_MAIN()
