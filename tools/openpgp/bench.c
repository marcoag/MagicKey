/*
 * How long RSA 2048 key generation and the elliptic curve operations
 * take compared with one RSA 2048 private key operation, measured on the
 * host with the BearSSL code the firmware uses. The ratios carry over to
 * the badge better than the times do: all of it is multiplication of big
 * numbers in 31-bit words.
 *
 *   cc -O2 -m32 -Ithird_party/bearssl/inc -Ithird_party/bearssl/src \
 *       -o /tmp/bench \
 *       tools/openpgp/bench.c third_party/bearssl/src/settings.c \
 *       third_party/bearssl/src/{codec,ec,hash,int,mac,rand,rsa}/[a-z]*.c
 *   /tmp/bench 200
 *
 * (-m32 makes BearSSL take the code paths of a 32-bit CPU; leave it out
 * if the compiler has no 32-bit libraries.)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "bearssl.h"

static unsigned long rng_calls;
static br_hmac_drbg_context drbg;

static void count_init(const br_prng_class **ctx, const void *params,
		const void *seed, size_t len)
{
}

static void count_generate(const br_prng_class **ctx, void *out, size_t len)
{
	rng_calls++;
	br_hmac_drbg_generate(&drbg, out, len);
}

static void count_update(const br_prng_class **ctx, const void *seed,
		size_t len)
{
}

static const br_prng_class count_vtable = {
	sizeof(const br_prng_class *), count_init, count_generate, count_update,
};

static double now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static int cmp(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return (x > y) - (x < y);
}

int main(int argc, char **argv)
{
	int runs = argc > 1 ? atoi(argv[1]) : 100;
	const br_prng_class *rng = &count_vtable;
	unsigned char kpriv[BR_RSA_KBUF_PRIV_SIZE(2048)];
	unsigned char kpub[BR_RSA_KBUF_PUB_SIZE(2048)];
	unsigned char x[256];
	br_rsa_private_key sk;
	br_rsa_public_key pk;
	double *t = calloc(runs, sizeof(*t));
	double start, priv, sum = 0;
	unsigned long max_calls = 0, calls = 0;

	br_hmac_drbg_init(&drbg, &br_sha256_vtable, "bench", 5);
	for (int i = 0; i < runs; i++) {
		rng_calls = 0;
		start = now();
		if (!br_rsa_i31_keygen(&rng, &sk, kpriv, &pk, kpub, 2048,
				65537))
			return 1;
		t[i] = now() - start;
		sum += t[i];
		calls += rng_calls;
		if (rng_calls > max_calls)
			max_calls = rng_calls;
	}
	memset(x, 0x55, sizeof(x));
	x[0] = 0;
	start = now();
	for (int i = 0; i < 50; i++)
		br_rsa_i31_private(x, &sk);
	priv = (now() - start) / 50;

	{
		static const unsigned char d[32] = { 1, 2, 3, 4, 5, 6, 7, 8 };
		br_ec_private_key ek = { BR_EC_secp256r1, (void *)d, 32 };
		unsigned char pt[65], sig[64], u[32];
		double ecdsa, ecdh, x25519;

		start = now();
		for (int i = 0; i < 50; i++)
			br_ecdsa_i31_sign_raw(&br_ec_p256_m31,
				&br_sha256_vtable, x, &ek, sig);
		ecdsa = (now() - start) / 50;
		br_ec_compute_pub(&br_ec_p256_m31, NULL, pt, &ek);
		start = now();
		for (int i = 0; i < 50; i++)
			br_ec_p256_m31.mul(pt, 65, d, 32, BR_EC_secp256r1);
		ecdh = (now() - start) / 50;
		memset(u, 9, sizeof(u));
		start = now();
		for (int i = 0; i < 50; i++)
			br_ec_c25519_m31.mul(u, 32, d, 32, BR_EC_curve25519);
		x25519 = (now() - start) / 50;
		printf("in RSA 2048 private key operations: ECDSA P-256 %.2f, "
			"ECDH P-256 %.2f, X25519 %.2f\n",
			ecdsa / priv, ecdh / priv, x25519 / priv);
	}

	qsort(t, runs, sizeof(*t), cmp);
	printf("private key operation: %.2f ms\n", priv * 1e3);
	printf("key generation, in private key operations (%d runs):\n", runs);
	printf("  mean %.0f, median %.0f, 90%% %.0f, longest %.0f\n",
		sum / runs / priv, t[runs / 2] / priv,
		t[runs * 9 / 10] / priv, t[runs - 1] / priv);
	printf("requests for random numbers per key: mean %lu, most %lu\n",
		calls / runs, max_calls);
	return 0;
}
