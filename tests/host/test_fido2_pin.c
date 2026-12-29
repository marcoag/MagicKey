/*
 * FIDO2: authenticatorClientPIN with PIN protocols 1 and 2, the
 * pinUvAuthToken and its use in makeCredential and getAssertion. The test
 * is the platform (fido2_util.h).
 */
#include "core/store.h"
#include "fido2_util.h"

static const uint8_t uid[] = { 0xaa, 0xbb };
static const char rp[] = "example.com";

#define BOTH(proto) for (int proto = 1; proto <= 2; proto++)

/* Fresh badge for the second round of a test that runs per protocol */
static void fresh(void)
{
	mock_reset();
	setup();
}

static struct mc mc_plain(void)
{
	struct mc m = { .rp = rp, .uid = uid, .uid_len = sizeof(uid) };

	return m;
}

static bool get_info_client_pin(void)
{
	static const uint8_t cmd = CTAP2_GET_INFO;
	struct fido2_cbor_rd r;
	bool val = false;

	CHECK_EQ(call(&cmd, 1), 0);
	CHECK(resp_find(4, &r));
	CHECK(map_find(&r, "clientPin"));
	CHECK(fido2_cbor_bool(&r, &val));
	return val;
}

static bool power_cycle_state(void)
{
	struct fido2_cbor_rd r;
	bool val = false;

	pin_retries();
	CHECK(resp_find(4, &r));
	CHECK(fido2_cbor_bool(&r, &val));
	return val;
}

TEST(get_retries_byte_for_byte)
{
	static const uint8_t cmd[] = { 0x06, 0xa1, 0x02, 0x01 };
	static const uint8_t want[] = { 0x00, 0xa2, 0x03, 0x08, 0x04, 0xf4 };

	setup();
	CHECK_EQ(call(cmd, sizeof(cmd)), 0);
	CHECK_EQ(resp_len, sizeof(want));
	CHECK_MEM(resp, want, sizeof(want));
}

TEST(get_key_agreement_byte_for_byte)
{
	static const uint8_t cmd[] = { 0x06, 0xa2, 0x01, 0x02, 0x02, 0x02 };
	uint8_t first[78];
	uint8_t pub[65] = { 0x04 }, one[32] = { 0 };

	setup();
	CHECK_EQ(call(cmd, sizeof(cmd)), 0);
	/* {1: {1: 2, 3: -25, -1: 1, -2: x, -3: y}} */
	CHECK_EQ(resp_len, 3 + 78);
	CHECK_MEM(resp, "\x00\xa1\x01\xa5\x01\x02\x03\x38\x18\x20\x01\x21\x58\x20",
			14);
	CHECK_MEM(resp + 46, "\x22\x58\x20", 3);
	/* A point on the curve */
	memcpy(pub + 1, resp + 14, 32);
	memcpy(pub + 33, resp + 49, 32);
	one[31] = 1;
	CHECK(br_ec_p256_m31.mul(pub, 65, one, 32, BR_EC_secp256r1) == 1);
	/* The same key until it has to change, and for both protocols */
	memcpy(first, resp + 3, 78);
	CHECK_EQ(call(cmd, sizeof(cmd)), 0);
	CHECK_MEM(resp + 3, first, 78);
	CHECK_EQ(call((const uint8_t[]){ 0x06, 0xa2, 0x01, 0x01, 0x02, 0x02 }, 6),
			0);
	CHECK_MEM(resp + 3, first, 78);
	/* A new one after power-up */
	power_cycle();
	CHECK_EQ(call(cmd, sizeof(cmd)), 0);
	CHECK(memcmp(resp + 3, first, 78) != 0);
}

TEST(set_pin_and_get_a_token)
{
	BOTH(proto) {
		uint8_t token[32], again[32];

		fresh();
		CHECK(!get_info_client_pin());
		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, token),
				CTAP2_ERR_PIN_NOT_SET);
		CHECK_EQ(plat_change_pin(proto, "1234", "5678"),
				CTAP2_ERR_PIN_NOT_SET);
		CHECK_EQ(plat_set_pin(proto, "1234"), 0);
		CHECK_EQ(resp_len, 1);
		CHECK(get_info_client_pin());
		CHECK_EQ(pin_retries(), 8);

		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, token), 0);
		CHECK_EQ(plat_get_token(3 - proto, "1234", 0, NULL, again), 0);
		CHECK(memcmp(token, again, 32) != 0);
		/* A second setPIN is refused, whatever the protocol */
		CHECK_EQ(plat_set_pin(proto, "9999"), CTAP2_ERR_PIN_AUTH_INVALID);
		CHECK_EQ(plat_set_pin(3 - proto, "9999"),
				CTAP2_ERR_PIN_AUTH_INVALID);
		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, token), 0);
		CHECK_EQ(mock_ui_confirm_count(), 0);
	}
}

TEST(pin_policy)
{
	BOTH(proto) {
		char longest[64], too_long[65];
		uint8_t token[32];

		fresh();
		CHECK_EQ(plat_set_pin(proto, ""), CTAP2_ERR_PIN_POLICY_VIOLATION);
		CHECK_EQ(plat_set_pin(proto, "123"),
				CTAP2_ERR_PIN_POLICY_VIOLATION);
		/* Three code points in nine bytes are still three */
		CHECK_EQ(plat_set_pin(proto, "\xe2\x82\xac\xe2\x82\xac\xe2\x82\xac"),
				CTAP2_ERR_PIN_POLICY_VIOLATION);
		/* 64 bytes leave no room for the padding */
		memset(too_long, '7', 64);
		too_long[64] = 0;
		CHECK_EQ(plat_set_pin(proto, too_long),
				CTAP2_ERR_PIN_POLICY_VIOLATION);
		CHECK(!get_info_client_pin());

		/* Four code points, and the longest PIN of 63 bytes */
		CHECK_EQ(plat_set_pin(proto, "\xc3\xa4\xc3\xb6\xc3\xbc\xc3\x9f"), 0);
		CHECK_EQ(plat_get_token(proto, "\xc3\xa4\xc3\xb6\xc3\xbc\xc3\x9f", 0,
				NULL, token), 0);
		memset(longest, 'x', 63);
		longest[63] = 0;
		CHECK_EQ(plat_change_pin(proto, "\xc3\xa4\xc3\xb6\xc3\xbc\xc3\x9f",
				longest), 0);
		CHECK_EQ(plat_get_token(proto, longest, 0, NULL, token), 0);
		/* A new PIN against the policy leaves the old one */
		CHECK_EQ(plat_change_pin(proto, longest, "12"),
				CTAP2_ERR_PIN_POLICY_VIOLATION);
		CHECK_EQ(plat_get_token(proto, longest, 0, NULL, token), 0);
	}
}

TEST(change_pin)
{
	BOTH(proto) {
		uint8_t token[32], old_token[32];
		struct mc m = mc_plain();
		struct result res;

		fresh();
		CHECK_EQ(plat_set_pin(proto, "1234"), 0);
		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, old_token), 0);
		CHECK_EQ(plat_change_pin(proto, "0000", "567890"),
				CTAP2_ERR_PIN_INVALID);
		CHECK_EQ(pin_retries(), 7);
		CHECK_EQ(plat_change_pin(proto, "1234", "567890"), 0);
		CHECK_EQ(resp_len, 1);
		CHECK_EQ(pin_retries(), 8);
		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, token),
				CTAP2_ERR_PIN_INVALID);
		CHECK_EQ(plat_get_token(proto, "567890", 0, NULL, token), 0);

		/* A change of PIN ends the token that was out */
		CHECK_EQ(plat_change_pin(proto, "567890", "abcd"), 0);
		m.token = token;
		m.proto = proto;
		CHECK_EQ(do_mc(&m, &res), CTAP2_ERR_PIN_AUTH_INVALID);
	}
}

TEST(only_a_hash_of_the_pin_is_stored)
{
	static const char pin[] = "correct horse";
	uint8_t h[32];

	setup();
	CHECK_EQ(plat_set_pin(2, pin), 0);
	sha256(pin, strlen(pin), h);
	CHECK(!mock_flash_contains(pin, strlen(pin)));
	CHECK(!mock_flash_contains(h, 16));
	CHECK(!mock_flash_contains(h, 8));
	CHECK(store_read(FIDO2_ID_PIN, NULL, 0) != STORE_ERR_NOT_FOUND);
}

TEST(wrong_pin_three_times_wants_a_power_cycle)
{
	BOTH(proto) {
		uint8_t token[32];
		uint8_t ka[78];
		static const uint8_t get_ka[] = { 0x06, 0xa2, 0x01, 0x01, 0x02,
				0x02 };

		fresh();
		CHECK_EQ(plat_set_pin(proto, "1234"), 0);
		CHECK_EQ(call(get_ka, sizeof(get_ka)), 0);
		memcpy(ka, resp + 3, 78);

		CHECK_EQ(plat_get_token(proto, "0000", 0, NULL, token),
				CTAP2_ERR_PIN_INVALID);
		CHECK_EQ(pin_retries(), 7);
		CHECK(!power_cycle_state());
		/* The key agreement key has changed */
		CHECK_EQ(call(get_ka, sizeof(get_ka)), 0);
		CHECK(memcmp(resp + 3, ka, 78) != 0);

		/* A right PIN in between starts the count of three anew */
		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, token), 0);
		CHECK_EQ(pin_retries(), 8);
		CHECK_EQ(plat_get_token(proto, "0001", 0, NULL, token),
				CTAP2_ERR_PIN_INVALID);
		CHECK_EQ(plat_change_pin(proto, "0002", "5678"),
				CTAP2_ERR_PIN_INVALID);
		CHECK(!power_cycle_state());
		CHECK_EQ(plat_get_token(proto, "0003", 4, NULL, token),
				CTAP2_ERR_PIN_AUTH_BLOCKED);
		CHECK_EQ(pin_retries(), 5);
		CHECK(power_cycle_state());

		/* Now even the right PIN is not looked at */
		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, token),
				CTAP2_ERR_PIN_AUTH_BLOCKED);
		CHECK_EQ(plat_get_token(proto, "1234", 4, NULL, token),
				CTAP2_ERR_PIN_AUTH_BLOCKED);
		CHECK_EQ(plat_change_pin(proto, "1234", "5678"),
				CTAP2_ERR_PIN_AUTH_BLOCKED);
		CHECK_EQ(pin_retries(), 5);

		power_cycle();
		CHECK(!power_cycle_state());
		CHECK_EQ(pin_retries(), 5);
		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, token), 0);
		CHECK_EQ(pin_retries(), 8);
	}
}

TEST(eight_wrong_pins_block_for_good)
{
	BOTH(proto) {
		uint8_t token[32];
		struct mc m = mc_plain();
		struct result res;
		int left = 8;

		fresh();
		CHECK_EQ(plat_set_pin(proto, "1234"), 0);
		for (int round = 0; round < 3; round++) {
			for (int i = 0; i < 3 && left > 0; i++) {
				uint8_t st = plat_get_token(proto, "4321", 0, NULL,
						token);

				left--;
				if (left == 0)
					CHECK_EQ(st, CTAP2_ERR_PIN_BLOCKED);
				else if (i == 2)
					CHECK_EQ(st, CTAP2_ERR_PIN_AUTH_BLOCKED);
				else
					CHECK_EQ(st, CTAP2_ERR_PIN_INVALID);
				CHECK_EQ(pin_retries(), left);
			}
			power_cycle();
		}
		CHECK_EQ(left, 0);
		/* The right PIN does not help any more, nor does a power cycle */
		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, token),
				CTAP2_ERR_PIN_BLOCKED);
		CHECK_EQ(plat_change_pin(proto, "1234", "5678"),
				CTAP2_ERR_PIN_BLOCKED);
		power_cycle();
		CHECK_EQ(plat_get_token(proto, "1234", 4, NULL, token),
				CTAP2_ERR_PIN_BLOCKED);
		CHECK_EQ(pin_retries(), 0);
		CHECK(get_info_client_pin());

		/* What needs no PIN still works */
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(do_mc(&m, &res), 0);
		/* Only a reset brings the badge back */
		power_cycle();
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(call((const uint8_t[]){ CTAP2_RESET }, 1), 0);
		CHECK(!get_info_client_pin());
		CHECK_EQ(pin_retries(), 8);
		CHECK_EQ(plat_set_pin(proto, "5678"), 0);
		CHECK_EQ(plat_get_token(proto, "5678", 0, NULL, token), 0);
	}
}

TEST(a_try_is_taken_before_the_pin_is_compared)
{
	uint8_t token[32];

	setup();
	CHECK_EQ(plat_set_pin(2, "1234"), 0);
	/* The store cannot write: no comparison, no token */
	mock_flash_fail_next(1000);
	CHECK_EQ(plat_get_token(2, "1234", 0, NULL, token), CTAP1_ERR_OTHER);
	mock_flash_fail_next(0);
	CHECK_EQ(pin_retries(), 8);

	/* Power fails right after the counter went down */
	{
		struct plat p;
		uint8_t henc[32];
		size_t henc_len;
		uint32_t before;

		CHECK_EQ(plat_agree(&p, 2), 0);
		pin_hash_enc(&p, "1234", henc, &henc_len);
		rq_begin(CTAP2_CLIENT_PIN);
		fido2_cbor_put_map(&rq, 4);
		fido2_cbor_put_uint(&rq, 1);
		fido2_cbor_put_uint(&rq, 2);
		fido2_cbor_put_uint(&rq, 2);
		fido2_cbor_put_uint(&rq, 5);
		fido2_cbor_put_uint(&rq, 3);
		put_cose(&rq, p.pub);
		fido2_cbor_put_uint(&rq, 6);
		fido2_cbor_put_bytes(&rq, henc, henc_len);
		before = mock_flash_ops();
		/* The first record write of the check completes, no more */
		mock_flash_cut_after(6, 0);
		rq_send();
		CHECK(mock_flash_ops() > before);
		mock_flash_power_on();
		store_init();
		power_cycle();
		CHECK_EQ(pin_retries(), 7);
	}
	CHECK_EQ(plat_get_token(2, "1234", 0, NULL, token), 0);
	CHECK_EQ(pin_retries(), 8);
}

TEST(make_credential_and_get_assertion_with_token)
{
	BOTH(proto) {
		uint8_t token[32], bad[32];
		struct mc m = mc_plain();
		struct ga g = { .rp = rp };
		struct result made, a;

		fresh();
		CHECK_EQ(plat_set_pin(proto, "1234"), 0);
		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, token), 0);
		m.token = token;
		m.proto = proto;
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(do_mc(&m, &made), 0);
		CHECK_EQ(made.flags, 0x45); /* UP, UV, AT */
		CHECK(made.sig_ok);

		/* The token was good for one touch */
		g.allow[0] = made.id;
		g.allow_len[0] = made.id_len;
		g.token = token;
		g.proto = proto;
		CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_PIN_AUTH_INVALID);
		CHECK_EQ(mock_ui_confirm_count(), 1);

		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, token), 0);
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(do_ga(&g, &a), 0);
		CHECK_EQ(a.flags, 0x05);
		CHECK(check_sig(&a, made.pub));

		/* Without one: no user verification, and it still works */
		g.token = NULL;
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(do_ga(&g, &a), 0);
		CHECK_EQ(a.flags, 0x01);
		m.token = NULL;
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(do_mc(&m, &made), 0);
		CHECK_EQ(made.flags, 0x41);

		/* A token that is not the badge's */
		CHECK_EQ(plat_get_token(proto, "1234", 0, NULL, token), 0);
		memcpy(bad, token, 32);
		bad[31] ^= 1;
		m.token = bad;
		CHECK_EQ(do_mc(&m, &made), CTAP2_ERR_PIN_AUTH_INVALID);
		g.token = bad;
		CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_PIN_AUTH_INVALID);
		/* The right token under the other protocol */
		m.token = token;
		m.proto = 3 - proto;
		CHECK_EQ(do_mc(&m, &made), CTAP2_ERR_PIN_AUTH_INVALID);
		/* And it is still good afterwards */
		m.proto = proto;
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(do_mc(&m, &made), 0);
		CHECK_EQ(made.flags, 0x45);
	}
}

TEST(get_assertion_without_touch_keeps_the_token)
{
	uint8_t token[32];
	struct mc m = mc_plain();
	struct ga g = { .rp = rp, .up = -1 };
	struct result made, a;

	setup();
	CHECK_EQ(plat_set_pin(2, "1234"), 0);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	CHECK_EQ(plat_get_token(2, "1234", 0, NULL, token), 0);
	g.allow[0] = made.id;
	g.allow_len[0] = made.id_len;
	g.token = token;
	g.proto = 2;
	/* What a platform does to look through its list before it asks */
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.flags, 0x04);
	CHECK_EQ(do_ga(&g, &a), 0);
	g.up = 1;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.flags, 0x05);
	CHECK(check_sig(&a, made.pub));
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_PIN_AUTH_INVALID);
}

TEST(token_permissions_and_rp)
{
	BOTH(proto) {
		uint8_t token[32];
		struct mc m = mc_plain();
		struct ga g = { .rp = rp, .up = -1 };
		struct result made, a;

		fresh();
		CHECK_EQ(plat_set_pin(proto, "1234"), 0);
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(do_mc(&m, &made), 0);
		g.allow[0] = made.id;
		g.allow_len[0] = made.id_len;
		g.proto = m.proto = proto;
		g.token = m.token = token;

		/* Only getAssertion allowed */
		CHECK_EQ(plat_get_token(proto, "1234", FIDO2_PERM_GA, rp, token), 0);
		CHECK_EQ(do_mc(&m, &a), CTAP2_ERR_PIN_AUTH_INVALID);
		CHECK_EQ(do_ga(&g, &a), 0);
		/* Only makeCredential allowed */
		CHECK_EQ(plat_get_token(proto, "1234", FIDO2_PERM_MC, rp, token), 0);
		CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_PIN_AUTH_INVALID);
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(do_mc(&m, &a), 0);

		/* Bound to another RP */
		CHECK_EQ(plat_get_token(proto, "1234", FIDO2_PERM_MC | FIDO2_PERM_GA,
				"other.example", token), 0);
		CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_PIN_AUTH_INVALID);
		CHECK_EQ(do_mc(&m, &a), CTAP2_ERR_PIN_AUTH_INVALID);
		/* Not bound: the first use binds it */
		CHECK_EQ(plat_get_token(proto, "1234", FIDO2_PERM_MC | FIDO2_PERM_GA,
				NULL, token), 0);
		CHECK_EQ(do_ga(&g, &a), 0);
		m.rp = "other.example";
		CHECK_EQ(do_mc(&m, &a), CTAP2_ERR_PIN_AUTH_INVALID);
		m.rp = rp;
		/* A token for credential management is none for these */
		CHECK_EQ(plat_get_token(proto, "1234", FIDO2_PERM_CM, NULL, token),
				0);
		CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_PIN_AUTH_INVALID);
		CHECK_EQ(do_mc(&m, &a), CTAP2_ERR_PIN_AUTH_INVALID);
		CHECK_EQ(mock_ui_confirm_count(), 2);
	}
}

TEST(token_lifetime)
{
	uint8_t token[32];
	struct mc m = mc_plain();
	struct ga g = { .rp = rp, .up = -1, .token = token, .proto = 2 };
	struct result made, a;

	setup();
	CHECK_EQ(plat_set_pin(2, "1234"), 0);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	g.allow[0] = made.id;
	g.allow_len[0] = made.id_len;

	/* Not used for 30 seconds */
	CHECK_EQ(plat_get_token(2, "1234", 0, NULL, token), 0);
	mock_time_advance(29999);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(plat_get_token(2, "1234", 0, NULL, token), 0);
	mock_time_advance(30000);
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_PIN_AUTH_INVALID);

	/* In use, for ten minutes */
	CHECK_EQ(plat_get_token(2, "1234", 0, NULL, token), 0);
	CHECK_EQ(do_ga(&g, &a), 0);
	mock_time_advance(599000);
	CHECK_EQ(do_ga(&g, &a), 0);
	mock_time_advance(1000);
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_PIN_AUTH_INVALID);

	/* A power cycle ends it too */
	CHECK_EQ(plat_get_token(2, "1234", 0, NULL, token), 0);
	power_cycle();
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_PIN_AUTH_INVALID);
}

TEST(discoverable_credential_needs_the_pin_once_set)
{
	uint8_t token[32];
	struct mc m = mc_plain();
	struct result made;

	setup();
	m.rk = 1;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	CHECK_EQ(plat_set_pin(1, "1234"), 0);
	CHECK_EQ(do_mc(&m, &made), CTAP2_ERR_PUAT_REQUIRED);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_EQ(plat_get_token(1, "1234", 0, NULL, token), 0);
	m.token = token;
	m.proto = 1;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	CHECK_EQ(made.flags, 0x45);
}

/* makeCredential or getAssertion with a pinUvAuthParam of length zero */
static uint8_t empty_param(uint8_t cmd)
{
	rq_begin(cmd);
	fido2_cbor_put_map(&rq, 2);
	if (cmd == CTAP2_MAKE_CREDENTIAL) {
		fido2_cbor_put_uint(&rq, 8);
		fido2_cbor_put_bytes(&rq, NULL, 0);
		fido2_cbor_put_uint(&rq, 9);
	} else {
		fido2_cbor_put_uint(&rq, 6);
		fido2_cbor_put_bytes(&rq, NULL, 0);
		fido2_cbor_put_uint(&rq, 7);
	}
	fido2_cbor_put_uint(&rq, 1);
	return rq_send();
}

TEST(empty_pin_auth_param_asks_for_a_touch)
{
	setup();
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(empty_param(CTAP2_MAKE_CREDENTIAL), CTAP2_ERR_PIN_NOT_SET);
	CHECK_STR(mock_ui_last_confirm(), "SELECT?");
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(empty_param(CTAP2_GET_ASSERTION), CTAP2_ERR_PIN_NOT_SET);
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(empty_param(CTAP2_MAKE_CREDENTIAL), CTAP2_ERR_OPERATION_DENIED);
	CHECK_EQ(empty_param(CTAP2_GET_ASSERTION), CTAP2_ERR_USER_ACTION_TIMEOUT);

	CHECK_EQ(plat_set_pin(2, "1234"), 0);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(empty_param(CTAP2_MAKE_CREDENTIAL), CTAP2_ERR_PIN_INVALID);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(empty_param(CTAP2_GET_ASSERTION), CTAP2_ERR_PIN_INVALID);
	CHECK_EQ(mock_ui_confirm_count(), 6);
	CHECK_EQ(pin_retries(), 8);
}

/* A clientPIN request from pieces, for what the helpers never send */
static uint8_t pin_raw(const char *s, size_t len)
{
	req[0] = CTAP2_CLIENT_PIN;
	memcpy(req + 1, s, len);
	return call(req, len + 1);
}

#define PIN_RAW(s) pin_raw(s, sizeof(s) - 1)

/* getPinToken or 0x09 with extra or missing members */
static uint8_t token_request(int proto, int sub, bool with_ka, bool with_hash,
		int perms, const char *rp_id)
{
	struct plat p;
	uint8_t henc[32];
	size_t henc_len;

	CHECK_EQ(plat_agree(&p, proto == 2 ? 2 : 1), 0);
	pin_hash_enc(&p, "1234", henc, &henc_len);
	rq_begin(CTAP2_CLIENT_PIN);
	fido2_cbor_put_map(&rq, (uint32_t)(2 + with_ka + with_hash +
			(perms >= 0) + (rp_id != NULL)));
	fido2_cbor_put_uint(&rq, 1);
	fido2_cbor_put_uint(&rq, (uint32_t)proto);
	fido2_cbor_put_uint(&rq, 2);
	fido2_cbor_put_uint(&rq, (uint32_t)sub);
	if (with_ka) {
		fido2_cbor_put_uint(&rq, 3);
		put_cose(&rq, p.pub);
	}
	if (with_hash) {
		fido2_cbor_put_uint(&rq, 6);
		fido2_cbor_put_bytes(&rq, henc, henc_len);
	}
	if (perms >= 0) {
		fido2_cbor_put_uint(&rq, 9);
		fido2_cbor_put_uint(&rq, (uint32_t)perms);
	}
	if (rp_id) {
		fido2_cbor_put_uint(&rq, 10);
		fido2_cbor_put_str(&rq, rp_id);
	}
	return rq_send();
}

TEST(client_pin_refusals)
{
	setup();
	CHECK_EQ(plat_set_pin(1, "1234"), 0);
	/* No subcommand, unknown ones, the ones for built-in verification */
	CHECK_EQ(PIN_RAW("\xa1\x01\x01"), CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(PIN_RAW("\xa0"), CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(PIN_RAW("\xa2\x01\x01\x02\x00"), CTAP2_ERR_INVALID_SUBCOMMAND);
	CHECK_EQ(PIN_RAW("\xa2\x01\x01\x02\x06"), CTAP2_ERR_INVALID_SUBCOMMAND);
	CHECK_EQ(PIN_RAW("\xa2\x01\x01\x02\x07"), CTAP2_ERR_INVALID_SUBCOMMAND);
	CHECK_EQ(PIN_RAW("\xa2\x01\x01\x02\x08"), CTAP2_ERR_INVALID_SUBCOMMAND);
	CHECK_EQ(PIN_RAW("\xa2\x01\x01\x02\x0a"), CTAP2_ERR_INVALID_SUBCOMMAND);
	/* No protocol, protocols that do not exist */
	CHECK_EQ(PIN_RAW("\xa1\x02\x02"), CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(PIN_RAW("\xa2\x01\x00\x02\x02"), CTAP1_ERR_INVALID_PARAMETER);
	CHECK_EQ(PIN_RAW("\xa2\x01\x03\x02\x02"), CTAP1_ERR_INVALID_PARAMETER);
	CHECK_EQ(token_request(3, 5, true, true, -1, NULL),
			CTAP1_ERR_INVALID_PARAMETER);
	/* Wrong types */
	CHECK_EQ(PIN_RAW("\xa2\x01\x41\x01\x02\x02"),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(PIN_RAW("\xa3\x01\x01\x02\x05\x03\x01"),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(PIN_RAW("\xa3\x01\x01\x02\x05\x06\x01"),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);

	/* Members missing */
	CHECK_EQ(token_request(1, 5, false, true, -1, NULL),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(token_request(1, 5, true, false, -1, NULL),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(token_request(2, 9, true, true, -1, NULL),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(PIN_RAW("\xa2\x01\x01\x02\x03"), CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(PIN_RAW("\xa2\x01\x01\x02\x04"), CTAP2_ERR_MISSING_PARAMETER);

	/* The old getPinToken takes no permissions and no RP */
	CHECK_EQ(token_request(1, 5, true, true, 3, NULL),
			CTAP1_ERR_INVALID_PARAMETER);
	CHECK_EQ(token_request(1, 5, true, true, -1, "example.com"),
			CTAP1_ERR_INVALID_PARAMETER);
	/* No permission at all; permissions the badge has nothing for */
	CHECK_EQ(token_request(2, 9, true, true, 0, NULL),
			CTAP1_ERR_INVALID_PARAMETER);
	CHECK_EQ(token_request(2, 9, true, true, FIDO2_PERM_BE, NULL),
			CTAP2_ERR_UNAUTHORIZED_PERMISSION);
	CHECK_EQ(token_request(2, 9, true, true, FIDO2_PERM_GA | FIDO2_PERM_LBW,
			NULL), CTAP2_ERR_UNAUTHORIZED_PERMISSION);
	CHECK_EQ(token_request(2, 9, true, true, FIDO2_PERM_ACFG, NULL),
			CTAP2_ERR_UNAUTHORIZED_PERMISSION);
	CHECK_EQ(token_request(2, 9, true, true, 7, "example.com"), 0);
	/* None of this has cost a try */
	CHECK_EQ(pin_retries(), 8);
}

/* setPIN with something wrong in it */
static uint8_t bad_set_pin(int proto, int what)
{
	struct plat p;
	uint8_t padded[64], enc[96], mac[32];
	size_t enc_len, mac_len, plain_len = 64;

	CHECK_EQ(plat_agree(&p, proto), 0);
	pad_pin("123456", padded);
	if (what == 1)
		plain_len = 48; /* not padded to 64 bytes */
	enc_len = plat_encrypt(&p, padded, plain_len, enc);
	mac_len = plat_auth(proto, p.shared, enc, enc_len, NULL, 0, mac);
	if (what == 2)
		mac[0] ^= 0x80;
	if (what == 3)
		mac_len = proto == 1 ? 32 : 16; /* length of the other protocol */
	if (what == 4)
		p.pub[40] ^= 1; /* a point that is not on the curve */
	rq_begin(CTAP2_CLIENT_PIN);
	fido2_cbor_put_map(&rq, 5);
	fido2_cbor_put_uint(&rq, 1);
	fido2_cbor_put_uint(&rq, (uint32_t)proto);
	fido2_cbor_put_uint(&rq, 2);
	fido2_cbor_put_uint(&rq, 3);
	fido2_cbor_put_uint(&rq, 3);
	if (what == 5) {
		/* a key agreement key without its y */
		fido2_cbor_put_map(&rq, 1);
		fido2_cbor_put_int(&rq, -2);
		fido2_cbor_put_bytes(&rq, p.pub + 1, 32);
	} else {
		put_cose(&rq, p.pub);
	}
	fido2_cbor_put_uint(&rq, 4);
	fido2_cbor_put_bytes(&rq, mac, mac_len);
	fido2_cbor_put_uint(&rq, 5);
	fido2_cbor_put_bytes(&rq, enc, enc_len);
	return rq_send();
}

TEST(set_pin_refusals)
{
	BOTH(proto) {
		fresh();
		CHECK_EQ(bad_set_pin(proto, 1), CTAP1_ERR_INVALID_PARAMETER);
		CHECK_EQ(bad_set_pin(proto, 2), CTAP2_ERR_PIN_AUTH_INVALID);
		CHECK_EQ(bad_set_pin(proto, 3), CTAP2_ERR_PIN_AUTH_INVALID);
		CHECK_EQ(bad_set_pin(proto, 4), CTAP1_ERR_INVALID_PARAMETER);
		CHECK_EQ(bad_set_pin(proto, 5), CTAP2_ERR_MISSING_PARAMETER);
		CHECK(!get_info_client_pin());
		CHECK_EQ(bad_set_pin(proto, 0), 0);
		CHECK(get_info_client_pin());
	}
}

TEST(protocol_2_ciphertexts_differ_each_time)
{
	uint8_t a[32], b[32];
	uint8_t enc_a[48];
	struct fido2_cbor_rd r;
	const uint8_t *p;
	uint16_t len;

	setup();
	CHECK_EQ(plat_set_pin(2, "1234"), 0);
	CHECK_EQ(plat_get_token(2, "1234", 0, NULL, a), 0);
	CHECK(resp_find(2, &r));
	CHECK(fido2_cbor_bytes(&r, &p, &len));
	memcpy(enc_a, p, 48);
	CHECK_EQ(plat_get_token(2, "1234", 0, NULL, b), 0);
	CHECK(resp_find(2, &r));
	CHECK(fido2_cbor_bytes(&r, &p, &len));
	/* another IV, another token */
	CHECK(memcmp(enc_a, p, 16) != 0);
	CHECK(memcmp(a, b, 32) != 0);
}

TEST_MAIN()
