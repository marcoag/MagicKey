/*
 * FIDO2: discoverable credentials, authenticatorGetNextAssertion,
 * authenticatorCredentialManagement, credProtect and hmac-secret.
 */
#include "core/fidokey.h"
#include "core/store.h"
#include "fido2_util.h"

static const char rp[] = "example.com";
static const char pin[] = "1234";

static struct mc mc_rk(const char *rp_id, const char *user)
{
	struct mc m = { .rp = rp_id, .uid = (const uint8_t *)user,
			.uid_len = strlen(user), .name = user, .display = "Display",
			.rk = 1 };

	return m;
}

/* A discoverable credential, made without PIN. */
static void make_rk(const char *rp_id, const char *user, struct result *res)
{
	struct mc m = mc_rk(rp_id, user);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, res), 0);
}

static void token_for(unsigned perms, const char *rp_id, uint8_t token[32])
{
	CHECK_EQ(plat_get_token(2, pin, perms, rp_id, token), 0);
}

/* The same once the PIN is set */
static void make_rk_pin(const char *rp_id, const char *user,
		struct result *res)
{
	struct mc m = mc_rk(rp_id, user);
	uint8_t token[32];

	token_for(FIDO2_PERM_MC, rp_id, token);
	m.token = token;
	m.proto = 2;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, res), 0);
	CHECK_EQ(res->flags & 0x04, 0x04);
}

TEST(discoverable_credential_lifecycle)
{
	struct result made, a;
	struct ga g = { .rp = rp };
	uint8_t appid[32];

	setup();
	make_rk(rp, "alice", &made);
	/* Its id is no key handle: U2F cannot use it */
	CHECK_EQ(made.id_len, 32);
	sha256(rp, strlen(rp), appid);
	CHECK(fidokey_check(appid, made.id, made.id_len) != 0);
	CHECK(made.sig_ok);
	CHECK(store_read(FIDO2_ID_RK(0), NULL, 0) != STORE_ERR_NOT_FOUND);

	/* Found without a list */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.id_len, 32);
	CHECK_MEM(a.id, made.id, 32);
	CHECK(check_sig(&a, made.pub));
	CHECK_EQ(a.flags, 0x01);
	CHECK_EQ(a.total, 0);
	/* The user id, but no names for a user that is not verified */
	CHECK(a.has_user);
	CHECK_EQ(a.uid_len, 5);
	CHECK_MEM(a.uid, "alice", 5);
	CHECK_STR(a.name, "");
	CHECK_STR(a.display, "");

	/* And with a list */
	g.allow[0] = made.id;
	g.allow_len[0] = made.id_len;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK(check_sig(&a, made.pub));
	CHECK(a.has_user);

	/* Not at another RP */
	g.rp = "example.org";
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);
	g.allow[0] = NULL;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);

	/* It survives a power cycle */
	power_cycle();
	g.rp = rp;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK(check_sig(&a, made.pub));
}

TEST(names_are_for_a_verified_user)
{
	struct result made, a;
	struct ga g = { .rp = rp, .proto = 2 };
	uint8_t token[32];

	setup();
	make_rk(rp, "alice", &made);
	CHECK_EQ(plat_set_pin(2, pin), 0);
	token_for(FIDO2_PERM_GA, rp, token);
	g.token = token;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.flags, 0x05);
	CHECK(a.has_user);
	CHECK_STR(a.name, "alice");
	CHECK_STR(a.display, "Display");
}

TEST(several_accounts_newest_first)
{
	struct result made[3], a;
	struct ga g = { .rp = rp };
	struct result other;

	setup();
	make_rk(rp, "alice", &made[0]);
	make_rk("example.org", "zed", &other);
	make_rk(rp, "bob", &made[1]);
	make_rk(rp, "carol", &made[2]);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.total, 3);
	CHECK_MEM(a.uid, "carol", 5);
	CHECK(check_sig(&a, made[2].pub));
	CHECK_EQ(do_gna(rp, &a), 0);
	CHECK_EQ(a.total, 0);
	CHECK_MEM(a.uid, "bob", 3);
	CHECK(check_sig(&a, made[1].pub));
	CHECK_EQ(a.flags, 0x01);
	CHECK_EQ(do_gna(rp, &a), 0);
	CHECK_MEM(a.uid, "alice", 5);
	CHECK(check_sig(&a, made[0].pub));
	/* One question for all three, and then it is over */
	CHECK_EQ(do_gna(rp, &a), CTAP2_ERR_NOT_ALLOWED);
	CHECK_EQ(mock_ui_confirm_count(), 5);

	/* With a list there is one answer and nothing to follow */
	g.allow[0] = made[0].id;
	g.allow_len[0] = 32;
	g.allow[1] = made[1].id;
	g.allow_len[1] = 32;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.total, 0);
	CHECK_MEM(a.uid, "alice", 5);
	CHECK_EQ(do_gna(rp, &a), CTAP2_ERR_NOT_ALLOWED);
}

TEST(get_next_assertion_rules)
{
	static const uint8_t info = CTAP2_GET_INFO;
	struct result made[3], a;
	struct ga g = { .rp = rp };

	setup();
	CHECK_EQ(do_gna(rp, &a), CTAP2_ERR_NOT_ALLOWED);
	make_rk(rp, "alice", &made[0]);
	make_rk(rp, "bob", &made[1]);
	make_rk(rp, "carol", &made[2]);

	/* 30 seconds between two commands of the sequence, not more */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	mock_time_advance(29999);
	CHECK_EQ(do_gna(rp, &a), 0);
	mock_time_advance(29999);
	CHECK_EQ(do_gna(rp, &a), 0);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	mock_time_advance(30000);
	CHECK_EQ(do_gna(rp, &a), CTAP2_ERR_NOT_ALLOWED);
	CHECK_EQ(do_gna(rp, &a), CTAP2_ERR_NOT_ALLOWED);

	/* The tick of the main loop forgets it as well */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	mock_time_advance(30000);
	fido2_tick();
	mock_time_advance(0);
	CHECK_EQ(do_gna(rp, &a), CTAP2_ERR_NOT_ALLOWED);

	/* Another command in between ends the sequence */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(call(&info, 1), 0);
	CHECK_EQ(do_gna(rp, &a), CTAP2_ERR_NOT_ALLOWED);

	/* So does a getAssertion that fails */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_OPERATION_DENIED);
	CHECK_EQ(do_gna(rp, &a), CTAP2_ERR_NOT_ALLOWED);

	/* A power cycle too */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	power_cycle();
	CHECK_EQ(do_gna(rp, &a), CTAP2_ERR_NOT_ALLOWED);
}

TEST(same_user_replaces_the_credential)
{
	struct result first, second, a;
	struct ga g = { .rp = rp };

	setup();
	make_rk(rp, "alice", &first);
	make_rk(rp, "alice", &second);
	CHECK(memcmp(first.id, second.id, 32) != 0);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.total, 0);
	CHECK_MEM(a.id, second.id, 32);
	CHECK(check_sig(&a, second.pub));
	/* The old one is gone */
	g.allow[0] = first.id;
	g.allow_len[0] = 32;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);
	/* The same user id at another RP is another account */
	make_rk("example.org", "alice", &first);
	g.allow[0] = NULL;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_MEM(a.id, second.id, 32);
}

static unsigned remaining(void)
{
	static const uint8_t cmd = CTAP2_GET_INFO;
	struct fido2_cbor_rd r;
	uint32_t n = 999;

	CHECK_EQ(call(&cmd, 1), 0);
	CHECK(resp_find(0x14, &r));
	CHECK(fido2_cbor_uint(&r, &n));
	return n;
}

TEST(the_store_of_credentials_has_an_end)
{
	struct result res, a;
	struct mc m;
	struct ga g = { .rp = "site-00.example" };
	char name[FIDO2_RK_MAX + 1][32];

	setup();
	CHECK_EQ(remaining(), FIDO2_RK_MAX);
	for (int i = 0; i <= FIDO2_RK_MAX; i++)
		snprintf(name[i], sizeof(name[i]), "site-%02d.example", i);
	for (int i = 0; i < FIDO2_RK_MAX; i++) {
		make_rk(name[i], "user", &res);
		CHECK_EQ(remaining(), (unsigned)(FIDO2_RK_MAX - 1 - i));
	}
	m = mc_rk(name[FIDO2_RK_MAX], "user");
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), CTAP2_ERR_KEY_STORE_FULL);
	/* Replacing one still works, and so do the other kind */
	make_rk(name[3], "user", &res);
	m.rk = 0;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), 0);
	CHECK_EQ(res.id_len, 65);
	/* All are there */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	g.rp = name[FIDO2_RK_MAX - 1];
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
}

TEST(a_full_store_is_reported)
{
	static uint8_t big[2000];
	struct result res;
	struct mc m = mc_rk(rp, "alice");
	unsigned n = 0;

	setup();
	/* Master secret and counter are in place after this */
	make_rk(rp, "zoe", &res);
	/* Someone else fills the store to the brim */
	while (n < 200 && store_write(STORE_ID(STORE_OWNER_OATH, n), big,
			sizeof(big)) == 0)
		n++;
	while (n < 200 && store_write(STORE_ID(STORE_OWNER_OATH, n), big,
			64) == 0)
		n++;
	CHECK(n < 200);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), CTAP2_ERR_KEY_STORE_FULL);
	CHECK_EQ(remaining(), FIDO2_RK_MAX - 1);
	/* A key handle needs no room */
	m.rk = 0;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), 0);

	/* A store that cannot write at all */
	mock_reset();
	setup();
	m.rk = 1;
	mock_flash_fail_next(100000);
	mock_ui_push_answer(UI_YES);
	CHECK(do_mc(&m, &res) != 0);
	mock_flash_fail_next(0);
	CHECK_EQ(remaining(), FIDO2_RK_MAX);
}

TEST(long_names_are_cut_at_a_character)
{
	/* 62 letters and a two-byte and a three-byte character */
	static const char name[] =
		"0123456789012345678901234567890123456789012345678901234567890"
		"1\xc3\xa9\xe2\x82\xac";
	static const char display[] =
		"0123456789012345678901234567890123456789012345678901234567890"
		"\xe2\x82\xac\xe2\x82\xac";
	struct mc m = mc_rk(rp, "alice");
	struct ga g = { .rp = rp, .proto = 2 };
	struct result made, a;
	uint8_t token[32];

	setup();
	m.name = name;
	m.display = display;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	CHECK_EQ(plat_set_pin(2, pin), 0);
	token_for(FIDO2_PERM_GA, NULL, token);
	g.token = token;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(strlen(a.name), 64);
	CHECK(memcmp(a.name, name, 64) == 0);
	/* The second euro sign would end at byte 67: left out whole */
	CHECK_EQ(strlen(a.display), 64);
	CHECK(memcmp(a.display, display, 64) == 0);

	m.display = "0123456789012345678901234567890123456789012345678901234567"
			"8901\xe2\x82\xac";
	mock_ui_push_answer(UI_YES);
	token_for(FIDO2_PERM_MC, NULL, token);
	m.token = token;
	m.proto = 2;
	CHECK_EQ(do_mc(&m, &made), 0);
	token_for(FIDO2_PERM_GA, NULL, token);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(strlen(a.display), 62);
}

/* credProtect */

static unsigned cred_protect_of(const struct result *res)
{
	struct fido2_cbor_rd r;
	uint32_t v = 0;

	if (!res->ext)
		return 0;
	fido2_cbor_rd_init(&r, res->ext, res->ext_len);
	if (!map_find(&r, "credProtect"))
		return 0;
	CHECK(fido2_cbor_uint(&r, &v));
	return v;
}

TEST(cred_protect_on_discoverable_credentials)
{
	struct result made[4], a;
	struct ga g = { .rp = rp, .proto = 2 };
	struct mc m;
	uint8_t token[32];
	static const char *const user[] = { "", "one", "two", "three" };

	setup();
	for (unsigned level = 1; level <= 3; level++) {
		m = mc_rk(rp, user[level]);
		m.cred_protect = level;
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(do_mc(&m, &made[level]), 0);
		CHECK_EQ(made[level].flags, 0xc1);
		CHECK_EQ(cred_protect_of(&made[level]), level);
		CHECK_MEM(made[level].ext, "\xa1\x6b" "credProtect", 13);
	}
	CHECK_EQ(plat_set_pin(2, pin), 0);

	/* Without verification and without a list: only level 1 */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.total, 0);
	CHECK_MEM(a.id, made[1].id, 32);
	/* Level 2 when it is named */
	g.allow[0] = made[2].id;
	g.allow_len[0] = 32;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_MEM(a.id, made[2].id, 32);
	/* Level 3 not even then, and no question that would give it away */
	g.allow[0] = made[3].id;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);
	CHECK_EQ(mock_ui_confirm_count(), 5);

	/* A verified user gets all three */
	token_for(FIDO2_PERM_GA, rp, token);
	g.token = token;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_MEM(a.id, made[3].id, 32);
	CHECK(check_sig(&a, made[3].pub));
	g.allow[0] = NULL;
	token_for(FIDO2_PERM_GA, rp, token);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.total, 3);
	CHECK_MEM(a.id, made[3].id, 32);
	CHECK_EQ(do_gna(rp, &a), 0);
	CHECK_MEM(a.id, made[2].id, 32);
	CHECK_EQ(a.flags, 0x05);
	CHECK_STR(a.name, "two");

	/* excludeList: level 3 stays hidden from who is not verified */
	m = mc_rk(rp, "four");
	m.rk = 0;
	m.excl[0] = made[3].id;
	m.excl_len[0] = 32;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &a), 0);
	token_for(FIDO2_PERM_MC, rp, token);
	m.token = token;
	m.proto = 2;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &a), CTAP2_ERR_CREDENTIAL_EXCLUDED);
	m.token = NULL;
	m.excl[0] = made[2].id;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &a), CTAP2_ERR_CREDENTIAL_EXCLUDED);
}

TEST(cred_protect_on_key_handles)
{
	struct result made;
	struct mc m = mc_rk(rp, "alice");

	setup();
	m.rk = 0;
	/* Levels 1 and 2 hold for a key handle as it is */
	m.cred_protect = 2;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	CHECK_EQ(cred_protect_of(&made), 2);
	CHECK_EQ(made.id_len, 65);
	/* Level 3 cannot be kept, so it is not claimed */
	m.cred_protect = 3;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	CHECK_EQ(cred_protect_of(&made), 0);
	CHECK_EQ(made.flags, 0x41);
	CHECK(made.ext == NULL);
}

/* hmac-secret */

/* What the platform expects: HMAC of the salt under CredRandom is stable */
static void hmac_round(int proto, bool rk, bool with_pin)
{
	struct mc m = mc_rk(rp, "alice");
	struct ga g = { .rp = rp };
	struct result made, a;
	struct plat p;
	uint8_t salts[64], out1[64], out2[64], out3[64];
	uint8_t token[32];

	for (int i = 0; i < 64; i++)
		salts[i] = (uint8_t)(i * 3 + 1);
	m.rk = rk;
	m.hmac = true;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	CHECK_EQ(made.flags, 0xc1);
	CHECK_EQ(made.ext_len, 14);
	CHECK_MEM(made.ext, "\xa1\x6b" "hmac-secret" "\xf5", 14);
	if (with_pin)
		CHECK_EQ(plat_set_pin(proto, pin), 0);

	g.allow[0] = made.id;
	g.allow_len[0] = made.id_len;
	g.salts = salts;

	/* One salt */
	CHECK_EQ(plat_agree(&p, proto), 0);
	g.hm = &p;
	g.salts_len = 32;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.flags, 0x81);
	CHECK(check_sig(&a, made.pub));
	CHECK_EQ(hmac_result(&a, &p, out1), 32);

	/* Two salts, with a new key agreement: the first output is the same */
	CHECK_EQ(plat_agree(&p, proto), 0);
	g.salts_len = 64;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(hmac_result(&a, &p, out2), 64);
	CHECK_MEM(out2, out1, 32);
	CHECK(memcmp(out2, out2 + 32, 32) != 0);
	CHECK(memcmp(out2, salts, 32) != 0);

	/* The salts swapped give the outputs swapped */
	for (int i = 0; i < 32; i++) {
		uint8_t t = salts[i];

		salts[i] = salts[i + 32];
		salts[i + 32] = t;
	}
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(hmac_result(&a, &p, out3), 64);
	CHECK_MEM(out3, out2 + 32, 32);
	CHECK_MEM(out3 + 32, out2, 32);

	/* It survives a power cycle */
	power_cycle();
	CHECK_EQ(plat_agree(&p, proto), 0);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(hmac_result(&a, &p, out1), 64);
	CHECK_MEM(out1, out3, 64);

	if (with_pin) {
		/* A verified user gets another secret, and always the same */
		CHECK_EQ(plat_get_token(proto, pin, 0, NULL, token), 0);
		g.token = token;
		g.proto = proto;
		CHECK_EQ(plat_agree(&p, proto), 0);
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(do_ga(&g, &a), 0);
		CHECK_EQ(a.flags, 0x85);
		CHECK_EQ(hmac_result(&a, &p, out2), 64);
		CHECK(memcmp(out2, out3, 32) != 0);
		CHECK(memcmp(out2 + 32, out3 + 32, 32) != 0);

		CHECK_EQ(plat_get_token(proto, pin, 0, NULL, token), 0);
		CHECK_EQ(plat_agree(&p, proto), 0);
		mock_ui_push_answer(UI_YES);
		CHECK_EQ(do_ga(&g, &a), 0);
		CHECK_EQ(hmac_result(&a, &p, out1), 64);
		CHECK_MEM(out1, out2, 64);
		g.token = NULL;
	}

	/* Another credential, another secret */
	m.uid = (const uint8_t *)"bob";
	m.uid_len = 3;
	if (with_pin && rk) {
		CHECK_EQ(plat_get_token(proto, pin, 0, NULL, token), 0);
		m.token = token;
		m.proto = proto;
	}
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	g.allow[0] = made.id;
	g.allow_len[0] = made.id_len;
	CHECK_EQ(plat_agree(&p, proto), 0);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(hmac_result(&a, &p, out1), 64);
	CHECK(memcmp(out1, out3, 32) != 0);
}

TEST(hmac_secret)
{
	for (int proto = 1; proto <= 2; proto++) {
		for (int rk = 0; rk <= 1; rk++) {
			for (int with_pin = 0; with_pin <= 1; with_pin++) {
				mock_reset();
				setup();
				hmac_round(proto, rk, with_pin);
			}
		}
	}
}

TEST(hmac_secret_refusals)
{
	struct mc m = mc_rk(rp, "alice");
	struct ga g = { .rp = rp };
	struct result made, a;
	struct plat p;
	uint8_t salts[64] = { 1, 2, 3 };
	uint8_t out[64];
	int asked;

	setup();
	m.hmac = true;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	asked = mock_ui_confirm_count();
	CHECK_EQ(plat_agree(&p, 2), 0);
	g.hm = &p;
	g.salts = salts;

	/* Not without the user */
	g.salts_len = 32;
	g.up = -1;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_UNSUPPORTED_OPTION);
	g.up = 0;
	/* Salts of 16 and of 48 bytes */
	g.salts_len = 16;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), CTAP1_ERR_INVALID_PARAMETER);
	g.salts_len = 48;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), CTAP1_ERR_INVALID_PARAMETER);
	/* A saltAuth that does not fit */
	g.salts_len = 32;
	g.hm_bad_auth = true;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_PIN_AUTH_INVALID);
	g.hm_bad_auth = false;
	CHECK_EQ(mock_ui_confirm_count(), asked + 3);

	/* A credential made without the extension gets an output all the same */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(hmac_result(&a, &p, out), 32);

	/* The extension in a makeCredential set to false: no output */
	m.uid = (const uint8_t *)"bob";
	m.uid_len = 3;
	build_mc(&m);
	rq.p[-1] = 0xf4; /* the last byte is the true of hmac-secret */
	CHECK_EQ(req[0], CTAP2_MAKE_CREDENTIAL);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(rq_send(), 0);
}

TEST(hmac_secret_in_get_next_assertion)
{
	struct result made[2], a;
	struct mc m;
	struct ga g = { .rp = rp };
	struct plat p;
	uint8_t salts[32] = { 9, 8, 7 };
	uint8_t first[64], second[64], again[64];

	setup();
	m = mc_rk(rp, "alice");
	m.hmac = true;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made[0]), 0);
	m = mc_rk(rp, "bob");
	m.hmac = true;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made[1]), 0);

	CHECK_EQ(plat_agree(&p, 2), 0);
	g.hm = &p;
	g.salts = salts;
	g.salts_len = 32;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.total, 2);
	CHECK_MEM(a.id, made[1].id, 32);
	CHECK_EQ(hmac_result(&a, &p, first), 32);
	CHECK_EQ(do_gna(rp, &a), 0);
	CHECK_MEM(a.id, made[0].id, 32);
	CHECK_EQ(a.flags, 0x81);
	CHECK(check_sig(&a, made[0].pub));
	CHECK_EQ(hmac_result(&a, &p, second), 32);
	CHECK(memcmp(first, second, 32) != 0);

	/* Each is what its credential gives when asked for alone */
	g.allow[0] = made[0].id;
	g.allow_len[0] = 32;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(hmac_result(&a, &p, again), 32);
	CHECK_MEM(again, second, 32);
}

/* authenticatorCredentialManagement */

/*
 * Sends a subcommand; params is the encoded subCommandParams or NULL.
 * token NULL: without pinUvAuthParam.
 */
static uint8_t cm(unsigned sub, const uint8_t *params, size_t params_len,
		const uint8_t *token)
{
	uint8_t msg[256], mac[32];

	msg[0] = (uint8_t)sub;
	if (params)
		memcpy(msg + 1, params, params_len);
	rq_begin(CTAP2_CREDENTIAL_MANAGEMENT);
	fido2_cbor_put_map(&rq, (uint32_t)(1 + (params != NULL) +
			(token ? 2 : 0)));
	fido2_cbor_put_uint(&rq, 1);
	fido2_cbor_put_uint(&rq, sub);
	if (params) {
		fido2_cbor_put_uint(&rq, 2);
		fido2_cbor_put_raw(&rq, params, params_len);
	}
	if (token) {
		hmac256(token, 32, msg, 1 + (params ? params_len : 0), NULL, 0,
				mac);
		fido2_cbor_put_uint(&rq, 3);
		fido2_cbor_put_uint(&rq, 2);
		fido2_cbor_put_uint(&rq, 4);
		fido2_cbor_put_bytes(&rq, mac, 32);
	}
	return rq_send();
}

static size_t params_rp(const char *rp_id, uint8_t *out)
{
	struct fido2_cbor_wr w;
	uint8_t h[32];

	sha256(rp_id, strlen(rp_id), h);
	fido2_cbor_wr_init(&w, out, 64);
	fido2_cbor_put_map(&w, 1);
	fido2_cbor_put_uint(&w, 1);
	fido2_cbor_put_bytes(&w, h, 32);
	return (size_t)(w.p - out);
}

static size_t params_cred(const uint8_t *id, size_t id_len, const char *name,
		const char *uid, uint8_t *out)
{
	struct fido2_cbor_wr w;

	fido2_cbor_wr_init(&w, out, 200);
	fido2_cbor_put_map(&w, uid ? 2 : 1);
	fido2_cbor_put_uint(&w, 2);
	fido2_cbor_put_map(&w, 2);
	fido2_cbor_put_str(&w, "id");
	fido2_cbor_put_bytes(&w, id, id_len);
	fido2_cbor_put_str(&w, "type");
	fido2_cbor_put_str(&w, "public-key");
	if (uid) {
		fido2_cbor_put_uint(&w, 3);
		fido2_cbor_put_map(&w, name ? 2 : 1);
		fido2_cbor_put_str(&w, "id");
		fido2_cbor_put_bytes(&w, (const uint8_t *)uid, strlen(uid));
		if (name) {
			fido2_cbor_put_str(&w, "name");
			fido2_cbor_put_str(&w, name);
		}
	}
	return (size_t)(w.p - out);
}

static uint32_t resp_uint(uint32_t key)
{
	struct fido2_cbor_rd r;
	uint32_t v = 0xffff;

	CHECK(resp_find(key, &r));
	CHECK(fido2_cbor_uint(&r, &v));
	return v;
}

/* The rp id of an enumerateRPs response, checked against its hash */
static void resp_rp(char *out, size_t max)
{
	struct fido2_cbor_rd r;
	const uint8_t *p, *hash;
	uint16_t len, hash_len;
	uint8_t h[32];

	out[0] = 0;
	CHECK(resp_find(3, &r));
	CHECK(map_find(&r, "id"));
	CHECK(fido2_cbor_text(&r, &p, &len));
	CHECK(len < max);
	memcpy(out, p, len);
	out[len] = 0;
	CHECK(resp_find(4, &r));
	CHECK(fido2_cbor_bytes(&r, &hash, &hash_len));
	CHECK_EQ(hash_len, 32);
	sha256(p, len, h);
	CHECK_MEM(hash, h, 32);
}

/* The parts of an enumerateCredentials response */
static void resp_cred(struct result *res, unsigned *cred_protect)
{
	struct fido2_cbor_rd r, u;
	const uint8_t *p;
	uint16_t len;
	uint32_t v;

	memset(res, 0, sizeof(*res));
	CHECK(resp_find(6, &r));
	u = r;
	CHECK(map_find(&u, "id"));
	CHECK(fido2_cbor_bytes(&u, &p, &len));
	memcpy(res->uid, p, len);
	res->uid_len = len;
	u = r;
	if (map_find(&u, "name")) {
		CHECK(fido2_cbor_text(&u, &p, &len));
		memcpy(res->name, p, len);
	}
	u = r;
	if (map_find(&u, "displayName")) {
		CHECK(fido2_cbor_text(&u, &p, &len));
		memcpy(res->display, p, len);
	}
	CHECK(resp_find(7, &r));
	u = r;
	CHECK(map_find(&u, "type"));
	CHECK(fido2_cbor_text_is(&u, "public-key"));
	CHECK(map_find(&r, "id"));
	CHECK(fido2_cbor_bytes(&r, &p, &len));
	CHECK_EQ(len, 32);
	memcpy(res->id, p, len);
	res->id_len = len;
	CHECK(resp_find(8, &r));
	CHECK_EQ(read_cose(&r, res->pub), -7);
	CHECK(resp_find(10, &r));
	CHECK(fido2_cbor_uint(&r, &v));
	*cred_protect = v;
}

TEST(credential_management_byte_for_byte)
{
	uint8_t token[32], mac[32];
	static const uint8_t sub = 0x01;
	static const uint8_t want[] = { 0x00, 0xa2, 0x01, 0x00, 0x02, 0x18,
			FIDO2_RK_MAX };

	setup();
	CHECK_EQ(plat_set_pin(2, pin), 0);
	token_for(FIDO2_PERM_CM, NULL, token);
	hmac256(token, 32, &sub, 1, NULL, 0, mac);
	/* {1: 1, 3: 2, 4: mac} */
	memcpy(req, "\x0a\xa3\x01\x01\x03\x02\x04\x58\x20", 9);
	memcpy(req + 9, mac, 32);
	CHECK_EQ(call(req, 41), 0);
	CHECK_EQ(resp_len, sizeof(want));
	CHECK_MEM(resp, want, sizeof(want));
}

TEST(credential_management_enumerates)
{
	struct result a1, a2, b1, c1, got;
	uint8_t token[32], par[64];
	char seen[3][80];
	unsigned cp;
	size_t n;
	struct mc m;

	setup();
	make_rk("a.example", "alice", &a1);
	make_rk("b.example", "bob", &b1);
	make_rk("a.example", "anna", &a2);
	m = mc_rk("c.example", "carol");
	m.cred_protect = 3;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &c1), 0);
	CHECK_EQ(plat_set_pin(2, pin), 0);
	token_for(FIDO2_PERM_CM, NULL, token);

	CHECK_EQ(cm(1, NULL, 0, token), 0);
	CHECK_EQ(resp_uint(1), 4);
	CHECK_EQ(resp_uint(2), FIDO2_RK_MAX - 4);

	/* Three RPs, each once */
	CHECK_EQ(cm(2, NULL, 0, token), 0);
	CHECK_EQ(resp_uint(5), 3);
	resp_rp(seen[0], sizeof(seen[0]));
	CHECK_EQ(cm(3, NULL, 0, NULL), 0);
	resp_rp(seen[1], sizeof(seen[1]));
	CHECK_EQ(cm(3, NULL, 0, NULL), 0);
	resp_rp(seen[2], sizeof(seen[2]));
	CHECK_EQ(cm(3, NULL, 0, NULL), CTAP2_ERR_NOT_ALLOWED);
	CHECK_STR(seen[0], "a.example");
	CHECK_STR(seen[1], "b.example");
	CHECK_STR(seen[2], "c.example");

	/* The two credentials of the first, with all there is to know */
	n = params_rp("a.example", par);
	CHECK_EQ(cm(4, par, n, token), 0);
	CHECK_EQ(resp_uint(9), 2);
	resp_cred(&got, &cp);
	CHECK_MEM(got.id, a1.id, 32);
	CHECK_MEM(got.pub, a1.pub, 65);
	CHECK_MEM(got.uid, "alice", 5);
	CHECK_STR(got.name, "alice");
	CHECK_STR(got.display, "Display");
	CHECK_EQ(cp, 1);
	CHECK_EQ(cm(5, NULL, 0, NULL), 0);
	resp_cred(&got, &cp);
	CHECK_MEM(got.id, a2.id, 32);
	CHECK_MEM(got.pub, a2.pub, 65);
	CHECK_STR(got.name, "anna");
	CHECK_EQ(cm(5, NULL, 0, NULL), CTAP2_ERR_NOT_ALLOWED);

	n = params_rp("c.example", par);
	CHECK_EQ(cm(4, par, n, token), 0);
	CHECK_EQ(resp_uint(9), 1);
	resp_cred(&got, &cp);
	CHECK_MEM(got.id, c1.id, 32);
	CHECK_EQ(cp, 3);
	CHECK_EQ(cm(5, NULL, 0, NULL), CTAP2_ERR_NOT_ALLOWED);

	n = params_rp("none.example", par);
	CHECK_EQ(cm(4, par, n, token), CTAP2_ERR_NO_CREDENTIALS);

	/* A sequence ends after 30 seconds, and with another command */
	CHECK_EQ(cm(2, NULL, 0, token), 0);
	mock_time_advance(30000);
	CHECK_EQ(cm(3, NULL, 0, NULL), CTAP2_ERR_NOT_ALLOWED);
	token_for(FIDO2_PERM_CM, NULL, token);
	CHECK_EQ(cm(2, NULL, 0, token), 0);
	CHECK_EQ(cm(1, NULL, 0, token), 0);
	CHECK_EQ(cm(3, NULL, 0, NULL), CTAP2_ERR_NOT_ALLOWED);
	/* The next of one kind does not continue the other */
	CHECK_EQ(cm(2, NULL, 0, token), 0);
	CHECK_EQ(cm(5, NULL, 0, NULL), CTAP2_ERR_NOT_ALLOWED);
}

TEST(credential_management_deletes_and_updates)
{
	struct result a1, a2, a, got;
	struct ga g = { .rp = rp };
	uint8_t token[32], par[200];
	uint8_t unknown[32] = { 1 };
	unsigned cp;
	size_t n;

	setup();
	make_rk(rp, "alice", &a1);
	make_rk(rp, "anna", &a2);
	CHECK_EQ(plat_set_pin(2, pin), 0);
	token_for(FIDO2_PERM_CM, NULL, token);

	/* updateUserInformation: the names change, the user id must not */
	n = params_cred(a1.id, 32, "alice@new", "alice", par);
	CHECK_EQ(cm(7, par, n, token), 0);
	CHECK_EQ(resp_len, 1);
	n = params_cred(a1.id, 32, "x", "other", par);
	CHECK_EQ(cm(7, par, n, token), CTAP1_ERR_INVALID_PARAMETER);
	n = params_cred(unknown, 32, "x", "alice", par);
	CHECK_EQ(cm(7, par, n, token), CTAP2_ERR_NO_CREDENTIALS);
	n = params_cred(a1.id, 32, NULL, NULL, par);
	CHECK_EQ(cm(7, par, n, token), CTAP2_ERR_MISSING_PARAMETER);
	n = params_rp(rp, par);
	CHECK_EQ(cm(4, par, n, token), 0);
	resp_cred(&got, &cp);
	CHECK_MEM(got.id, a1.id, 32);
	CHECK_STR(got.name, "alice@new");
	CHECK_STR(got.display, "");
	CHECK_MEM(got.pub, a1.pub, 65);

	/* deleteCredential */
	n = params_cred(unknown, 32, NULL, NULL, par);
	CHECK_EQ(cm(6, par, n, token), CTAP2_ERR_NO_CREDENTIALS);
	n = params_cred(a1.id, 31, NULL, NULL, par);
	CHECK_EQ(cm(6, par, n, token), CTAP2_ERR_NO_CREDENTIALS);
	n = params_cred(a1.id, 32, NULL, NULL, par);
	CHECK_EQ(cm(6, par, n, token), 0);
	CHECK_EQ(resp_len, 1);
	CHECK_EQ(cm(6, par, n, token), CTAP2_ERR_NO_CREDENTIALS);
	CHECK_EQ(cm(1, NULL, 0, token), 0);
	CHECK_EQ(resp_uint(1), 1);

	/* It is dead: not found, and not usable when named either */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.total, 0);
	CHECK_MEM(a.id, a2.id, 32);
	g.allow[0] = a1.id;
	g.allow_len[0] = 32;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);
	/* Its key handle is on the badge no more */
	CHECK(!mock_flash_contains(a1.id, 32));

	n = params_cred(a2.id, 32, NULL, NULL, par);
	CHECK_EQ(cm(6, par, n, token), 0);
	CHECK_EQ(cm(2, NULL, 0, token), CTAP2_ERR_NO_CREDENTIALS);
	g.allow[0] = NULL;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);
}

TEST(credential_management_needs_its_token)
{
	struct result a1;
	uint8_t token[32], bad[32], par[200];
	size_t n;

	setup();
	make_rk(rp, "alice", &a1);
	n = params_cred(a1.id, 32, NULL, NULL, par);
	/* Without a PIN there is no way in */
	CHECK_EQ(cm(1, NULL, 0, NULL), CTAP2_ERR_PUAT_REQUIRED);
	CHECK_EQ(cm(6, par, n, NULL), CTAP2_ERR_PUAT_REQUIRED);
	CHECK_EQ(plat_set_pin(2, pin), 0);
	CHECK_EQ(cm(1, NULL, 0, NULL), CTAP2_ERR_PUAT_REQUIRED);
	CHECK_EQ(cm(2, NULL, 0, NULL), CTAP2_ERR_PUAT_REQUIRED);
	CHECK_EQ(cm(4, par, n, NULL), CTAP2_ERR_PUAT_REQUIRED);
	CHECK_EQ(cm(6, par, n, NULL), CTAP2_ERR_PUAT_REQUIRED);

	/* A token without the permission */
	token_for(FIDO2_PERM_MC | FIDO2_PERM_GA, NULL, token);
	CHECK_EQ(cm(1, NULL, 0, token), CTAP2_ERR_PIN_AUTH_INVALID);
	CHECK_EQ(plat_get_token(2, pin, 0, NULL, token), 0);
	CHECK_EQ(cm(6, par, n, token), CTAP2_ERR_PIN_AUTH_INVALID);
	/* A wrong token */
	token_for(FIDO2_PERM_CM, NULL, token);
	memcpy(bad, token, 32);
	bad[0] ^= 1;
	CHECK_EQ(cm(1, NULL, 0, bad), CTAP2_ERR_PIN_AUTH_INVALID);
	CHECK_EQ(cm(6, par, n, bad), CTAP2_ERR_PIN_AUTH_INVALID);
	/* The parameters are part of what is signed */
	CHECK_EQ(cm(6, par, n, token), 0);
	make_rk_pin(rp, "alice", &a1);
	token_for(FIDO2_PERM_CM, NULL, token);
	n = params_cred(a1.id, 32, NULL, NULL, par);
	cm(6, par, n, token);
	/* resend with one byte of the id changed, the MAC as it was */
	make_rk_pin(rp, "bob", &a1);
	token_for(FIDO2_PERM_CM, NULL, token);
	n = params_cred(a1.id, 32, NULL, NULL, par);
	{
		uint8_t msg[256], mac[32];

		msg[0] = 6;
		memcpy(msg + 1, par, n);
		hmac256(token, 32, msg, 1 + n, NULL, 0, mac);
		par[10] ^= 1;
		rq_begin(CTAP2_CREDENTIAL_MANAGEMENT);
		fido2_cbor_put_map(&rq, 4);
		fido2_cbor_put_uint(&rq, 1);
		fido2_cbor_put_uint(&rq, 6);
		fido2_cbor_put_uint(&rq, 2);
		fido2_cbor_put_raw(&rq, par, n);
		fido2_cbor_put_uint(&rq, 3);
		fido2_cbor_put_uint(&rq, 2);
		fido2_cbor_put_uint(&rq, 4);
		fido2_cbor_put_bytes(&rq, mac, 32);
		CHECK_EQ(rq_send(), CTAP2_ERR_PIN_AUTH_INVALID);
	}

	/* A token bound to an RP manages that RP only */
	make_rk_pin("other.example", "olaf", &a1);
	token_for(FIDO2_PERM_CM, rp, token);
	CHECK_EQ(cm(1, NULL, 0, token), CTAP2_ERR_PIN_AUTH_INVALID);
	CHECK_EQ(cm(2, NULL, 0, token), CTAP2_ERR_PIN_AUTH_INVALID);
	n = params_rp("other.example", par);
	CHECK_EQ(cm(4, par, n, token), CTAP2_ERR_PIN_AUTH_INVALID);
	n = params_cred(a1.id, 32, NULL, NULL, par);
	CHECK_EQ(cm(6, par, n, token), CTAP2_ERR_PIN_AUTH_INVALID);
	n = params_rp(rp, par);
	CHECK_EQ(cm(4, par, n, token), 0);

	/* Subcommands that do not exist, and members missing */
	token_for(FIDO2_PERM_CM, NULL, token);
	CHECK_EQ(cm(0, NULL, 0, token), CTAP2_ERR_INVALID_SUBCOMMAND);
	CHECK_EQ(cm(8, NULL, 0, token), CTAP2_ERR_INVALID_SUBCOMMAND);
	CHECK_EQ(cm(4, NULL, 0, token), CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(cm(6, NULL, 0, token), CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(cm(4, (const uint8_t *)"\xa0", 1, token),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(cm(6, (const uint8_t *)"\xa0", 1, token),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(call((const uint8_t *)"\x0a\xa0", 2),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(mock_ui_confirm_count(), 4);
}

TEST(reset_removes_everything)
{
	struct result made, a;
	struct mc m = mc_rk(rp, "alice");
	struct ga g = { .rp = rp };
	uint8_t token[32];

	setup();
	m.hmac = true;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	make_rk("b.example", "bob", &a);
	CHECK_EQ(plat_set_pin(2, pin), 0);
	token_for(FIDO2_PERM_CM, NULL, token);

	power_cycle();
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call((const uint8_t[]){ CTAP2_RESET }, 1), 0);
	for (unsigned id = 0; id < 256; id++)
		CHECK_EQ(store_read(STORE_ID(STORE_OWNER_FIDO2, id), NULL, 0),
				STORE_ERR_NOT_FOUND);
	CHECK(!mock_flash_contains(made.id, 32));
	CHECK_EQ(remaining(), FIDO2_RK_MAX);
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);
	g.allow[0] = made.id;
	g.allow_len[0] = 32;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);
	CHECK_EQ(pin_retries(), 8);
	CHECK_EQ(cm(1, NULL, 0, token), CTAP2_ERR_PIN_AUTH_INVALID);
}

TEST_MAIN()
