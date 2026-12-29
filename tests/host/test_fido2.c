/*
 * FIDO2 without a PIN: authenticatorGetInfo, credentials that are not
 * discoverable, user presence, authenticatorSelection and
 * authenticatorReset.
 */
#include "core/counter.h"
#include "core/fidokey.h"
#include "core/store.h"
#include "fido2_util.h"

static const uint8_t uid[] = { 0x75, 0x73, 0x65, 0x72, 0x2d, 0x31 };
static const char rp[] = "example.com";

static struct mc mc_plain(void)
{
	struct mc m = { .rp = rp, .uid = uid, .uid_len = sizeof(uid),
			.name = "alice", .display = "Alice A." };

	return m;
}

/* A credential for rp, made with the user saying yes. */
static void make(struct result *res)
{
	struct mc m = mc_plain();

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, res), 0);
}

static struct ga ga_for(const struct result *made)
{
	struct ga g = { .rp = rp };

	g.allow[0] = made->id;
	g.allow_len[0] = made->id_len;
	return g;
}

TEST(get_info_byte_for_byte)
{
	static const char want[] =
		"\x00\xac"
		"\x01\x82\x68" "FIDO_2_0" "\x68" "FIDO_2_1"
		"\x02\x82\x6b" "credProtect" "\x6b" "hmac-secret"
		"\x03\x50\x58\x5d\x2d\x03\x18\xea\x0e\x90"
		"\xf1\x61\x9e\x61\x42\x82\x14\xcd"
		"\x04\xa6\x62" "rk" "\xf5\x62" "up" "\xf5\x68" "credMgmt" "\xf5"
		"\x69" "clientPin" "\xf4\x6e" "pinUvAuthToken" "\xf5"
		"\x70" "makeCredUvNotRqd" "\xf5"
		"\x05\x19\x04\xb0"
		"\x06\x82\x02\x01"
		"\x07\x08"
		"\x08\x18\x41"
		"\x09\x81\x63" "usb"
		"\x0a\x81\xa2\x63" "alg" "\x26\x64" "type" "\x6a" "public-key"
		"\x0d\x04"
		"\x14\x18\x18";
	static const uint8_t cmd = CTAP2_GET_INFO;
	struct fido2_cbor_rd r;

	setup();
	/* As if the firmware had no U2F feature */
	ctaphid_capabilities |= CTAPHID_CAP_NMSG;
	CHECK_EQ(call(&cmd, 1), 0);
	CHECK_EQ(resp_len, sizeof(want) - 1);
	CHECK_MEM(resp, want, sizeof(want) - 1);
	CHECK_EQ(mock_ui_confirm_count(), 0);

	/* With it, U2F_V2 comes first */
	ctaphid_capabilities &= (uint8_t)~CTAPHID_CAP_NMSG;
	CHECK_EQ(call(&cmd, 1), 0);
	CHECK_EQ(resp_len, sizeof(want) - 1 + 7);
	CHECK_MEM(resp, "\x00\xac\x01\x83\x66" "U2F_V2" "\x68" "FIDO_2_0", 20);
	fido2_cbor_rd_init(&r, resp + 1, (size_t)resp_len - 1);
	CHECK(fido2_cbor_skip(&r) && r.p == r.end);
}

TEST(make_credential_byte_for_byte)
{
	/* The request as a platform sends it, written out */
	static const char request[] =
		"\x01\xa4"
		"\x01\x58\x20"
		"\x68\x71\x34\x96\x82\x22\xec\x17\x20\x2e\x42\x50\x5f\x8e\xd2\xb1"
		"\x6a\xe2\x2f\x16\xbb\x05\xb8\x8c\x25\xdb\x9e\x60\x26\x45\xf1\x41"
		"\x02\xa2\x62" "id" "\x6b" "example.com" "\x64" "name" "\x64" "Acme"
		"\x03\xa3\x62" "id" "\x46" "user-1" "\x64" "name" "\x65" "alice"
		"\x6b" "displayName" "\x68" "Alice A."
		"\x04\x82"
		"\xa2\x63" "alg" "\x38\x24\x64" "type" "\x6a" "public-key"
		"\xa2\x63" "alg" "\x26\x64" "type" "\x6a" "public-key";
	static const char head[] = "\x00\xa3\x01\x66" "packed" "\x02\x58\xc5";
	uint8_t h[32], pub[65];
	const uint8_t *ad = resp + sizeof(head) - 1;

	setup();
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call((const uint8_t *)request, sizeof(request) - 1), 0);
	CHECK_STR(mock_ui_last_confirm(), "REGISTER example.com?");
	CHECK_MEM(resp, head, sizeof(head) - 1);
	/* authenticator data: 197 bytes */
	sha256(rp, strlen(rp), h);
	CHECK_MEM(ad, h, 32);
	CHECK_EQ(ad[32], 0x41); /* UP, AT */
	CHECK_MEM(ad + 33, "\x00\x00\x00\x01", 4);
	CHECK_MEM(ad + 37, "\x58\x5d\x2d\x03\x18\xea\x0e\x90"
			"\xf1\x61\x9e\x61\x42\x82\x14\xcd", 16);
	CHECK_MEM(ad + 53, "\x00\x41", 2);
	CHECK_EQ(ad[55], FIDOKEY_HANDLE_VERSION);
	CHECK_EQ(fidokey_pubkey(h, ad + 55, 65, pub), 0);
	CHECK_MEM(ad + 120, "\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20", 10);
	CHECK_MEM(ad + 130, pub + 1, 32);
	CHECK_MEM(ad + 162, "\x22\x58\x20", 3);
	CHECK_MEM(ad + 165, pub + 33, 32);
	/* attStmt */
	CHECK_MEM(ad + 197, "\x03\xa2\x63" "alg" "\x26\x63" "sig" "\x58", 12);
	CHECK_EQ(ad[209], resp_len - (ad + 210 - resp));
	{
		br_sha256_context sc;

		br_sha256_init(&sc);
		br_sha256_update(&sc, ad, 197);
		br_sha256_update(&sc, cdh, 32);
		br_sha256_out(&sc, h);
		CHECK(verify_der(pub, h, ad + 210, ad[209]));
	}
}

TEST(credential_is_a_plain_key_handle)
{
	struct result made;
	uint8_t appid[32], pub[65];

	setup();
	make(&made);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_EQ(made.flags, 0x41);
	CHECK(made.ext == NULL);
	CHECK(made.sig_ok);
	/* What U2F will be handed as key handle for this application */
	sha256(rp, strlen(rp), appid);
	CHECK_EQ(made.id_len, FIDOKEY_HANDLE_LEN);
	CHECK_EQ(fidokey_check(appid, made.id, made.id_len), 0);
	CHECK_EQ(fidokey_pubkey(appid, made.id, made.id_len, pub), 0);
	CHECK_MEM(pub, made.pub, 65);
	/* Nothing is stored for it */
	CHECK_EQ(store_read(FIDO2_ID_RK(0), NULL, 0), STORE_ERR_NOT_FOUND);
}

TEST(get_assertion_signs)
{
	struct result made, a, b;
	struct ga g;

	setup();
	make(&made);
	g = ga_for(&made);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_STR(mock_ui_last_confirm(), "LOGIN example.com?");
	CHECK_EQ(a.flags, 0x01);
	CHECK_EQ(a.id_len, made.id_len);
	CHECK_MEM(a.id, made.id, made.id_len);
	CHECK(check_sig(&a, made.pub));
	CHECK(!a.has_user);
	CHECK_EQ(a.total, 0);
	CHECK(a.count > made.count);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &b), 0);
	CHECK(check_sig(&b, made.pub));
	CHECK(b.count > a.count);
	CHECK_EQ(mock_ui_confirm_count(), 3);
}

TEST(get_assertion_byte_for_byte)
{
	struct result made;
	uint8_t r[160];
	static const char head[] = "\x02\xa3\x01\x6b" "example.com"
			"\x02\x58\x20";
	static const char list[] = "\x03\x81\xa2\x62" "id" "\x58\x41";
	static const char tail[] = "\x64" "type" "\x6a" "public-key";
	size_t n = 0;

	setup();
	make(&made);
	memcpy(r + n, head, sizeof(head) - 1);
	n += sizeof(head) - 1;
	memcpy(r + n, cdh, 32);
	n += 32;
	memcpy(r + n, list, sizeof(list) - 1);
	n += sizeof(list) - 1;
	memcpy(r + n, made.id, 65);
	n += 65;
	memcpy(r + n, tail, sizeof(tail) - 1);
	n += sizeof(tail) - 1;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(r, n), 0);
	/* {1: {"id": handle, "type": "public-key"}, 2: authData, 3: sig} */
	CHECK_MEM(resp, "\x00\xa3\x01\xa2\x62" "id" "\x58\x41", 9);
	CHECK_MEM(resp + 9, made.id, 65);
	CHECK_MEM(resp + 74, tail, sizeof(tail) - 1);
	CHECK_MEM(resp + 90, "\x02\x58\x25", 3);
	CHECK_EQ(resp[93 + 32], 0x01);
	CHECK_MEM(resp + 93 + 37, "\x03\x58", 2);
	CHECK_EQ(resp[132], resp_len - 133);
}

TEST(a_u2f_registration_works_for_get_assertion)
{
	uint8_t appid[32], handle[FIDOKEY_HANDLE_LEN], pub[65];
	struct result a;
	struct ga g = { .rp = rp };

	setup();
	sha256(rp, strlen(rp), appid);
	CHECK_EQ(fidokey_create(appid, handle, pub), 0);
	g.allow[0] = handle;
	g.allow_len[0] = sizeof(handle);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK(check_sig(&a, pub));
	CHECK(!a.has_user);
}

TEST(without_user_presence_on_request)
{
	struct result made, a;
	struct ga g;
	struct mc m = mc_plain();

	setup();
	make(&made);
	g = ga_for(&made);
	g.up = -1;
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.flags, 0x00);
	CHECK(check_sig(&a, made.pub));
	CHECK_EQ(mock_ui_confirm_count(), 1);
	/* Not so for a registration */
	m.up = -1;
	CHECK_EQ(do_mc(&m, &a), CTAP2_ERR_INVALID_OPTION);
	CHECK_EQ(mock_ui_confirm_count(), 1);
}

TEST(user_says_no_or_nothing)
{
	struct result made, a;
	struct mc m = mc_plain();
	struct ga g;
	uint32_t t;

	setup();
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(do_mc(&m, &a), CTAP2_ERR_OPERATION_DENIED);
	t = millis();
	CHECK_EQ(do_mc(&m, &a), CTAP2_ERR_USER_ACTION_TIMEOUT);
	CHECK_EQ(millis() - t, 30000);

	make(&made);
	g = ga_for(&made);
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_OPERATION_DENIED);
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_USER_ACTION_TIMEOUT);
	/* A refusal uses up no counter value */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_EQ(a.count, made.count + 1);
}

/* The request in req[] through the transport, with a cancel behind it. */
static uint8_t send_then_cancel(void)
{
	uint8_t pkt[64] = { 0xff, 0xff, 0xff, 0xff, CTAPHID_INIT, 0, 8,
			1, 2, 3, 4, 5, 6, 7, 8 };
	uint8_t cid[4];
	size_t len = (size_t)(rq.p - req), off, seq = 0;
	uint8_t status = 0xff;

	ctaphid_init();
	app_init_all();
	mock_usb_host_fido_send(pkt);
	ctaphid_task();
	CHECK(mock_usb_host_fido_recv(pkt));
	memcpy(cid, pkt + 15, 4);

	memset(pkt, 0, sizeof(pkt));
	memcpy(pkt, cid, 4);
	pkt[4] = CTAPHID_CBOR;
	pkt[5] = (uint8_t)(len >> 8);
	pkt[6] = (uint8_t)len;
	off = len < 57 ? len : 57;
	memcpy(pkt + 7, req, off);
	mock_usb_host_fido_send(pkt);
	while (off < len) {
		size_t n = len - off < 59 ? len - off : 59;

		memset(pkt, 0, sizeof(pkt));
		memcpy(pkt, cid, 4);
		pkt[4] = (uint8_t)seq++;
		memcpy(pkt + 5, req + off, n);
		mock_usb_host_fido_send(pkt);
		off += n;
	}
	memset(pkt, 0, sizeof(pkt));
	memcpy(pkt, cid, 4);
	pkt[4] = CTAPHID_CANCEL;
	mock_usb_host_fido_send(pkt);

	for (int i = 0; i < 40; i++)
		ctaphid_task();
	while (mock_usb_host_fido_recv(pkt)) {
		if (pkt[4] == CTAPHID_KEEPALIVE)
			continue;
		CHECK_EQ(pkt[4], CTAPHID_CBOR);
		CHECK_EQ(pkt[6], 1);
		status = pkt[7];
	}
	/* Forget the cancel, as the next request through the transport would */
	ctaphid_init();
	return status;
}

TEST(host_cancels)
{
	struct result made;
	struct mc m = mc_plain();
	struct ga g;
	uint32_t t = millis();

	setup();
	build_mc(&m);
	CHECK_EQ(send_then_cancel(), CTAP2_ERR_KEEPALIVE_CANCEL);
	/* It did not wait for the user */
	CHECK(millis() - t < 1000);

	make(&made);
	g = ga_for(&made);
	build_ga(&g);
	CHECK_EQ(send_then_cancel(), CTAP2_ERR_KEEPALIVE_CANCEL);

	rq_begin(CTAP2_SELECTION);
	CHECK_EQ(send_then_cancel(), CTAP2_ERR_KEEPALIVE_CANCEL);
	CHECK(millis() - t < 1000);
}

TEST(allow_list)
{
	struct result made, other, a;
	struct mc m = mc_plain();
	struct ga g = { .rp = rp };
	uint8_t junk[65] = { FIDOKEY_HANDLE_VERSION, 1, 2, 3 };
	uint8_t tampered[65];

	setup();
	make(&made);
	m.rp = "other.example";
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &other), 0);

	/* Nothing of this badge and RP in the list: no question either */
	g.allow[0] = junk;
	g.allow_len[0] = sizeof(junk);
	g.allow[1] = other.id;
	g.allow_len[1] = other.id_len;
	memcpy(tampered, made.id, 65);
	tampered[40] ^= 1;
	g.allow[2] = tampered;
	g.allow_len[2] = 65;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);
	CHECK_EQ(mock_ui_confirm_count(), 2);

	/* The right one is found behind the others */
	g.allow[2] = made.id;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_MEM(a.id, made.id, 65);
	CHECK(check_sig(&a, made.pub));

	/* Each credential only at its RP */
	g.rp = "other.example";
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK_MEM(a.id, other.id, 65);
	CHECK(check_sig(&a, other.pub));
	CHECK(!check_sig(&a, made.pub));

	/* Short and long ids are not for this badge */
	g.rp = rp;
	g.allow[0] = made.id;
	g.allow_len[0] = 64;
	g.allow[1] = g.allow[2] = NULL;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);

	/* No list and no discoverable credential */
	g.allow[0] = NULL;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);
}

TEST(exclude_list)
{
	struct result made, other, res;
	struct mc m = mc_plain();
	int asked;

	setup();
	make(&made);
	m.rp = "other.example";
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &other), 0);
	asked = mock_ui_confirm_count();

	/* Known here: the user is asked, and whatever the answer, excluded */
	m = mc_plain();
	m.excl[0] = other.id;
	m.excl_len[0] = other.id_len;
	m.excl[1] = made.id;
	m.excl_len[1] = made.id_len;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), CTAP2_ERR_CREDENTIAL_EXCLUDED);
	CHECK_STR(mock_ui_last_confirm(), "EXISTS example.com?");
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(do_mc(&m, &res), CTAP2_ERR_CREDENTIAL_EXCLUDED);
	CHECK_EQ(do_mc(&m, &res), CTAP2_ERR_CREDENTIAL_EXCLUDED);
	CHECK_EQ(mock_ui_confirm_count(), asked + 3);

	/* A credential of another RP excludes nothing */
	m.excl[1] = NULL;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), 0);
	CHECK_STR(mock_ui_last_confirm(), "REGISTER example.com?");
}

TEST(make_credential_refusals)
{
	struct result res;
	struct mc m = mc_plain();

	setup();
	m.alg = -8; /* EdDSA */
	CHECK_EQ(do_mc(&m, &res), CTAP2_ERR_UNSUPPORTED_ALGORITHM);
	m.alg = -257; /* RS256 */
	CHECK_EQ(do_mc(&m, &res), CTAP2_ERR_UNSUPPORTED_ALGORITHM);
	m = mc_plain();
	m.uv = 1;
	CHECK_EQ(do_mc(&m, &res), CTAP2_ERR_INVALID_OPTION);
	m = mc_plain();
	m.cred_protect = 4;
	CHECK_EQ(do_mc(&m, &res), CTAP2_ERR_INVALID_OPTION);
	CHECK_EQ(mock_ui_confirm_count(), 0);

	/* uv false and rk false are the defaults spelled out */
	m = mc_plain();
	m.uv = -1;
	m.rk = -1;
	m.up = 1;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), 0);
	CHECK_EQ(res.id_len, 65);
}

/* A makeCredential made of pieces, to leave out or spoil one of them. */
static uint8_t mc_pieces2(unsigned leave_out, const char *spoiled, int at,
		int entries)
{
	static const char *const piece[] = {
		"\x01\x58\x20" "0123456789abcdef0123456789abcdef",
		"\x02\xa1\x62" "id" "\x6b" "example.com",
		"\x03\xa1\x62" "id" "\x41\x01",
		"\x04\x81\xa2\x63" "alg" "\x26\x64" "type" "\x6a" "public-key",
	};
	int n = 0;

	rq_begin(CTAP2_MAKE_CREDENTIAL);
	for (int i = 0; i < 4; i++)
		n += !(leave_out & (1u << i));
	fido2_cbor_put_map(&rq, (uint32_t)(n + (at > 4 ? entries : 0)));
	for (int i = 0; i < 4; i++) {
		const char *s = i + 1 == at ? spoiled : piece[i];

		if (!(leave_out & (1u << i)))
			fido2_cbor_put_raw(&rq, (const uint8_t *)s, strlen(s));
	}
	if (at > 4)
		fido2_cbor_put_raw(&rq, (const uint8_t *)spoiled, strlen(spoiled));
	return rq_send();
}

static uint8_t mc_pieces(unsigned leave_out, const char *spoiled, int at)
{
	return mc_pieces2(leave_out, spoiled, at, 1);
}

TEST(make_credential_parameters)
{
	setup();
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(mc_pieces(0, NULL, 0), 0);
	for (unsigned i = 0; i < 4; i++)
		CHECK_EQ(mc_pieces(1u << i, NULL, 0), CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(mc_pieces(0xf, NULL, 0), CTAP2_ERR_MISSING_PARAMETER);

	/* Wrong types */
	CHECK_EQ(mc_pieces(0, "\x01\x61" "x", 1),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x02\x61" "x", 2),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x02\xa1\x62" "id" "\x41\x01", 2),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x03\xa1\x62" "id" "\x61" "x", 3),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x03\xa2\x62" "id" "\x41\x01\x64" "name" "\x01",
			3), CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x04\xa0", 4), CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x04\x81\x01", 4),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x05\xa0", 5), CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x06\x80", 6), CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x07\x80", 7), CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x07\xa1\x62" "rk" "\x01", 7),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x08\x01", 8), CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(mc_pieces(0, "\x09\x41\x01", 9),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);

	/* rp and user without an id; a parameter entry without alg or type */
	CHECK_EQ(mc_pieces(0, "\x02\xa1\x64" "name" "\x61" "x", 2),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(mc_pieces(0, "\x03\xa1\x64" "name" "\x61" "x", 3),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(mc_pieces(0, "\x04\x81\xa1\x63" "alg" "\x26", 4),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(mc_pieces(0, "\x04\x82\xa2\x63" "alg" "\x26\x64" "type"
			"\x6a" "public-key" "\xa1\x64" "type" "\x6a" "public-key",
			4), CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(mc_pieces(0, "\x04\x80", 4), CTAP2_ERR_UNSUPPORTED_ALGORITHM);
	/* ES256 with a type that is no public key */
	CHECK_EQ(mc_pieces(0, "\x04\x81\xa2\x63" "alg" "\x26\x64" "type"
			"\x63" "foo", 4), CTAP2_ERR_UNSUPPORTED_ALGORITHM);

	/* clientDataHash of another length, a user id of 65 bytes */
	CHECK_EQ(mc_pieces(0, "\x01\x42\x01\x02", 1), CTAP1_ERR_INVALID_LENGTH);
	CHECK_EQ(mc_pieces(0, "\x03\xa1\x62" "id" "\x58\x41"
			"0123456789abcdef0123456789abcdef"
			"0123456789abcdef0123456789abcdefX", 3),
			CTAP1_ERR_INVALID_LENGTH);

	/* An excluded credential without id, with a type that is not text */
	CHECK_EQ(mc_pieces(0, "\x05\x81\xa1\x64" "type" "\x6a" "public-key", 5),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(mc_pieces(0, "\x05\x81\xa2\x62" "id" "\x41\x01\x64" "type"
			"\x01", 5), CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	/* One of a type that is not known is passed over */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(mc_pieces(0, "\x05\x81\xa2\x62" "id" "\x41\x01\x64" "type"
			"\x63" "foo", 5), 0);

	/* pinUvAuthParam without protocol, with one that does not exist */
	CHECK_EQ(mc_pieces(0, "\x08\x50" "0123456789abcdef", 8),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(mc_pieces2(0, "\x08\x50" "0123456789abcdef" "\x09\x03", 8, 2),
			CTAP1_ERR_INVALID_PARAMETER);
	/* Enterprise attestation is not on offer */
	CHECK_EQ(mc_pieces(0, "\x0a\x01", 10), CTAP1_ERR_INVALID_PARAMETER);
	CHECK_EQ(mc_pieces(0, "\x0a\x02", 10), CTAP1_ERR_INVALID_PARAMETER);
	/* What is not known is passed over: options, extensions, parameters */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(mc_pieces2(0, "\x06\xa1\x63" "foo" "\xa1\x01\x02"
			"\x07\xa1\x63" "bar" "\xf5" "\x18\x63\x82\x01\x02", 6, 3), 0);
	CHECK_EQ(mock_ui_confirm_count(), 3);
}

TEST(get_assertion_refusals)
{
	struct result made, a;
	struct ga g;
	static const char no_rp[] = "\x02\xa1\x02\x58\x20"
			"0123456789abcdef0123456789abcdef";
	static const char no_cdh[] = "\x02\xa1\x01\x6b" "example.com";
	static const char short_cdh[] = "\x02\xa2\x01\x6b" "example.com"
			"\x02\x41\x00";
	static const char rp_bytes[] = "\x02\xa2\x01\x4b" "example.com"
			"\x02\x58\x20" "0123456789abcdef0123456789abcdef";
	static const char bad_list[] = "\x02\xa3\x01\x6b" "example.com"
			"\x02\x58\x20" "0123456789abcdef0123456789abcdef"
			"\x03\x81\x01";
	static const char empty_list[] = "\x02\xa3\x01\x6b" "example.com"
			"\x02\x58\x20" "0123456789abcdef0123456789abcdef"
			"\x03\x80";

	setup();
	make(&made);
	CHECK_EQ(call((const uint8_t *)no_rp, sizeof(no_rp) - 1),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(call((const uint8_t *)no_cdh, sizeof(no_cdh) - 1),
			CTAP2_ERR_MISSING_PARAMETER);
	CHECK_EQ(call((const uint8_t *)short_cdh, sizeof(short_cdh) - 1),
			CTAP1_ERR_INVALID_LENGTH);
	CHECK_EQ(call((const uint8_t *)rp_bytes, sizeof(rp_bytes) - 1),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	CHECK_EQ(call((const uint8_t *)bad_list, sizeof(bad_list) - 1),
			CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
	/* An empty list is no list */
	CHECK_EQ(call((const uint8_t *)empty_list, sizeof(empty_list) - 1),
			CTAP2_ERR_NO_CREDENTIALS);

	g = ga_for(&made);
	g.uv = 1;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_INVALID_OPTION);
	g = ga_for(&made);
	g.rk = 1;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_UNSUPPORTED_OPTION);
	g.rk = -1;
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_UNSUPPORTED_OPTION);
	g = ga_for(&made);
	g.rp = "example.org";
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);
	CHECK_EQ(mock_ui_confirm_count(), 1);
}

TEST(attestation_none_on_request)
{
	struct result res;
	struct mc m = mc_plain();

	setup();
	m.format = "none";
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), 0);
	CHECK(res.sig == NULL);
	CHECK_MEM(resp, "\x00\xa3\x01\x64" "none" "\x02", 9);
	/* A format the badge does not have: its own */
	m.format = "tpm";
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), 0);
	CHECK(res.sig_ok);
	m.format = "packed";
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), 0);
	CHECK(res.sig_ok);
}

TEST(the_display_names_the_rp)
{
	struct result res;
	struct mc m = mc_plain();
	char text[80];

	setup();
	/* A long name keeps its end, which is the part that counts */
	m.rp = "login.a-very-long-subdomain-name.of-some-department."
			"accounts.example.com";
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), 0);
	strcpy(text, mock_ui_last_confirm());
	CHECK_EQ(strlen(text), UI_TEXT_MAX);
	CHECK(strncmp(text, "REGISTER ..", 11) == 0);
	if (strlen(text) >= 22)
		CHECK_STR(text + strlen(text) - 22, ".accounts.example.com?");

	/* What the display cannot show becomes a question mark */
	m.rp = "ex\x01mple.\xc3\xa9.com";
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &res), 0);
	CHECK_STR(mock_ui_last_confirm(), "REGISTER ex?mple.??.com?");
}

TEST(selection)
{
	static const uint8_t cmd = CTAP2_SELECTION;

	setup();
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(&cmd, 1), 0);
	CHECK_EQ(resp_len, 1);
	CHECK_STR(mock_ui_last_confirm(), "SELECT?");
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(call(&cmd, 1), CTAP2_ERR_OPERATION_DENIED);
	CHECK_EQ(call(&cmd, 1), CTAP2_ERR_USER_ACTION_TIMEOUT);
}

TEST(unknown_commands)
{
	static const uint8_t cmds[] = { 0x00, 0x03, 0x05, 0x09, 0x0c, 0x0d,
			0x40, 0x41, 0xff };
	uint8_t buf[2] = { 0, 0xa0 };

	setup();
	for (size_t i = 0; i < sizeof(cmds); i++) {
		buf[0] = cmds[i];
		CHECK_EQ(call(buf, 2), CTAP1_ERR_INVALID_COMMAND);
	}
	resp_len = ctap2_handle_cbor(buf, 0, resp, sizeof(resp));
	CHECK_EQ(resp_len, 1);
	CHECK_EQ(resp[0], CTAP1_ERR_INVALID_LENGTH);
}

TEST(reset_only_right_after_power_up)
{
	static const uint8_t cmd = CTAP2_RESET;
	struct result made, a;
	struct ga g;

	setup();
	make(&made);
	g = ga_for(&made);

	/* Declined and unanswered: nothing happens */
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(call(&cmd, 1), CTAP2_ERR_OPERATION_DENIED);
	CHECK_STR(mock_ui_last_confirm(), "RESET FIDO?");
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);

	power_cycle();
	mock_time_advance(9999);
	CHECK_EQ(call(&cmd, 1), CTAP2_ERR_USER_ACTION_TIMEOUT);
	/* The time for the question has passed the 10 seconds */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(&cmd, 1), CTAP2_ERR_NOT_ALLOWED);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);

	power_cycle();
	mock_time_advance(10000);
	CHECK_EQ(call(&cmd, 1), CTAP2_ERR_NOT_ALLOWED);
	/* The tick of the main loop closes the window for good */
	power_cycle();
	mock_time_advance(10000);
	fido2_tick();
	CHECK_EQ(call(&cmd, 1), CTAP2_ERR_NOT_ALLOWED);

	power_cycle();
	mock_time_advance(5000);
	fido2_tick();
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(call(&cmd, 1), 0);
	CHECK_EQ(resp_len, 1);
	/* The credential is gone for good */
	CHECK_EQ(do_ga(&g, &a), CTAP2_ERR_NO_CREDENTIALS);
	CHECK_EQ(store_read(STORE_ID_FIDO_MASTER, NULL, 0), STORE_ERR_NOT_FOUND);
	/* And the badge works on, with new keys */
	make(&made);
	g = ga_for(&made);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK(check_sig(&a, made.pub));
}

TEST(a_failing_store_fails_the_command)
{
	struct result made, a;
	struct ga g;

	setup();
	make(&made);
	g = ga_for(&made);
	/* The counter cannot be moved on: no signature */
	for (int i = 0; i < 2 * COUNTER_RESERVE; i++) {
		mock_ui_push_answer(UI_YES);
		mock_flash_fail_next(100);
		if (do_ga(&g, &a) != 0)
			break;
		mock_flash_fail_next(0);
	}
	CHECK_EQ(resp[0], CTAP1_ERR_OTHER);
	mock_flash_fail_next(0);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_ga(&g, &a), 0);
	CHECK(check_sig(&a, made.pub));
}

TEST_MAIN()
