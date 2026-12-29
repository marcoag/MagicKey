/*
 * FIDO2: the CBOR reader and writer, and what the command handler does
 * with input that is not a sound request.
 */
#include "fido2_util.h"

#define RD(r, ...) \
	static const uint8_t r##_buf[] = { __VA_ARGS__ }; \
	struct fido2_cbor_rd r; \
	fido2_cbor_rd_init(&r, r##_buf, sizeof(r##_buf))

static bool skips(const uint8_t *buf, size_t len)
{
	struct fido2_cbor_rd r;

	fido2_cbor_rd_init(&r, buf, len);
	return fido2_cbor_skip(&r) && r.p == r.end;
}

#define SKIPS(...) skips((const uint8_t[]){ __VA_ARGS__ }, \
		sizeof((const uint8_t[]){ __VA_ARGS__ }))

TEST(reads_integers_of_every_size)
{
	RD(r, 0x00, 0x17, 0x18, 0x18, 0x18, 0xff, 0x19, 0x01, 0x00,
			0x19, 0xff, 0xff, 0x1a, 0x00, 0x01, 0x00, 0x00,
			0x1a, 0xff, 0xff, 0xff, 0xff);
	static const uint32_t want[] = { 0, 23, 24, 255, 256, 65535, 65536,
			0xffffffff };
	uint32_t v;

	for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
		CHECK(fido2_cbor_uint(&r, &v));
		CHECK_EQ(v, want[i]);
	}
	CHECK(r.p == r.end);
	CHECK(!fido2_cbor_uint(&r, &v));
	CHECK_EQ(fido2_cbor_peek(&r), -1);
}

TEST(reads_negative_integers)
{
	RD(r, 0x20, 0x26, 0x38, 0x18, 0x38, 0xff, 0x39, 0x01, 0x00,
			0x3a, 0x7f, 0xff, 0xff, 0xff, 0x18, 0x64,
			0x3a, 0x80, 0x00, 0x00, 0x00);
	static const int32_t want[] = { -1, -7, -25, -256, -257,
			-2147483647 - 1, 100 };
	int32_t v;
	uint32_t u;

	CHECK(!fido2_cbor_uint(&r, &u));
	for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
		CHECK(fido2_cbor_int(&r, &v));
		CHECK_EQ(v, want[i]);
	}
	/* Does not fit 32 bits with sign */
	CHECK(!fido2_cbor_int(&r, &v));
	CHECK_EQ(fido2_cbor_peek(&r), FIDO2_CBOR_NEGINT);
}

TEST(reads_strings_and_booleans)
{
	RD(r, 0x43, 1, 2, 3, 0x40, 0x62, 'h', 'i', 0x60, 0xf5, 0xf4, 0xf6);
	const uint8_t *p;
	uint16_t len;
	bool b;

	CHECK(!fido2_cbor_text(&r, &p, &len));
	CHECK(fido2_cbor_bytes(&r, &p, &len));
	CHECK_EQ(len, 3);
	CHECK_EQ(p[2], 3);
	CHECK(fido2_cbor_bytes(&r, &p, &len));
	CHECK_EQ(len, 0);
	CHECK(!fido2_cbor_bytes(&r, &p, &len));
	CHECK(!fido2_cbor_text_is(&r, "ho"));
	CHECK(!fido2_cbor_text_is(&r, "h"));
	CHECK(!fido2_cbor_text_is(&r, "hix"));
	CHECK(fido2_cbor_text_is(&r, "hi"));
	CHECK(fido2_cbor_text_is(&r, ""));
	CHECK(fido2_cbor_bool(&r, &b));
	CHECK(b);
	CHECK(fido2_cbor_bool(&r, &b));
	CHECK(!b);
	/* null is no boolean, but can be skipped */
	CHECK(!fido2_cbor_bool(&r, &b));
	CHECK(fido2_cbor_skip(&r));
	CHECK(r.p == r.end);
}

TEST(a_failed_read_does_not_move)
{
	RD(r, 0x82, 0x01, 0x02);
	const uint8_t *start = r.p, *p;
	uint16_t len;
	uint32_t v;
	int32_t i;
	bool b;

	CHECK(!fido2_cbor_uint(&r, &v));
	CHECK(!fido2_cbor_int(&r, &i));
	CHECK(!fido2_cbor_bool(&r, &b));
	CHECK(!fido2_cbor_bytes(&r, &p, &len));
	CHECK(!fido2_cbor_text(&r, &p, &len));
	CHECK(!fido2_cbor_map(&r, &v));
	CHECK(r.p == start);
	CHECK(fido2_cbor_array(&r, &v));
	CHECK_EQ(v, 2);
}

TEST(skips_nested_items)
{
	/* {1: [1, {"a": h'00'}], 2: {}, 3: []} and a trailing 7 */
	RD(r, 0xa3, 0x01, 0x82, 0x01, 0xa1, 0x61, 'a', 0x41, 0x00,
			0x02, 0xa0, 0x03, 0x80, 0x07);
	uint32_t v;

	CHECK(fido2_cbor_skip(&r));
	CHECK(fido2_cbor_uint(&r, &v));
	CHECK_EQ(v, 7);
	CHECK(!fido2_cbor_skip(&r));
}

TEST(refuses_encodings_that_are_longer_than_needed)
{
	CHECK(!SKIPS(0x18, 0x17));
	CHECK(SKIPS(0x18, 0x18));
	CHECK(!SKIPS(0x19, 0x00, 0xff));
	CHECK(SKIPS(0x19, 0x01, 0x00));
	CHECK(!SKIPS(0x1a, 0x00, 0x00, 0xff, 0xff));
	CHECK(SKIPS(0x1a, 0x00, 0x01, 0x00, 0x00));
	CHECK(!SKIPS(0x58, 0x01, 0x00));
	CHECK(!SKIPS(0x98, 0x01, 0x00));
	CHECK(!SKIPS(0x38, 0x00));
}

TEST(refuses_what_ctap_does_not_use)
{
	/* 64-bit arguments */
	CHECK(!SKIPS(0x1b, 0, 0, 0, 1, 0, 0, 0, 0));
	CHECK(!SKIPS(0x3b, 0, 0, 0, 1, 0, 0, 0, 0));
	/* reserved additional information */
	CHECK(!SKIPS(0x1c));
	CHECK(!SKIPS(0x1e));
	/* indefinite lengths */
	CHECK(!SKIPS(0x5f, 0x41, 0x00, 0xff));
	CHECK(!SKIPS(0x7f, 0x61, 'a', 0xff));
	CHECK(!SKIPS(0x9f, 0x01, 0xff));
	CHECK(!SKIPS(0xbf, 0x01, 0x02, 0xff));
	CHECK(!SKIPS(0xff));
	/* tags */
	CHECK(!SKIPS(0xc0, 0x00));
	CHECK(!SKIPS(0xd8, 0x20, 0x00));
	/* floats, undefined and other simple values */
	CHECK(!SKIPS(0xf9, 0x00, 0x00));
	CHECK(!SKIPS(0xfa, 0x00, 0x00, 0x00, 0x00));
	CHECK(!SKIPS(0xfb, 0, 0, 0, 0, 0, 0, 0, 0));
	CHECK(!SKIPS(0xf7));
	CHECK(!SKIPS(0xe0));
	CHECK(!SKIPS(0xf8, 0x20));
	CHECK(SKIPS(0xf4));
	CHECK(SKIPS(0xf5));
	CHECK(SKIPS(0xf6));
}

TEST(refuses_items_that_run_past_the_end)
{
	uint8_t one = 0x41;

	CHECK(!skips(&one, 0));
	CHECK(!SKIPS(0x18));
	CHECK(!SKIPS(0x19, 0x01));
	CHECK(!SKIPS(0x1a, 0x00, 0x01, 0x00));
	CHECK(!SKIPS(0x41));
	CHECK(!SKIPS(0x62, 'a'));
	CHECK(!SKIPS(0x5a, 0xff, 0xff, 0xff, 0xff, 0x00));
	CHECK(!SKIPS(0x7a, 0x80, 0x00, 0x00, 0x00, 0x00));
	CHECK(!SKIPS(0x82, 0x01));
	CHECK(!SKIPS(0xa1, 0x01));
	CHECK(!SKIPS(0xa1));
	/* counts that cannot fit, also ones that overflow when doubled */
	CHECK(!SKIPS(0x9a, 0xff, 0xff, 0xff, 0xff, 0x00));
	CHECK(!SKIPS(0xba, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00));
	CHECK(!SKIPS(0xba, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00));
	CHECK(!SKIPS(0xa2, 0x01, 0x02, 0x03));
	/* something after the item */
	CHECK(!SKIPS(0x01, 0x02));
}

TEST(limits_the_nesting)
{
	uint8_t buf[64];

	/* FIDO2_CBOR_MAX_DEPTH arrays in each other pass, one more does not */
	memset(buf, 0x81, sizeof(buf));
	buf[FIDO2_CBOR_MAX_DEPTH] = 0x00;
	CHECK(skips(buf, FIDO2_CBOR_MAX_DEPTH + 1));
	buf[FIDO2_CBOR_MAX_DEPTH] = 0x81;
	buf[FIDO2_CBOR_MAX_DEPTH + 1] = 0x00;
	CHECK(!skips(buf, FIDO2_CBOR_MAX_DEPTH + 2));
	/* The same with maps, and with empty containers at the bottom */
	for (int i = 0; i < 20; i++) {
		buf[2 * i] = 0xa1;
		buf[2 * i + 1] = 0x00;
	}
	buf[2 * FIDO2_CBOR_MAX_DEPTH] = 0x00;
	CHECK(skips(buf, 2 * FIDO2_CBOR_MAX_DEPTH + 1));
	buf[2 * FIDO2_CBOR_MAX_DEPTH] = 0xa0;
	CHECK(!skips(buf, 2 * FIDO2_CBOR_MAX_DEPTH + 1));
	/* Deep nesting costs nothing but the answer no */
	memset(buf, 0x81, sizeof(buf));
	CHECK(!skips(buf, sizeof(buf)));
	/* Many items side by side are no nesting */
	memset(buf, 0x80, sizeof(buf));
	buf[0] = 0x98;
	buf[1] = sizeof(buf) - 2;
	CHECK(skips(buf, sizeof(buf)));
}

TEST(writes_the_shortest_encoding)
{
	static const uint8_t want[] = {
		0xa2, 0x00, 0x17, 0x18, 0x18, 0x18, 0xff,
		0x84, 0x19, 0x01, 0x00, 0x19, 0xff, 0xff,
		0x1a, 0x00, 0x01, 0x00, 0x00, 0x1a, 0xff, 0xff, 0xff, 0xff,
		0x20, 0x26, 0x37, 0x38, 0x18, 0x39, 0x01, 0x00,
		0x3a, 0x7f, 0xff, 0xff, 0xff,
		0x42, 0xaa, 0xbb, 0x40, 0x62, 'o', 'k', 0x63, 'a', 'b', 'c',
		0xf5, 0xf4, 0xde, 0xad,
	};
	uint8_t buf[64];
	struct fido2_cbor_wr w;
	uint8_t *raw;

	fido2_cbor_wr_init(&w, buf, sizeof(buf));
	fido2_cbor_put_map(&w, 2);
	fido2_cbor_put_uint(&w, 0);
	fido2_cbor_put_uint(&w, 23);
	fido2_cbor_put_uint(&w, 24);
	fido2_cbor_put_uint(&w, 255);
	fido2_cbor_put_array(&w, 4);
	fido2_cbor_put_uint(&w, 256);
	fido2_cbor_put_int(&w, 65535);
	fido2_cbor_put_uint(&w, 65536);
	fido2_cbor_put_uint(&w, 0xffffffff);
	fido2_cbor_put_int(&w, -1);
	fido2_cbor_put_int(&w, -7);
	fido2_cbor_put_int(&w, -24);
	fido2_cbor_put_int(&w, -25);
	fido2_cbor_put_int(&w, -257);
	fido2_cbor_put_int(&w, -2147483647 - 1);
	fido2_cbor_put_bytes(&w, (const uint8_t[]){ 0xaa, 0xbb }, 2);
	fido2_cbor_put_bytes(&w, NULL, 0);
	fido2_cbor_put_str(&w, "ok");
	fido2_cbor_put_text(&w, (const uint8_t *)"abcd", 3);
	fido2_cbor_put_bool(&w, true);
	fido2_cbor_put_bool(&w, false);
	raw = fido2_cbor_reserve(&w, 2);
	CHECK(raw != NULL);
	raw[0] = 0xde;
	raw[1] = 0xad;
	CHECK(!w.overflow);
	CHECK_EQ(w.p - buf, sizeof(want));
	CHECK_MEM(buf, want, sizeof(want));
}

TEST(what_is_written_reads_back)
{
	uint8_t buf[32];
	struct fido2_cbor_wr w;
	struct fido2_cbor_rd r;
	static const int32_t vals[] = { 0, 1, 23, 24, 255, 256, 65535, 65536,
			2147483647, -1, -24, -25, -256, -257, -65536, -65537,
			-2147483647 - 1 };

	for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
		int32_t v;

		fido2_cbor_wr_init(&w, buf, sizeof(buf));
		fido2_cbor_put_int(&w, vals[i]);
		fido2_cbor_rd_init(&r, buf, (size_t)(w.p - buf));
		CHECK(fido2_cbor_int(&r, &v));
		CHECK_EQ(v, vals[i]);
		CHECK(r.p == r.end);
	}
}

TEST(writer_stops_at_the_end_of_the_buffer)
{
	uint8_t buf[8 + 4];
	struct fido2_cbor_wr w;

	memset(buf, 0x5a, sizeof(buf));
	fido2_cbor_wr_init(&w, buf, 8);
	fido2_cbor_put_bytes(&w, (const uint8_t *)"123456", 6);
	CHECK(!w.overflow);
	CHECK_EQ(w.p - buf, 7);
	/* Two bytes do not fit into one; nothing of them is written */
	fido2_cbor_put_uint(&w, 200);
	CHECK(w.overflow);
	CHECK_EQ(w.p - buf, 7);
	/* And nothing after an overflow, even if it would fit */
	fido2_cbor_put_uint(&w, 1);
	CHECK(fido2_cbor_reserve(&w, 1) == NULL);
	CHECK_EQ(w.p - buf, 7);
	CHECK_EQ(buf[7], 0x5a);
	CHECK_EQ(buf[8], 0x5a);
}

/* The command handler and broken requests */

static uint32_t fuzz_state;

static uint32_t fuzz_next(void)
{
	fuzz_state ^= fuzz_state << 13;
	fuzz_state ^= fuzz_state >> 17;
	fuzz_state ^= fuzz_state << 5;
	return fuzz_state;
}

static const uint8_t cmds[] = {
	CTAP2_MAKE_CREDENTIAL, CTAP2_GET_ASSERTION, CTAP2_CLIENT_PIN,
	CTAP2_CREDENTIAL_MANAGEMENT, CTAP2_GET_INFO, CTAP2_GET_NEXT_ASSERTION,
};

TEST(parameters_must_be_one_sound_map)
{
	static const uint8_t pin_cmd[] = { CTAP2_CLIENT_PIN, 0xa1, 0x02, 0x01 };
	uint8_t buf[16];

	setup();
	CHECK_EQ(call(pin_cmd, sizeof(pin_cmd)), 0);
	for (size_t c = 0; c < 4; c++) {
		buf[0] = cmds[c];
		/* not a map */
		buf[1] = 0x80;
		CHECK_EQ(call(buf, 2), CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
		buf[1] = 0x01;
		CHECK_EQ(call(buf, 2), CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
		/* a byte after the map */
		memcpy(buf + 1, (const uint8_t[]){ 0xa1, 0x02, 0x01, 0x00 }, 4);
		CHECK_EQ(call(buf, 5), CTAP2_ERR_INVALID_CBOR);
		/* a map that ends early */
		CHECK_EQ(call(buf, 3), CTAP2_ERR_INVALID_CBOR);
		/* keys out of order, twice the same, not a number */
		memcpy(buf + 1, (const uint8_t[]){ 0xa2, 0x18, 0x21, 0x00,
				0x18, 0x20, 0x00 }, 7);
		CHECK_EQ(call(buf, 8), CTAP2_ERR_INVALID_CBOR);
		memcpy(buf + 1, (const uint8_t[]){ 0xa2, 0x18, 0x21, 0x00,
				0x18, 0x21, 0x00 }, 7);
		CHECK_EQ(call(buf, 8), CTAP2_ERR_INVALID_CBOR);
		memcpy(buf + 1, (const uint8_t[]){ 0xa1, 0x61, 'a', 0x00 }, 4);
		CHECK_EQ(call(buf, 5), CTAP2_ERR_INVALID_CBOR);
		/* indefinite length, a tag inside */
		memcpy(buf + 1, (const uint8_t[]){ 0xbf, 0x01, 0x00, 0xff }, 4);
		CHECK_EQ(call(buf, 5), CTAP2_ERR_INVALID_CBOR);
		memcpy(buf + 1, (const uint8_t[]){ 0xa1, 0x18, 0x30, 0xc1,
				0x00 }, 5);
		CHECK_EQ(call(buf, 6), CTAP2_ERR_INVALID_CBOR);
		/* nested too deeply, in a parameter nobody reads */
		memcpy(buf + 1, (const uint8_t[]){ 0xa1, 0x18, 0x30, 0x81, 0x81,
				0x81, 0x81, 0x81, 0x00 }, 9);
		CHECK_EQ(call(buf, 10), CTAP2_ERR_INVALID_CBOR);
	}
	CHECK_EQ(mock_ui_confirm_count(), 0);
}

TEST(random_bytes_do_no_harm)
{
	fuzz_state = 0x2545f491;
	setup();
	for (int i = 0; i < 30000; i++) {
		uint8_t buf[96];
		size_t len = 1 + fuzz_next() % (sizeof(buf) - 1);
		struct fido2_cbor_rd r;

		for (size_t j = 0; j < len; j++)
			buf[j] = (uint8_t)fuzz_next();
		/* Make containers and small numbers more likely */
		for (size_t j = 1; j < len; j += 1 + fuzz_next() % 3) {
			static const uint8_t likely[] = { 0xa1, 0xa2, 0xa3, 0x81,
					0x82, 0x01, 0x02, 0x03, 0x04, 0x41, 0x61,
					0x58, 0xf5 };

			buf[j] = likely[fuzz_next() % sizeof(likely)];
		}
		fido2_cbor_rd_init(&r, buf, len);
		if (fido2_cbor_skip(&r))
			CHECK(r.p <= r.end);
		buf[0] = cmds[fuzz_next() % sizeof(cmds)];
		resp_len = ctap2_handle_cbor(buf, (uint16_t)len, resp,
				sizeof(resp));
		CHECK(resp_len >= 1);
	}
}

/* Takes a sound request and damages it in every which way. */
static void mutate(const uint8_t *good, size_t good_len, int rounds)
{
	uint8_t buf[CTAPHID_MAX_MESSAGE];

	for (int i = 0; i < rounds; i++) {
		size_t len = good_len;

		memcpy(buf, good, good_len);
		switch (fuzz_next() % 4) {
		case 0: /* cut short */
			len = 1 + fuzz_next() % good_len;
			break;
		case 1: /* one byte changed */
			buf[1 + fuzz_next() % (good_len - 1)] = (uint8_t)fuzz_next();
			break;
		case 2: /* one bit changed */
			buf[1 + fuzz_next() % (good_len - 1)] ^=
					(uint8_t)(1u << (fuzz_next() % 8));
			break;
		default: /* a few bytes changed */
			for (int j = 0; j < 4; j++)
				buf[1 + fuzz_next() % (good_len - 1)] =
						(uint8_t)fuzz_next();
			break;
		}
		/* The user says yes whenever asked */
		mock_ui_push_answer(UI_YES);
		resp_len = ctap2_handle_cbor(buf, (uint16_t)len, resp,
				sizeof(resp));
		CHECK(resp_len >= 1 && resp_len <= sizeof(resp));
		if (resp[0] != 0)
			CHECK_EQ(resp_len, 1);
		/* An answer nobody asked for must not pile up */
		if (mock_ui_confirm_count() == 0 || i % 8 == 0)
			mock_reset();
	}
}

TEST(damaged_requests_do_no_harm)
{
	static const uint8_t uid[] = { 1, 2, 3, 4 };
	struct mc m = { .rp = "example.com", .uid = uid, .uid_len = 4,
			.name = "alice", .display = "Alice", .rk = 1,
			.cred_protect = 2, .hmac = true };
	struct result made;
	struct plat p;
	uint8_t good[CTAPHID_MAX_MESSAGE];
	uint8_t salts[64] = { 7 };
	struct ga g = { .rp = "example.com", .up = 1 };
	size_t len;

	fuzz_state = 0x9e3779b9;
	setup();
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	m.excl[0] = made.id;
	m.excl_len[0] = made.id_len;
	build_mc(&m);
	len = (size_t)(rq.p - req);
	memcpy(good, req, len);
	mutate(good, len, 4000);

	setup();
	m.excl[0] = NULL;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(do_mc(&m, &made), 0);
	CHECK_EQ(plat_agree(&p, 2), 0);
	g.allow[0] = made.id;
	g.allow_len[0] = made.id_len;
	g.hm = &p;
	g.salts = salts;
	g.salts_len = 64;
	build_ga(&g);
	len = (size_t)(rq.p - req);
	memcpy(good, req, len);
	mutate(good, len, 4000);
}

TEST(damaged_pin_requests_do_no_harm)
{
	uint8_t good[CTAPHID_MAX_MESSAGE];
	uint8_t token[32];
	size_t len;

	fuzz_state = 0x1234567;
	setup();
	CHECK_EQ(plat_set_pin(2, "123456"), 0);
	len = (size_t)(rq.p - req);
	memcpy(good, req, len);
	mutate(good, len, 1500);

	setup();
	CHECK_EQ(plat_set_pin(1, "123456"), 0);
	CHECK_EQ(plat_get_token(1, "123456", 4, NULL, token), 0);
	len = (size_t)(rq.p - req);
	memcpy(good, req, len);
	mutate(good, len, 1500);
}

TEST_MAIN()
