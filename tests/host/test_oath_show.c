/*
 * OATH codes on the display: the code a host calculated, and the
 * stand-alone mode with the clock of the badge. The applet is called
 * directly, as the dispatcher would.
 */
#include "apps/oath/oath.h"
#include "core/app.h"
#include "core/ui_ext.h"
#include "core/time.h"
#include "core/ui.h"
#include "transport/ccid.h"
#include "mock_ui_ext.h"
#include "test.h"

#define TOTP_SHA1 0x21
#define HOTP_SHA1 0x11
#define PROP_TOUCH 0x02
#define PROP_SHOW 0x80

/* RFC 6238: at this time the SHA-1 code is 07081804, 2 s later 14050471 */
#define T0 1111111109u

static const char key_sha1[] = "12345678901234567890";

static uint8_t rsp[CCID_RESP_MAX];
static uint16_t rsp_len;

static uint16_t process(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
		const uint8_t *data, uint16_t len)
{
	apdu_t cmd = {
		.cla = cla, .ins = ins, .p1 = p1, .p2 = p2,
		.data = data, .lc = len,
	};

	rsp_len = 0;
	return applet_oath.process(&cmd, rsp, sizeof(rsp), &rsp_len);
}

static void start(void)
{
	static const uint8_t aid[] = { 0xa0, 0, 0, 0x05, 0x27, 0x21, 0x01 };

	oath_init();
	applet_oath.select();
	CHECK_EQ(process(0x00, 0xa4, 0x04, 0x00, aid, sizeof(aid)), 0x9000);
}

static uint16_t put_key(const char *name, uint8_t type_algo, uint8_t digits,
		int prop, const char *key)
{
	uint8_t d[256];
	size_t n = 0, name_len = strlen(name), key_len = strlen(key);

	d[n++] = 0x71;
	d[n++] = (uint8_t)name_len;
	memcpy(d + n, name, name_len);
	n += name_len;
	d[n++] = 0x73;
	d[n++] = (uint8_t)(key_len + 2);
	d[n++] = type_algo;
	d[n++] = digits;
	memcpy(d + n, key, key_len);
	n += key_len;
	if (prop >= 0) {
		d[n++] = 0x78;
		d[n++] = (uint8_t)prop;
	}
	return process(0x00, 0x01, 0, 0, d, (uint16_t)n);
}

static uint16_t put(const char *name, uint8_t type_algo, uint8_t digits,
		int prop)
{
	return put_key(name, type_algo, digits, prop, key_sha1);
}

static size_t name_tlv(uint8_t *d, const char *name)
{
	size_t len = strlen(name);

	d[0] = 0x71;
	d[1] = (uint8_t)len;
	memcpy(d + 2, name, len);
	return 2 + len;
}

static uint16_t calculate(const char *name, uint32_t step)
{
	uint8_t d[128];
	size_t n = name_tlv(d, name);

	d[n++] = 0x74;
	d[n++] = 8;
	memset(d + n, 0, 4);
	d[n + 4] = step >> 24;
	d[n + 5] = step >> 16;
	d[n + 6] = step >> 8;
	d[n + 7] = step;
	return process(0x00, 0xa2, 0, 0x01, d, (uint16_t)(n + 8));
}

static uint16_t set_show(const char *name, bool on)
{
	uint8_t d[128];

	return process(0x80, 0x12, on, 0, d, (uint16_t)name_tlv(d, name));
}

static uint16_t delete(const char *name)
{
	uint8_t d[128];

	return process(0x00, 0x02, 0, 0, d, (uint16_t)name_tlv(d, name));
}

/* Lets the main loop run for ms, a pass every 100 ms */
static void run(uint32_t ms)
{
	for (uint32_t t = 0; t < ms; t += 100) {
		mock_time_advance(100);
		clock_tick();
		oath_tick();
	}
}

/* The code a host calculated */

TEST(host_code_without_clock)
{
	start();
	CHECK_EQ(put("Example:me", TOTP_SHA1, 8, -1), 0x9000);
	CHECK_EQ(mock_ui_code_count(), 0);
	CHECK(!oath_show_active());

	CHECK_EQ(calculate("Example:me", T0 / 30), 0x9000);
	CHECK_STR(mock_ui_text(), "07081804");
	CHECK_EQ(mock_ui_code_count(), 1);
	/* No bar: the challenge does not tell where in the period we are */
	CHECK_EQ(mock_ui_code_period(), 0);
	CHECK(oath_show_active());

	/* Stays for 8 s without being drawn again */
	run(7900);
	CHECK_STR(mock_ui_text(), "07081804");
	CHECK_EQ(mock_ui_code_count(), 1);
	run(100);
	CHECK(ui_is_idle());
	CHECK_STR(mock_ui_text(), "");
	CHECK(!oath_show_active());
}

TEST(host_code_digits)
{
	start();
	CHECK_EQ(put("six", TOTP_SHA1, 6, -1), 0x9000);
	CHECK_EQ(put("seven", TOTP_SHA1, 7, -1), 0x9000);
	/* RFC 6238 at 59 s: 94287082 */
	CHECK_EQ(calculate("six", 1), 0x9000);
	CHECK_STR(mock_ui_text(), "287082");
	CHECK_EQ(calculate("seven", 1), 0x9000);
	CHECK_STR(mock_ui_text(), "4287082");
	/* Leading zeros are digits too */
	CHECK_EQ(calculate("six", T0 / 30), 0x9000);
	CHECK_STR(mock_ui_text(), "081804");
}

TEST(host_code_with_clock)
{
	start();
	CHECK_EQ(put("Example:me", TOTP_SHA1, 8, -1), 0x9000);
	/* 10 s into the period of 07081804 */
	clock_set(T0 - 29 + 10);
	CHECK_EQ(calculate("Example:me", T0 / 30), 0x9000);
	CHECK_STR(mock_ui_text(), "07081804");
	CHECK_EQ(mock_ui_code_seconds_left(), 20);
	CHECK_EQ(mock_ui_code_period(), 30);

	/* The bar moves once a second */
	run(900);
	CHECK_EQ(mock_ui_code_count(), 1);
	run(100);
	CHECK_EQ(mock_ui_code_count(), 2);
	CHECK_EQ(mock_ui_code_seconds_left(), 19);
	run(3000);
	CHECK_EQ(mock_ui_code_count(), 5);
	CHECK_EQ(mock_ui_code_seconds_left(), 16);
	CHECK_STR(mock_ui_text(), "07081804");
	run(4000);
	CHECK(ui_is_idle());
	CHECK(!oath_show_active());
}

TEST(host_code_ends_with_its_period)
{
	start();
	CHECK_EQ(put("Example:me", TOTP_SHA1, 8, -1), 0x9000);
	clock_set(T0 - 2);
	CHECK_EQ(calculate("Example:me", T0 / 30), 0x9000);
	CHECK_EQ(mock_ui_code_seconds_left(), 3);
	run(2900);
	CHECK_STR(mock_ui_text(), "07081804");
	CHECK_EQ(mock_ui_code_seconds_left(), 1);
	run(100);
	CHECK(ui_is_idle());
}

TEST(host_code_ends_when_the_clock_leaves_its_period)
{
	start();
	CHECK_EQ(put("Example:me", TOTP_SHA1, 8, -1), 0x9000);
	clock_set(T0 - 25);
	CHECK_EQ(calculate("Example:me", T0 / 30), 0x9000);
	run(1000);
	CHECK_STR(mock_ui_text(), "07081804");
	/* A host corrects the clock */
	clock_set(T0 + 5);
	run(100);
	CHECK(ui_is_idle());
	CHECK(!oath_show_active());
}

TEST(host_code_of_another_time_step_has_no_bar)
{
	start();
	CHECK_EQ(put("Example:me", TOTP_SHA1, 8, -1), 0x9000);
	clock_set(T0);
	/* The host asks for the next code */
	CHECK_EQ(calculate("Example:me", T0 / 30 + 1), 0x9000);
	CHECK_STR(mock_ui_text(), "14050471");
	CHECK_EQ(mock_ui_code_period(), 0);
	run(7900);
	CHECK_STR(mock_ui_text(), "14050471");
	CHECK_EQ(mock_ui_code_count(), 1);
	run(100);
	CHECK(ui_is_idle());
}

TEST(host_code_with_period_in_the_name)
{
	start();
	CHECK_EQ(put("60/Example:me", TOTP_SHA1, 8, -1), 0x9000);
	CHECK_EQ(put("300/Slow:me", TOTP_SHA1, 8, -1), 0x9000);
	clock_set(60 * 1000 + 15);
	CHECK_EQ(calculate("60/Example:me", 1000), 0x9000);
	CHECK_EQ(mock_ui_code_seconds_left(), 45);
	CHECK_EQ(mock_ui_code_period(), 60);

	/* The same step number is another time for 30 s: no bar */
	CHECK_EQ(put("Other:me", TOTP_SHA1, 8, -1), 0x9000);
	CHECK_EQ(calculate("Other:me", 1000), 0x9000);
	CHECK_EQ(mock_ui_code_period(), 0);

	/* A period that the bar cannot take */
	clock_set(300 * 7 + 100);
	CHECK_EQ(calculate("300/Slow:me", 7), 0x9000);
	CHECK_EQ(mock_ui_code_period(), 0);
	CHECK(oath_show_active());
}

TEST(what_is_not_shown)
{
	uint8_t d[16] = { 0x74, 8, 0, 0, 0, 0, 0, 0, 0, 1 };

	start();
	CHECK_EQ(put("totp", TOTP_SHA1, 6, -1), 0x9000);
	CHECK_EQ(put("hotp", HOTP_SHA1, 6, -1), 0x9000);
	CHECK_EQ(put("touch", TOTP_SHA1, 6, PROP_TOUCH), 0x9000);

	CHECK_EQ(calculate("hotp", 1), 0x9000);
	CHECK_EQ(calculate("none", 1), 0x6984);
	CHECK_EQ(process(0x00, 0xa4, 0, 0x01, d, 10), 0x9000);
	CHECK_EQ(process(0x00, 0xa1, 0, 0, NULL, 0), 0x9000);
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(calculate("touch", 1), 0x6982);
	CHECK_EQ(calculate("touch", 1), 0x6982);
	CHECK_EQ(mock_ui_code_count(), 0);
	CHECK(!oath_show_active());

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(calculate("touch", 1), 0x9000);
	CHECK_STR(mock_ui_text(), "287082");
}

TEST(host_code_leaves_the_text_of_another_feature_alone)
{
	start();
	CHECK_EQ(put("a", TOTP_SHA1, 6, -1), 0x9000);
	clock_set(T0 - 20);
	CHECK_EQ(calculate("a", T0 / 30), 0x9000);
	run(1000);
	CHECK_EQ(mock_ui_code_count(), 2);
	CHECK(ui_code_shown());

	/* Another feature shows a text: no bar over it, and no idle screen */
	ui_show("OTP 1");
	run(1000);
	CHECK_EQ(mock_ui_code_count(), 2);
	CHECK_STR(mock_ui_text(), "OTP 1");
	CHECK(!oath_show_active());
	run(10000);
	CHECK_EQ(mock_ui_code_count(), 2);
	CHECK_STR(mock_ui_text(), "OTP 1");
	CHECK(!ui_is_idle());

	/* Also right when the time of the code is over */
	ui_idle();
	clock_set(T0 - 20);
	CHECK_EQ(calculate("a", T0 / 30), 0x9000);
	run(7900);
	CHECK(oath_show_active());
	ui_show("OTP 2");
	run(200);
	CHECK(!oath_show_active());
	CHECK_STR(mock_ui_text(), "OTP 2");
	CHECK(!ui_is_idle());

	/* A code of the same digits shown as a text is not our screen */
	ui_idle();
	clock_set(T0 - 20);
	CHECK_EQ(calculate("a", T0 / 30), 0x9000);
	CHECK_STR(mock_ui_text(), "081804");
	ui_show("081804");
	CHECK(!ui_code_shown());
	run(10000);
	CHECK(!oath_show_active());
	CHECK(!ui_is_idle());
}

TEST(alone_code_leaves_the_text_of_another_feature_alone)
{
	start();
	CHECK_EQ(put("Example:me", TOTP_SHA1, 8, PROP_SHOW), 0x9000);
	clock_set(T0 - 20);
	ui_idle();
	CHECK(oath_show_next());
	run(1200);
	CHECK(ui_code_shown());
	CHECK_STR(mock_ui_text(), "07081804");
	run(2000);

	ui_show("WINK");
	/* Across the end of the period and the 30 s of the code */
	run(40000);
	CHECK_STR(mock_ui_text(), "WINK");
	CHECK(!oath_show_active());
	CHECK(!ui_is_idle());

	/* The button starts over from there once the display is free */
	ui_idle();
	app_show_next();
	CHECK(app_show_active());
	CHECK_STR(mock_ui_text(), "Example");
	run(1200);
	CHECK(ui_code_shown());
	run(30000);
	CHECK(ui_is_idle());
	CHECK(!app_show_active());
}

TEST(display_taken_by_something_else)
{
	start();
	CHECK_EQ(put("a", TOTP_SHA1, 6, -1), 0x9000);
	clock_set(T0 - 20);
	CHECK_EQ(calculate("a", T0 / 30), 0x9000);
	run(1000);
	CHECK_EQ(mock_ui_code_count(), 2);

	/* A question of another feature ends on the idle screen */
	mock_ui_push_answer(UI_YES);
	ui_confirm("LOGIN?", 1000, NULL);
	run(3000);
	CHECK_EQ(mock_ui_code_count(), 2);
	CHECK(!oath_show_active());
	CHECK(ui_is_idle());
}

/* Stand-alone */

TEST(alone_nothing_flagged)
{
	start();
	CHECK_EQ(put("a", TOTP_SHA1, 6, -1), 0x9000);
	CHECK_EQ(put("t", TOTP_SHA1, 6, PROP_TOUCH), 0x9000);
	CHECK_EQ(put("h", HOTP_SHA1, 6, -1), 0x9000);
	clock_set(T0);
	ui_idle();

	CHECK(!oath_show_next());
	CHECK(!oath_show_active());
	CHECK(ui_is_idle());
	CHECK_EQ(mock_ui_code_count(), 0);
	CHECK_EQ(mock_ui_confirm_count(), 0);
}

TEST(alone_needs_the_clock)
{
	start();
	CHECK_EQ(put("a", TOTP_SHA1, 6, PROP_SHOW), 0x9000);
	ui_idle();

	CHECK(!oath_show_next());
	CHECK_STR(mock_ui_text(), "SET CLOCK");
	run(1900);
	CHECK_STR(mock_ui_text(), "SET CLOCK");
	run(100);
	CHECK(ui_is_idle());
	CHECK(!oath_show_active());
	CHECK_EQ(mock_ui_code_count(), 0);
}

TEST(alone_shows_name_then_code)
{
	start();
	CHECK_EQ(put("Example:me@example.com", TOTP_SHA1, 8, PROP_SHOW),
		0x9000);
	clock_set(T0 - 4);
	ui_idle();

	CHECK(oath_show_next());
	CHECK(oath_show_active());
	CHECK_STR(mock_ui_text(), "Example");
	CHECK_EQ(mock_ui_code_count(), 0);
	run(1100);
	CHECK_STR(mock_ui_text(), "Example");
	run(100);
	/* 1.2 s later: 4 s of this period are left */
	CHECK_STR(mock_ui_text(), "07081804");
	CHECK_EQ(mock_ui_code_seconds_left(), 4);
	CHECK_EQ(mock_ui_code_period(), 30);
	run(800);
	CHECK_EQ(mock_ui_code_seconds_left(), 3);
	run(2000);
	CHECK_EQ(mock_ui_code_seconds_left(), 1);
	CHECK_STR(mock_ui_text(), "07081804");

	/* The next period brings the next code */
	run(1000);
	CHECK_STR(mock_ui_text(), "14050471");
	CHECK_EQ(mock_ui_code_seconds_left(), 30);
	run(5000);
	CHECK_STR(mock_ui_text(), "14050471");
	CHECK_EQ(mock_ui_code_seconds_left(), 25);

	/* 30 s after the code came up the display is given back */
	run(21100);
	CHECK(oath_show_active());
	run(100);
	CHECK(ui_is_idle());
	CHECK(!oath_show_active());
	CHECK_STR(mock_ui_text(), "");
}

TEST(alone_pages_through_flagged_credentials)
{
	start();
	CHECK_EQ(put("One:a", TOTP_SHA1, 6, PROP_SHOW), 0x9000);
	CHECK_EQ(put("Hidden:b", TOTP_SHA1, 6, -1), 0x9000);
	CHECK_EQ(put("Counter:c", HOTP_SHA1, 6, -1), 0x9000);
	CHECK_EQ(put("Two:d", TOTP_SHA1, 8, PROP_SHOW), 0x9000);
	CHECK_EQ(put("60/Three", TOTP_SHA1, 7, -1), 0x9000);
	/* Flagged afterwards, by the command for it */
	CHECK_EQ(set_show("60/Three", true), 0x9000);
	CHECK_EQ(set_show("Counter:c", true), 0x6985);
	CHECK_EQ(set_show("Nobody", true), 0x6984);
	CHECK_EQ(process(0x80, 0x12, 2, 0, NULL, 0), 0x6a86);
	clock_set(T0 - 20);
	ui_idle();

	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "One");
	run(1200);
	CHECK_STR(mock_ui_text(), "081804");

	/* A press while the code is up */
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "Two");
	/* A press while the name is up */
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "Three");
	run(1200);
	/* Period 60: step 18518518, 29 s into it by now */
	CHECK_EQ(mock_ui_code_period(), 60);
	CHECK_EQ(mock_ui_code_seconds_left(), 60 - (T0 - 20 + 2) % 60);
	CHECK_EQ(strlen(mock_ui_text()), 7);

	/* Around to the first */
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "One");
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "Two");
	run(1200);
	CHECK_STR(mock_ui_text(), "07081804");

	/* Without the flag it is passed over */
	CHECK_EQ(set_show("One:a", false), 0x9000);
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "Three");
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "Two");
}

TEST(alone_touch_asks_first)
{
	start();
	CHECK_EQ(put("Bank:me", TOTP_SHA1, 8, PROP_SHOW | PROP_TOUCH), 0x9000);
	clock_set(T0 - 4);
	ui_idle();

	/* No */
	mock_ui_push_answer(UI_NO);
	CHECK(!oath_show_next());
	CHECK_STR(mock_ui_last_confirm(), "Bank?");
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK(!oath_show_active());
	run(3000);
	CHECK_EQ(mock_ui_code_count(), 0);

	/* No answer */
	clock_set(T0 - 20);
	CHECK(!oath_show_next());
	CHECK_EQ(mock_ui_confirm_count(), 2);
	run(3000);
	CHECK_EQ(mock_ui_code_count(), 0);
	CHECK(ui_is_idle());

	/* Yes: the code at once, the question has named it */
	clock_set(T0 - 4);
	mock_ui_push_answer(UI_YES);
	CHECK(oath_show_next());
	CHECK_EQ(mock_ui_confirm_count(), 3);
	CHECK_STR(mock_ui_text(), "07081804");
	CHECK_EQ(mock_ui_code_seconds_left(), 5);
	run(4900);
	CHECK_STR(mock_ui_text(), "07081804");

	/* The answer was for this code, not for the next */
	run(100);
	CHECK(ui_is_idle());
	CHECK(!oath_show_active());
	run(5000);
	CHECK_STR(mock_ui_text(), "");
	CHECK_EQ(mock_ui_confirm_count(), 3);
}

TEST(alone_touch_added_while_the_name_is_up)
{
	start();
	CHECK_EQ(put("Bank:me", TOTP_SHA1, 8, PROP_SHOW), 0x9000);
	clock_set(T0 - 4);
	ui_idle();
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "Bank");
	/* A host replaces the credential by one that requires touch */
	CHECK_EQ(put("Bank:me", TOTP_SHA1, 8, PROP_SHOW | PROP_TOUCH), 0x9000);
	run(3000);
	CHECK_EQ(mock_ui_code_count(), 0);
	CHECK(ui_is_idle());
}

TEST(alone_credential_goes_away)
{
	start();
	CHECK_EQ(put("Gone:me", TOTP_SHA1, 8, PROP_SHOW), 0x9000);
	clock_set(T0 - 4);
	ui_idle();

	/* While the name is up */
	CHECK(oath_show_next());
	CHECK_EQ(delete("Gone:me"), 0x9000);
	run(2000);
	CHECK(ui_is_idle());
	CHECK_EQ(mock_ui_code_count(), 0);

	/* While the code is up: gone at the next period */
	CHECK_EQ(put("Gone:me", TOTP_SHA1, 8, PROP_SHOW), 0x9000);
	clock_set(T0 - 4);
	CHECK(oath_show_next());
	run(1200);
	CHECK_STR(mock_ui_text(), "07081804");
	CHECK_EQ(set_show("Gone:me", false), 0x9000);
	run(4000);
	CHECK(ui_is_idle());
	CHECK(!oath_show_active());

	/* A press with nothing left to show ends what is shown */
	CHECK_EQ(set_show("Gone:me", true), 0x9000);
	CHECK(oath_show_next());
	CHECK_EQ(delete("Gone:me"), 0x9000);
	CHECK(!oath_show_next());
	CHECK(ui_is_idle());
	CHECK(!oath_show_active());
}

TEST(alone_clock_taken_away)
{
	start();
	CHECK_EQ(put("a", TOTP_SHA1, 8, PROP_SHOW), 0x9000);
	clock_set(T0 - 20);
	ui_idle();
	CHECK(oath_show_next());
	run(1200);
	CHECK_STR(mock_ui_text(), "07081804");
	clock_set(0);
	run(100);
	CHECK(ui_is_idle());
	CHECK(!oath_show_active());
}

TEST(alone_long_period)
{
	start();
	CHECK_EQ(put("300/Slow", TOTP_SHA1, 8, PROP_SHOW), 0x9000);
	/* Step 1 of 300 s, 2 s before its end: RFC 6238 at 59 s */
	clock_set(598);
	ui_idle();
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "Slow");
	run(1200);
	CHECK_STR(mock_ui_text(), "94287082");
	CHECK_EQ(mock_ui_code_period(), 0);
	/* Step 2 is count 2 of RFC 4226 for 8 digits */
	run(1000);
	CHECK_STR(mock_ui_text(), "37359152");
}

TEST(alone_label)
{
	char name[65];

	start();
	/* No issuer: the name, cut to 16 characters; they scroll */
	CHECK_EQ(put("a-rather-long-account-name", TOTP_SHA1, 6, PROP_SHOW),
		0x9000);
	clock_set(T0 - 20);
	ui_idle();
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "a-rather-long-ac");
	run(900 + 16 * 240 - 100);
	CHECK_STR(mock_ui_text(), "a-rather-long-ac");
	run(100);
	CHECK_STR(mock_ui_text(), "081804");
	CHECK_EQ(delete("a-rather-long-account-name"), 0x9000);

	/* What the display cannot draw */
	memcpy(name, "caf\xc3\xa9\x01:x", 9);
	name[9] = '\0';
	CHECK_EQ(put(name, TOTP_SHA1, 6, PROP_SHOW), 0x9000);
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "caf???");
	CHECK_EQ(delete(name), 0x9000);

	/* A name that starts with the colon, a slash without a period */
	CHECK_EQ(put(":x", TOTP_SHA1, 6, PROP_SHOW), 0x9000);
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), ":x");
	CHECK_EQ(delete(":x"), 0x9000);
	CHECK_EQ(put("/x", TOTP_SHA1, 6, PROP_SHOW), 0x9000);
	CHECK(oath_show_next());
	CHECK_STR(mock_ui_text(), "/x");
	run(1200);
	CHECK_EQ(mock_ui_code_period(), 30);
}

TEST(alone_does_not_need_a_host_session)
{
	start();
	CHECK_EQ(put("Example:me", TOTP_SHA1, 8, PROP_SHOW), 0x9000);
	applet_oath.deselect();
	clock_set(T0 - 20);
	ui_idle();
	CHECK(oath_show_next());
	run(1200);
	CHECK_STR(mock_ui_text(), "07081804");
}

TEST_MAIN()
