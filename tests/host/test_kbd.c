/*
 * Keyboard: the reports kbd_type() and kbd_send_keys() produce. The test
 * plays a host with US layout.
 * TEST_NO_APPS: needs no feature.
 */
#include "core/time.h"
#include "transport/kbd.h"
#include "test.h"

#define MAX_REPORTS 512

static uint8_t reports[MAX_REPORTS][USB_KBD_REPORT_SIZE];
static int report_count;

/* Fetches everything the device has sent */
static void collect(void)
{
	report_count = 0;
	while (report_count < MAX_REPORTS &&
			mock_usb_host_kbd_recv(reports[report_count]))
		report_count++;
}

/* Report i has these modifiers and this one key (0: none) */
static bool report_is(int i, uint8_t mods, uint8_t usage)
{
	const uint8_t expect[USB_KBD_REPORT_SIZE] = { mods, 0, usage };

	return i < report_count &&
		memcmp(reports[i], expect, sizeof(expect)) == 0;
}

/* The character a key gives on a US keyboard, 0 if none */
static char us_layout(uint8_t usage, bool shift)
{
	static const char plain[] = "1234567890\n\033\b\t -=[]\\\0;'`,./";
	static const char shifted[] = "!@#$%^&*()\n\033\b\t _+{}|\0:\"~<>?";

	if (usage >= 0x04 && usage <= 0x1d)
		return (shift ? 'A' : 'a') + (usage - 0x04);
	if (usage >= 0x1e && usage <= 0x38)
		return (shift ? shifted : plain)[usage - 0x1e];
	return 0;
}

/*
 * What a host makes of the collected reports: a key that is down in a
 * report and was not in the one before is a key press. Checks on the way
 * that the reports are well formed and that all keys are up at the end.
 */
static const char *typed(void)
{
	static char text[MAX_REPORTS + 1];
	uint8_t prev = 0;
	int n = 0;

	for (int i = 0; i < report_count; i++) {
		const uint8_t *r = reports[i];

		/* One key at a time, only the shift keys as modifiers */
		CHECK_EQ(r[0] & ~KBD_MOD_LSHIFT, 0);
		CHECK_EQ(r[1], 0);
		for (int k = 3; k < USB_KBD_REPORT_SIZE; k++)
			CHECK_EQ(r[k], 0);
		if (r[2] && r[2] != prev) {
			char c = us_layout(r[2], r[0] & KBD_MOD_LSHIFT);

			CHECK(c != 0);
			text[n++] = c;
		}
		prev = r[2];
	}
	if (report_count)
		CHECK(report_is(report_count - 1, 0, 0));
	text[n] = '\0';
	return text;
}

TEST(different_keys_follow_each_other_directly)
{
	kbd_init();
	kbd_type("abc");
	collect();
	CHECK_EQ(report_count, 4);
	CHECK(report_is(0, 0, 0x04));
	CHECK(report_is(1, 0, 0x05));
	CHECK(report_is(2, 0, 0x06));
	CHECK(report_is(3, 0, 0));
}

TEST(repeated_key_is_released_in_between)
{
	kbd_init();
	kbd_type("aab");
	collect();
	CHECK_EQ(report_count, 5);
	CHECK(report_is(0, 0, 0x04));
	CHECK(report_is(1, 0, 0));
	CHECK(report_is(2, 0, 0x04));
	CHECK(report_is(3, 0, 0x05));
	CHECK(report_is(4, 0, 0));
}

TEST(shift_changes_between_reports_without_a_key)
{
	kbd_init();
	kbd_type("aBCd");
	collect();
	CHECK_EQ(report_count, 7);
	CHECK(report_is(0, 0, 0x04));
	CHECK(report_is(1, 0, 0));
	CHECK(report_is(2, KBD_MOD_LSHIFT, 0x05));
	CHECK(report_is(3, KBD_MOD_LSHIFT, 0x06));
	CHECK(report_is(4, 0, 0));
	CHECK(report_is(5, 0, 0x07));
	CHECK(report_is(6, 0, 0));

	/* The same key with and without shift */
	kbd_type("1!");
	collect();
	CHECK_EQ(report_count, 4);
	CHECK(report_is(0, 0, 0x1e));
	CHECK(report_is(1, 0, 0));
	CHECK(report_is(2, KBD_MOD_LSHIFT, 0x1e));
	CHECK(report_is(3, 0, 0));
}

TEST(enter_and_tab)
{
	kbd_init();
	kbd_type("a\tb\n");
	collect();
	CHECK_EQ(report_count, 5);
	CHECK(report_is(0, 0, 0x04));
	CHECK(report_is(1, 0, KBD_KEY_TAB));
	CHECK(report_is(2, 0, 0x05));
	CHECK(report_is(3, 0, KBD_KEY_ENTER));
	CHECK(report_is(4, 0, 0));
}

TEST(every_printable_character)
{
	char all[0x7f - 0x20 + 1];

	for (int c = 0x20; c < 0x7f; c++)
		all[c - 0x20] = c;
	all[0x7f - 0x20] = '\0';

	kbd_init();
	kbd_type(all);
	collect();
	CHECK_STR(typed(), all);
}

TEST(sample_strings)
{
	static const char *const samples[] = {
		"Hello, World!\n",
		"cccccckdvvulethkhtvkrtbeukiettbgjttfnbvjlu\n",
		"aaaa",
		"AAbb  11!!@@\n\n\t\t",
		"user@example.org\tP4ss/w0rd~{[(<|>)]}\\^_`\n",
		"https://example.org/?a=1&b=%20#x;y:'z'\"$*+-\n",
		"0123456789 012345 6789",
	};

	kbd_init();
	for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); i++) {
		kbd_type(samples[i]);
		collect();
		CHECK_STR(typed(), samples[i]);
		/* At most a press and a release per character */
		CHECK(report_count <= 2 * (int)strlen(samples[i]));
	}
}

TEST(other_characters_are_skipped)
{
	kbd_init();
	kbd_type("a\001\r\033\177\200\351\377b");
	collect();
	CHECK_STR(typed(), "ab");
	CHECK_EQ(report_count, 3);

	kbd_type("");
	kbd_type("\r\001");
	collect();
	CHECK_EQ(report_count, 0);
}

TEST(raw_keys)
{
	/* Ctrl+Alt+Delete, F5, F5, the left GUI key alone, nothing, x */
	static const uint8_t usage[] = { 0x4c, 0x3e, 0x3e, 0x00, 0x00, 0x1b };
	static const uint8_t mods[] = {
		KBD_MOD_LCTRL | KBD_MOD_LALT, 0, 0, KBD_MOD_LGUI, 0,
		KBD_MOD_RSHIFT,
	};

	kbd_init();
	kbd_send_keys(usage, mods, sizeof(usage));
	collect();
	CHECK_EQ(report_count, 10);
	CHECK(report_is(0, KBD_MOD_LCTRL | KBD_MOD_LALT, 0x4c));
	CHECK(report_is(1, 0, 0));
	CHECK(report_is(2, 0, 0x3e));
	CHECK(report_is(3, 0, 0));
	CHECK(report_is(4, 0, 0x3e));
	CHECK(report_is(5, 0, 0));
	CHECK(report_is(6, KBD_MOD_LGUI, 0));
	CHECK(report_is(7, 0, 0));
	CHECK(report_is(8, KBD_MOD_RSHIFT, 0x1b));
	CHECK(report_is(9, 0, 0));

	/* Without modifiers */
	kbd_send_keys(usage, NULL, 2);
	collect();
	CHECK_EQ(report_count, 3);
	CHECK(report_is(0, 0, 0x4c));
	CHECK(report_is(1, 0, 0x3e));
	CHECK(report_is(2, 0, 0));

	kbd_send_keys(usage, mods, 0);
	collect();
	CHECK_EQ(report_count, 0);
}

TEST(gives_up_when_the_host_does_not_poll)
{
	kbd_init();
	CHECK(kbd_ready());
	mock_usb_set_tx_busy(true);
	CHECK(!kbd_ready());
	CHECK(!kbd_type("a long text that would take a long time"));
	CHECK(millis() >= KBD_REPORT_TIMEOUT_MS);
	CHECK(millis() < 2 * KBD_REPORT_TIMEOUT_MS);
	mock_usb_set_tx_busy(false);
	collect();
	CHECK_EQ(report_count, 0);
	/* Nothing was pressed, so there is nothing to release */
	kbd_task();
	collect();
	CHECK_EQ(report_count, 0);

	CHECK(kbd_type("ok"));
	collect();
	CHECK_STR(typed(), "ok");
}

TEST(result_tells_whether_everything_was_sent)
{
	static const uint8_t keys[] = { 0x04, 0x05, 0x06 };

	kbd_init();
	CHECK(kbd_type("abc"));
	CHECK(kbd_send_keys(keys, NULL, sizeof(keys)));
	/* Nothing to type is not a failure */
	CHECK(kbd_type(""));
	CHECK(kbd_type("\x01\x02"));
	CHECK(kbd_send_keys(keys, NULL, 0));
	collect();

	/* The host stops at each report in turn: 3 keys and the release */
	for (int n = 0; n < 4; n++) {
		mock_usb_set_tx_busy_after(n);
		CHECK(!kbd_type("abc"));
		mock_usb_set_tx_busy(false);
		kbd_task();
		collect();
		mock_usb_set_tx_busy_after(n);
		CHECK(!kbd_send_keys(keys, NULL, sizeof(keys)));
		mock_usb_set_tx_busy(false);
		kbd_task();
		collect();
	}
	/*
	 * The release was taken as the last report before the host
	 * stopped, but it has not fetched it: not sent either
	 */
	mock_usb_set_tx_busy_after(4);
	CHECK(!kbd_type("abc"));
	mock_usb_set_tx_busy(false);
	collect();
	CHECK_EQ(report_count, 4);
	CHECK(report_is(3, 0, 0));
	CHECK(kbd_type("abc"));
	collect();
	CHECK_STR(typed(), "abc");
}

TEST(key_is_released_later_if_typing_was_given_up)
{
	uint32_t before;

	kbd_init();
	/* The host takes two reports, "a" and "b" down, and then stops */
	mock_usb_set_tx_busy_after(2);
	CHECK(!kbd_type("abc"));
	CHECK(millis() >= KBD_REPORT_TIMEOUT_MS);
	collect();
	CHECK_EQ(report_count, 2);
	CHECK(report_is(1, 0, 0x05));

	/* Still stopped */
	kbd_task();
	collect();
	CHECK_EQ(report_count, 0);

	/* The main loop lets go of the key as soon as it can */
	mock_usb_set_tx_busy(false);
	before = millis();
	kbd_task();
	collect();
	CHECK_EQ(report_count, 1);
	CHECK(report_is(0, 0, 0));
	CHECK_EQ(millis(), before);
	kbd_task();
	collect();
	CHECK_EQ(report_count, 0);
}

TEST(types_nothing_while_not_configured)
{
	kbd_init();
	mock_usb_set_configured(false);
	CHECK(!kbd_ready());
	CHECK(!kbd_type("abc"));
	CHECK(!kbd_send_keys((const uint8_t *)"\x04", NULL, 1));
	/* Without waiting for the timeout */
	CHECK_EQ(millis(), 0);
	kbd_task();
	mock_usb_set_configured(true);
	CHECK(kbd_ready());
	collect();
	CHECK_EQ(report_count, 0);
}

TEST_MAIN()
