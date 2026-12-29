/* The menu on the badge: the gesture, the items, the factory reset. */
#include "ui_host.h"
#include "test.h"

#define RECORD STORE_ID(STORE_OWNER_U2F, 1)

/* Both buttons for 1.3 s; the menu is open afterwards. */
static void open_menu(void)
{
	ui_idle();
	loop_ms(100);
	key_press_at(0, KEY1, 1300);
	key_press_at(50, KEY2, 1300);
	loop_ms(1700);
}

/* A short press, and time for the menu to act on it. */
static void tap(int key)
{
	key_press_at(0, key, 200);
	loop_ms(500);
}

static bool label_is(const char *label)
{
	return strcmp(text, label) == 0 && ui_menu_shown();
}

/* Opens the menu and steps to an item. */
static void go_to(const char *label)
{
	open_menu();
	for (int i = 0; i < 5 && !label_is(label); i++)
		tap(KEY2);
	CHECK(label_is(label));
}

/*
 * The actions of the menu block, so the main loop of the test cannot look
 * at them half-way. This hook does: it notes the state at one moment.
 */
static uint32_t probe_ms;
static int probe_actions; /* wipes + jumps to the boot loader by then */
static char probe_text[UI_TEXT_MAX + 1];

static void probe(void)
{
	if (millis() != probe_ms)
		return;
	probe_actions = wipe_count + bootloader_count;
	strcpy(probe_text, text);
}

static void probe_in(uint32_t ms)
{
	probe_ms = millis() + ms;
	probe_actions = -1;
	probe_text[0] = '\0';
	host_ms_hook = probe;
}

TEST(both_buttons_for_a_second_open_the_menu)
{
	ui_host_reset();
	ui_idle();
	loop_ms(100);
	key_at(0, KEY1, true);
	key_at(80, KEY2, true);
	loop_ms(900);
	CHECK(!menu_is_open());
	CHECK(ui_is_idle());
	loop_ms(400);
	CHECK(menu_is_open());
	CHECK(!ui_is_idle());
	CHECK(label_is("INFO"));
	/* Still held: nothing happens, also not after the release */
	loop_ms(2000);
	key_at(0, KEY1, false);
	key_at(30, KEY2, false);
	loop_ms(1000);
	CHECK(label_is("INFO"));
	CHECK_EQ(otp_events[1] + otp_events[2], 0);
}

TEST(a_single_long_press_is_still_the_otp_button)
{
	ui_host_reset();
	ui_idle();
	key_press_at(100, KEY1, 800);
	loop_ms(1500);
	CHECK_EQ(otp_events[1], 1);
	CHECK_EQ(otp_events[2], 0);
	key_press_at(100, KEY2, 3000);
	loop_ms(4000);
	CHECK_EQ(otp_events[1], 1);
	CHECK_EQ(otp_events[2], 1);
	CHECK(!menu_is_open());
	CHECK(ui_is_idle());
}

TEST(a_short_press_of_key2_asks_for_the_next_code)
{
	ui_host_reset();
	ui_idle();
	key_press_at(100, KEY2, 200);
	loop_ms(1000);
	CHECK_EQ(show_events, 1);
	CHECK_EQ(otp_events[1] + otp_events[2], 0);
	CHECK(!menu_is_open());

	/* KEY1 has no short press, and a long press is not a short one */
	key_press_at(100, KEY1, 200);
	loop_ms(1000);
	key_press_at(100, KEY2, 800);
	loop_ms(1500);
	CHECK_EQ(show_events, 1);
	CHECK_EQ(otp_events[1], 0);
	CHECK_EQ(otp_events[2], 1);

	/* Not over the text of someone else */
	ui_show("BUSY");
	key_press_at(100, KEY2, 200);
	loop_ms(1000);
	CHECK_EQ(show_events, 1);
	CHECK_STR(text, "BUSY");

	/* But over a code the feature itself has put up */
	ui_show_code("492031", 15, 30);
	show_active = true;
	key_press_at(100, KEY2, 200);
	loop_ms(1000);
	CHECK_EQ(show_events, 2);
	/* The long press stays without effect there */
	key_press_at(100, KEY2, 800);
	loop_ms(1500);
	CHECK_EQ(show_events, 2);
	CHECK_EQ(otp_events[2], 1);
}

TEST(buttons_of_the_menu_do_not_ask_for_a_code)
{
	ui_host_reset();
	open_menu();
	tap(KEY2);
	tap(KEY2);
	go_to("EXIT");
	tap(KEY1);
	CHECK(!menu_is_open());
	loop_ms(500);
	CHECK_EQ(show_events, 0);

	/* Nor the answer to a question */
	key_press_at(300, KEY2, 200);
	CHECK_EQ(ui_confirm("LOGIN?", 5000, NULL), UI_NO);
	loop_ms(1000);
	CHECK_EQ(show_events, 0);
}

TEST(both_buttons_released_early_do_nothing)
{
	ui_host_reset();
	ui_idle();
	key_press_at(100, KEY1, 800);
	key_press_at(200, KEY2, 600);
	loop_ms(3000);
	CHECK(!menu_is_open());
	CHECK(ui_is_idle());
	CHECK_EQ(otp_events[1] + otp_events[2], 0);
	CHECK_EQ(show_events, 0);

	/* One of them stays down afterwards: still nothing */
	key_press_at(100, KEY1, 3000);
	key_press_at(200, KEY2, 600);
	loop_ms(4000);
	CHECK(!menu_is_open());
	CHECK_EQ(otp_events[1] + otp_events[2], 0);

	/* And the buttons work again */
	key_press_at(100, KEY2, 800);
	loop_ms(1500);
	CHECK_EQ(otp_events[2], 1);
}

TEST(no_menu_unless_idle)
{
	ui_host_reset();
	ui_show("BUSY");
	key_press_at(0, KEY1, 2000);
	key_press_at(50, KEY2, 2000);
	loop_ms(3000);
	CHECK(!menu_is_open());
	CHECK_STR(text, "BUSY");
	CHECK_EQ(otp_events[1] + otp_events[2], 0);
}

TEST(key2_steps_through_the_items_and_wraps)
{
	static const char *const order[] = {
		"INFO", "FLASH", "RESET", "OFF", "EXIT", "INFO", "FLASH",
	};
	int marks;

	ui_host_reset();
	open_menu();
	for (int i = 0; i < 7; i++) {
		CHECK(label_is(order[i]));
		/* Five marks on the bottom row, the current one longer */
		marks = lit_in_row(LED_ROWS - 1, 0, LED_COLS);
		CHECK_EQ(marks, 4 + 3);
		CHECK(lit_in_row(3, 0, LED_COLS) > 0);
		tap(KEY2);
	}
	CHECK(menu_is_open());
	CHECK_EQ(wipe_count + poweroff_count + bootloader_count, 0);
}

TEST(exit_long_key2_and_timeout_close_it)
{
	ui_host_reset();
	go_to("EXIT");
	tap(KEY1);
	CHECK(!menu_is_open());
	CHECK(ui_is_idle());

	open_menu();
	tap(KEY2);
	key_press_at(0, KEY2, 800);
	loop_ms(1200);
	CHECK(!menu_is_open());
	CHECK(ui_is_idle());
	CHECK_EQ(otp_events[2], 0);

	open_menu();
	tap(KEY2);
	loop_ms(MENU_TIMEOUT_MS - 1000);
	CHECK(menu_is_open());
	loop_ms(1100);
	CHECK(!menu_is_open());
	CHECK(ui_is_idle());

	/* It opens again afterwards */
	open_menu();
	CHECK(label_is("INFO"));
}

TEST(info_shows_version_and_board)
{
	uint16_t first[LED_COLS];

	ui_host_reset();
	open_menu();
	tap(KEY1);
	CHECK(menu_is_open());
	CHECK_STR(text, "MAGIC KEY host-test REV2 KEYS4");
	CHECK_EQ(lit_in_row(LED_ROWS - 1, 0, LED_COLS), 0);
	memcpy(first, fb, sizeof(fb));
	loop_ms(3000);
	CHECK(memcmp(first, fb, sizeof(fb)) != 0);
	/* Any button goes back to the list */
	tap(KEY1);
	CHECK(label_is("INFO"));
	tap(KEY1);
	CHECK_STR(text, "MAGIC KEY host-test REV2 KEYS4");
	tap(KEY2);
	CHECK(label_is("INFO"));
}

TEST(reset_wipes_once_after_question_and_long_press)
{
	uint8_t buf[4];

	ui_host_reset();
	CHECK_EQ(store_write(RECORD, "key", 3), 0);
	go_to("RESET");

	key_press_at(0, KEY1, 200); /* select */
	key_press_at(1000, KEY1, 200); /* yes */
	key_press_at(2000, KEY1, 3500); /* the long press */
	probe_in(4900);
	loop_ms(8000);
	/* Not at 4.9 s: the press had not lasted three seconds yet */
	CHECK_EQ(probe_actions, 0);
	CHECK_STR(probe_text, "HOLD K1");
	CHECK_EQ(wipe_count, 1);
	CHECK_EQ(reset_count, 1);
	CHECK_EQ(store_read(RECORD, buf, sizeof(buf)), STORE_ERR_NOT_FOUND);
	CHECK(!menu_is_open());

	loop_ms(20000);
	CHECK_EQ(wipe_count, 1);
	CHECK_EQ(reset_count, 1);
	CHECK_EQ(poweroff_count + bootloader_count, 0);
}

TEST(reset_given_up_keeps_everything)
{
	uint8_t buf[4];

	ui_host_reset();
	CHECK_EQ(store_write(RECORD, "key", 3), 0);

	/* No at the question */
	go_to("RESET");
	key_press_at(0, KEY1, 200);
	key_press_at(1000, KEY2, 200);
	loop_ms(3000);
	CHECK(!menu_is_open());
	CHECK(ui_is_idle());

	/* Question not answered */
	go_to("RESET");
	key_press_at(0, KEY1, 200);
	loop_ms(MENU_CONFIRM_MS + 2000);
	CHECK(ui_is_idle());

	/* Yes, but the press is too short */
	go_to("RESET");
	key_press_at(0, KEY1, 200);
	key_press_at(1000, KEY1, 200);
	key_press_at(2000, KEY1, 2500);
	loop_ms(2000 + MENU_CONFIRM_MS + 3000);
	CHECK(ui_is_idle());

	/* Yes, and the same press just goes on: it has to be a new one */
	go_to("RESET");
	key_press_at(0, KEY1, 200);
	key_press_at(1000, KEY1, 8000);
	loop_ms(2000 + MENU_CONFIRM_MS + 3000);
	CHECK(ui_is_idle());

	/* Yes, then KEY2 during the long press */
	go_to("RESET");
	key_press_at(0, KEY1, 200);
	key_press_at(1000, KEY1, 200);
	key_press_at(2000, KEY1, 5000);
	key_press_at(3500, KEY2, 200);
	loop_ms(9000);
	CHECK(ui_is_idle());

	CHECK_EQ(wipe_count, 0);
	CHECK_EQ(reset_count, 0);
	CHECK_EQ(store_read(RECORD, buf, sizeof(buf)), 3);
}

TEST(flash_jumps_only_with_the_boot_button_held)
{
	ui_host_reset();
	go_to("FLASH");
	key_press_at(0, KEY1, 200); /* select */
	key_press_at(1000, KEY1, 200); /* yes */
	/* KEY2 is the button on the boot pin */
	key_press_at(2000, KEY2, 1500);
	key_press_at(2000, KEY_BOOT, 1500);
	probe_in(2400);
	loop_ms(4400);
	CHECK_EQ(probe_actions, 0);
	CHECK_STR(probe_text, "HOLD K2");
	CHECK_EQ(bootloader_count, 1);
	CHECK(bootloader_key_held);
	CHECK(!menu_is_open());

	/* Declined */
	go_to("FLASH");
	key_press_at(0, KEY1, 200);
	key_press_at(1000, KEY2, 200);
	key_press_at(1000, KEY_BOOT, 200);
	loop_ms(4000);
	CHECK_EQ(bootloader_count, 1);

	/* Accepted but the boot button never pressed, or the other one */
	go_to("FLASH");
	key_press_at(0, KEY1, 200);
	key_press_at(1000, KEY1, 200);
	loop_ms(2000 + MENU_CONFIRM_MS);
	go_to("FLASH");
	key_press_at(0, KEY1, 200);
	key_press_at(1000, KEY1, 200);
	key_press_at(2000, KEY1, 1000);
	loop_ms(2000 + MENU_CONFIRM_MS);
	CHECK_EQ(bootloader_count, 1);
	CHECK(ui_is_idle());
	CHECK_EQ(wipe_count + poweroff_count + reset_count, 0);
}

TEST(flash_with_swapped_keys_asks_for_key1)
{
	ui_host_reset();
	host_boot_key = KEY1;
	go_to("FLASH");
	key_press_at(0, KEY1, 200); /* select */
	key_press_at(1000, KEY1, 200); /* yes */
	key_press_at(1000, KEY_BOOT, 200);
	key_press_at(2000, KEY1, 1500);
	key_press_at(2000, KEY_BOOT, 1500);
	probe_in(1900);
	loop_ms(3900);
	/* The press that said yes was on the boot pin, and did not count */
	CHECK_EQ(probe_actions, 0);
	CHECK_STR(probe_text, "HOLD K1");
	CHECK_EQ(bootloader_count, 1);
	CHECK(bootloader_key_held);
}

TEST(off_waits_for_the_buttons_and_powers_off)
{
	ui_host_reset();
	go_to("OFF");
	tap(KEY1);
	loop_ms(1000);
	CHECK_EQ(poweroff_count, 1);
	CHECK(!btn_is_down(KEY1) && !btn_is_down(KEY2));
	CHECK_EQ(wipe_count + bootloader_count + reset_count, 0);
}

TEST(a_request_from_the_host_ends_the_menu)
{
	ui_host_reset();
	go_to("RESET");
	/* A feature asks while the menu is open */
	key_press_at(500, KEY1, 200);
	CHECK_EQ(ui_confirm("LOGIN?", 5000, NULL), UI_YES);
	loop_ms(100);
	CHECK(!menu_is_open());
	CHECK(ui_is_idle());
	/* The buttons are not the menu's any more */
	tap(KEY1);
	tap(KEY2);
	CHECK(ui_is_idle());
	CHECK_EQ(wipe_count, 0);

	/* The same with a status text */
	go_to("OFF");
	ui_show("SIGNING");
	loop_ms(100);
	CHECK(!menu_is_open());
	tap(KEY1);
	CHECK_EQ(poweroff_count, 0);
	CHECK_STR(text, "SIGNING");
}

TEST_MAIN()
