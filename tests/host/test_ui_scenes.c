/*
 * Plays every screen of the user interface once, as a smoke test under
 * the sanitizers. With UI_DUMP=file in the environment the frames are
 * also written there as text, which tools/preview.sh turns into the
 * pictures in assets/, and tools/usage-shots.sh into the ones of the
 * README in assets/usage/.
 */
#include "ui_host.h"
#include "test.h"

#define FRAME_MS 40

static FILE *dump;

static void snap(void)
{
	CHECK(lit_count() <= LED_COLS * LED_ROWS);
	if (!dump)
		return;
	fprintf(dump, "frame %d\n", fb_brightness());
	for (int y = 0; y < LED_ROWS; y++) {
		for (int x = 0; x < LED_COLS; x++)
			fputc(lit(x, y) ? '#' : '.', dump);
		fputc('\n', dump);
	}
}

/* While set as host_ms_hook, a frame is taken every FRAME_MS. */
static void record(void)
{
	/* Nothing after the badge has gone off, restarted or left for the
	 * boot loader: here that only counts, and the display goes on */
	if (poweroff_count || reset_count || bootloader_count)
		return;
	if (millis() % FRAME_MS == 0)
		snap();
}

static void scene(const char *name)
{
	ui_host_reset();
	if (dump)
		fprintf(dump, "scene %s %d\n", name, FRAME_MS);
}

/* Starts a scene of one frame without touching the state. */
static void still(const char *name)
{
	if (dump)
		fprintf(dump, "scene %s %d\n", name, FRAME_MS);
	snap();
}

/* Runs the main loop for ms and records it. */
static void play(uint32_t ms)
{
	host_ms_hook = record;
	loop_ms(ms);
	host_ms_hook = NULL;
}

TEST(boot)
{
	scene("boot");
	ui_boot();
	play((uint32_t)logo_frames() * LOGO_FRAME_MS + 400);
	CHECK(ui_is_idle());

	scene("logo");
	ui_boot();
	loop_ms((uint32_t)logo_key_frame() * LOGO_FRAME_MS + 20);
	snap();
	loop_ms((uint32_t)(logo_frames() - 1 - logo_key_frame()) * LOGO_FRAME_MS);
	still("words");
}

TEST(idle_and_busy)
{
	scene("idle");
	ui_idle();
	play(200);

	scene("busy");
	ui_idle();
	host_ms_hook = record;
	for (int i = 0; i < 2400; i++) {
		ui_busy();
		host_delay_ms(1);
	}
}

TEST(text)
{
	scene("text_short");
	ui_show("WORKING");
	snap();

	scene("text_long");
	ui_show("A TEXT THAT IS TOO LONG");
	play(6500);
}

TEST(confirm)
{
	scene("confirm");
	key_press_at(3600, KEY1, 200);
	host_ms_hook = record;
	CHECK_EQ(ui_confirm("LOGIN EXAMPLE.ORG?", 6000, NULL), UI_YES);
	play(1200);

	scene("confirm_short");
	host_ms_hook = record;
	CHECK_EQ(ui_confirm("LOGIN?", 3000, NULL), UI_TIMEOUT);
	play(1000);

	scene("accepted");
	key_press_at(200, KEY1, 200);
	CHECK_EQ(ui_confirm("OK?", 1000, NULL), UI_YES);
	snap();

	scene("declined");
	key_press_at(200, KEY2, 200);
	CHECK_EQ(ui_confirm("OK?", 1000, NULL), UI_NO);
	snap();

	scene("timed_out");
	CHECK_EQ(ui_confirm("OK?", 1000, NULL), UI_TIMEOUT);
	snap();
}

TEST(codes)
{
	scene("code6");
	ui_show_code("492031", 21, 30);
	snap();

	scene("code7");
	ui_show_code("4920318", 9, 30);
	snap();

	scene("code8");
	ui_show_code("49203187", 30, 30);
	snap();

	scene("code_countdown");
	for (int left = 30; left >= 0; left--) {
		ui_show_code("071546", (uint8_t)left, 30);
		snap();
	}
}

TEST(menu)
{
	static const char *const names[] = {
		"menu_info", "menu_flash", "menu_reset", "menu_off", "menu_exit",
	};

	scene("menu_nav");
	ui_idle();
	key_press_at(100, KEY1, 1300);
	key_press_at(150, KEY2, 1300);
	loop_ms(1600);
	CHECK(menu_is_open());
	for (int i = 0; i < 5; i++) {
		still(names[i]);
		key_press_at(10, KEY2, 200);
		loop_ms(500);
	}

	/* INFO */
	scene("info_nav");
	ui_idle();
	key_press_at(100, KEY1, 1300);
	key_press_at(150, KEY2, 1300);
	key_press_at(1700, KEY1, 200);
	loop_ms(2100);
	still("info");
	play(6000);

	/* RESET, given up one second before the wipe */
	scene("reset_nav");
	ui_idle();
	key_press_at(100, KEY1, 1300);
	key_press_at(150, KEY2, 1300);
	key_press_at(1700, KEY2, 200);
	key_press_at(2200, KEY2, 200);
	loop_ms(2700);
	still("reset");
	key_press_at(10, KEY1, 200); /* select */
	key_press_at(3000, KEY1, 200); /* yes */
	key_press_at(4000, KEY1, 2000); /* held, but not long enough */
	play(7500);
	CHECK(!menu_is_open());
	CHECK_EQ(wipe_count, 0);
}

/*
 * The scenes of the README, "Using it" (tools/usage-shots.sh). The texts
 * are the ones the features show; where each comes from is noted, so that
 * a change there is carried over here.
 */

/*
 * A question, answered with KEY1 when it has been read: after two blinks
 * of the mark if it stands still, otherwise when its end has come in.
 * Then the answer and the idle screen.
 */
static void ask(const char *name, const char *text, uint32_t timeout_ms)
{
	uint32_t n = (uint32_t)strlen(text);

	scene(name);
	key_press_at(n <= 6 ? 2000 : 240 * n - 200, KEY1, 200);
	host_ms_hook = record;
	CHECK_EQ(ui_confirm(text, timeout_ms, NULL), UI_YES);
	play(1000);
}

/* A text as ui_show() draws it, for ms. */
static void say(const char *name, const char *text, uint32_t ms)
{
	scene(name);
	ui_show(text);
	play(ms);
}

/* A text with the mark of ui_busy() running under it, for ms. */
static void work(const char *name, const char *text, uint32_t ms)
{
	scene(name);
	ui_show(text);
	host_ms_hook = record;
	while (ms--) {
		ui_busy();
		host_delay_ms(1);
	}
}

/* The idle screen, then both buttons until the menu is open. */
static void open_menu(void)
{
	ui_idle();
	key_press_at(600, KEY1, 1300);
	key_press_at(650, KEY2, 1300);
	play(2200);
	CHECK(menu_is_open());
}

TEST(usage)
{
	/* fido2_ask() in src/apps/fido2: verb, RP id, question mark */
	ask("use_fido2_register", "REGISTER webauthn.io?", 30000);
	ask("use_fido2_login", "LOGIN github.com?", 30000);
	/* OpenSSH registers its keys for the RP id "ssh:" */
	ask("use_ssh_register", "REGISTER ssh:?", 30000);
	ask("use_ssh_login", "LOGIN ssh:?", 30000);
	/* U2F_TEXT_REGISTER, U2F_TEXT_LOGIN in src/apps/u2f/u2f.h */
	ask("use_u2f_register", "REGISTER?", 10000);
	ask("use_u2f_login", "LOGIN?", 10000);

	/* cmd_program() in src/apps/otp/otp_applet.c */
	ask("use_otp_program", "PROGRAM OTP 1?", 30000);
	/* otp_button_event() in src/apps/otp/otp.c */
	say("use_otp_typing", "OTP 1", 40);
	say("use_otp_empty", "EMPTY", 40);
	say("use_otp_nousb", "NO USB", 40);

	/* oath_show_next() in src/apps/oath/oath_show.c: the label of the
	 * credential "Demo:rfc6238" of tools/oath/oath_demo.py, its code
	 * (RFC 6238, appendix B, at 59 s) and the note without the clock */
	say("use_oath_label", "Demo", 40);
	scene("use_oath_code");
	for (int left = 30; left >= 1; left--) {
		ui_show_code("287082", (uint8_t)left, 30);
		snap();
	}
	say("use_oath_setclock", "SET CLOCK", 2000);

	/* touch() in src/apps/openpgp/openpgp.c */
	ask("use_openpgp_sign", "SIGN?", 30000);
	ask("use_openpgp_decrypt", "DECRYPT?", 30000);
	ask("use_openpgp_auth", "AUTH?", 30000);
	/* openpgp_key_generate() in src/apps/openpgp/key.c */
	work("use_openpgp_keygen", "KEYGEN", 1950);

	/* piv_touch() in src/apps/piv/piv.c: verb and slot */
	ask("use_piv_sign", "SIGN 9A?", 30000);
	/* generate_rsa() in src/apps/piv/piv_key.c */
	work("use_piv_keygen", "RSA GEN", 1950);

	/* rng_fail() in src/board/rng.c */
	say("use_rng_err", "RNG ERR", 40);

	/* The menu, by its own code: opened, and through its items */
	scene("use_menu");
	open_menu();
	for (int i = 0; i < 4; i++) {
		key_press_at(700, KEY2, 200);
		play(1000);
	}
	play(700);

	/* FLASH: the question, yes, and the button of the boot pin held
	 * until the firmware leaves for the boot loader */
	scene("use_menu_flash");
	open_menu();
	key_press_at(10, KEY2, 200);
	loop_ms(500);
	if (dump)
		fprintf(dump, "scene use_flash %d\n", FRAME_MS);
	key_press_at(600, KEY1, 200); /* select */
	key_press_at(3400, KEY1, 200); /* yes */
	key_at(4600, KEY_BOOT, true); /* held */
	key_at(5600, KEY_BOOT, false);
	play(5600);
	CHECK_EQ(bootloader_count, 1);

	/* RESET: the question, yes, KEY1 held for 3 s, and the wipe, until
	 * the firmware restarts */
	scene("use_menu_reset");
	open_menu();
	key_press_at(10, KEY2, 200);
	key_press_at(500, KEY2, 200);
	loop_ms(1000);
	if (dump)
		fprintf(dump, "scene use_reset %d\n", FRAME_MS);
	key_press_at(600, KEY1, 200); /* select */
	key_press_at(4100, KEY1, 200); /* yes */
	key_press_at(5300, KEY1, 3400); /* held */
	play(8800);
	CHECK_EQ(wipe_count, 1);
	CHECK_EQ(reset_count, 1);

	/* OFF, until the power goes */
	scene("use_menu_off");
	open_menu();
	key_press_at(10, KEY2, 200);
	key_press_at(500, KEY2, 200);
	key_press_at(1000, KEY2, 200);
	loop_ms(1500);
	if (dump)
		fprintf(dump, "scene use_off %d\n", FRAME_MS);
	key_press_at(600, KEY1, 200); /* select */
	play(1000);
	CHECK_EQ(poweroff_count, 1);
}

__attribute__((constructor)) static void open_dump(void)
{
	const char *path = getenv("UI_DUMP");

	if (path && !(dump = fopen(path, "w"))) {
		perror(path);
		exit(1);
	}
}

TEST_MAIN()
