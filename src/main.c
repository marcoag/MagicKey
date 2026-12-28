/*
 * magickey: security key firmware for the CH582M LED name badge.
 *
 * The main loop is cooperative: every part gets called in turn and must
 * return quickly, except while it handles a request (crypto, waiting for
 * a button), during which the other parts wait. Interrupts only refresh
 * the display, count time, scan the buttons and queue USB packets.
 */
#include "board/board.h"
#include "board/button.h"
#include "core/app.h"
#include "core/store.h"
#include "core/time.h"
#include "core/ui.h"
#include "transport/ccid.h"
#include "transport/ctaphid.h"
#include "transport/kbd.h"
#include "usb/usb.h"

#define BOOT_TEXT "MAGICKEY"
#define BOOT_TEXT_MS 4000

/* Long press on the idle screen: OTP slot 1 on KEY1, slot 2 on KEY2. */
static void buttons_task(void)
{
	bool long1 = btn_take_long(KEY1);
	bool long2 = btn_take_long(KEY2);

	/* Short presses have no function on their own yet */
	(void)btn_take_down(KEY1);
	(void)btn_take_down(KEY2);
	(void)btn_take_press(KEY1);
	(void)btn_take_press(KEY2);

	if (!ui_is_idle())
		return;
	if (long1)
		otp_button_event(1);
	else if (long2)
		otp_button_event(2);
}

int main(void)
{
	bool booting = true;

	board_init();
	ui_show(BOOT_TEXT);

	store_init();
	usb_init();
	ctaphid_init();
	ccid_init();
	kbd_init();
	app_init_all();

	for (;;) {
		ctaphid_task();
		ccid_task();
		kbd_task();
		app_tick_all();
		buttons_task();
		clock_tick();
		ui_tick();

		if (booting && millis() >= BOOT_TEXT_MS) {
			booting = false;
			ui_idle();
		}
	}
}
