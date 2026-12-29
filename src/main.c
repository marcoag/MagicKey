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
#include "board/menu.h"
#include "board/ui_board.h"
#include "core/app.h"
#include "core/store.h"
#include "core/time.h"
#include "core/ui.h"
#include "transport/ccid.h"
#include "transport/ctaphid.h"
#include "transport/kbd.h"
#include "usb/usb.h"

/*
 * Both buttons held together open the menu (board/menu.c). Otherwise, a
 * long press on the idle screen: OTP slot 1 on KEY1, slot 2 on KEY2. A
 * short press of KEY2 on the idle screen shows the next code of the OATH
 * feature, and the one after it while a code is up.
 */
static void buttons_task(void)
{
	bool long1, long2, press2;

	if (menu_task())
		return;

	long1 = btn_take_long(KEY1);
	long2 = btn_take_long(KEY2);
	press2 = btn_take_press(KEY2);

	/* The other events have no function on their own */
	(void)btn_take_down(KEY1);
	(void)btn_take_down(KEY2);
	(void)btn_take_press(KEY1);

	if (press2 && (ui_is_idle() || app_show_active())) {
		app_show_next();
		return;
	}
	if (!ui_is_idle())
		return;
	if (long1)
		otp_button_event(1);
	else if (long2)
		otp_button_event(2);
}

int main(void)
{
	board_init();

	/*
	 * The boot animation is a screen like any other: ui_tick() plays it
	 * from the loop below and shows the idle screen after it, so the USB
	 * device is up and answering while it runs.
	 */
	ui_init();
	ui_boot();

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
	}
}
