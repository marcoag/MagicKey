/* The menu on the badge itself, see menu.h. */
#include <string.h>

#include "button.h"
#include "core/store.h"
#include "core/time.h"
#include "core/ui.h"
#include "menu.h"
#include "power.h"
#include "ui_board.h"
#include "version.h"

enum {
	ITEM_INFO,
	ITEM_FLASH,
	ITEM_RESET,
	ITEM_OFF,
	ITEM_EXIT,
	ITEM_COUNT,
};

static const char *const menu_labels[ITEM_COUNT] = {
	"INFO", "FLASH", "RESET", "OFF", "EXIT",
};

static enum { MENU_CLOSED, MENU_LIST, MENU_INFO } menu_state;
static int menu_item;
static uint32_t menu_input_ms; /* last button */
static bool chord;
static uint32_t chord_ms;

static void menu_show_item(void)
{
	menu_state = MENU_LIST;
	menu_input_ms = millis();
	ui_menu(menu_labels[menu_item], menu_item, ITEM_COUNT);
}

static void menu_close(void)
{
	menu_state = MENU_CLOSED;
	btn_flush();
	ui_idle();
}

/* Version and board flags as one scrolling line. */
static void menu_info(void)
{
	static char info[UI_TEXT_MAX + 1];

	info[0] = '\0';
	strncat(info, "MAGIC KEY " VERSION " ", UI_TEXT_MAX);
	strncat(info, board_flags(), UI_TEXT_MAX - strlen(info));
	menu_state = MENU_INFO;
	menu_input_ms = millis();
	ui_menu(info, 0, 0);
}

static bool key1_down(void)
{
	return btn_is_down(KEY1);
}

/*
 * The boot loader of the chip looks at its boot pin, so the button on that
 * pin has to be held while we jump there.
 */
static void menu_flash(void)
{
	int key = boot_key();

	menu_state = MENU_CLOSED;
	if (ui_confirm("FLASH MODE?", MENU_CONFIRM_MS, NULL) != UI_YES)
		return;
	if (!ui_hold(key == KEY1 ? "HOLD K1" : "HOLD K2", boot_key_down,
			key == KEY1 ? KEY2 : KEY1, MENU_BOOT_HOLD_MS,
			MENU_CONFIRM_MS))
		return;
	enter_bootloader();
}

/* Factory reset: a question, then a long press, then everything is gone. */
static void menu_reset(void)
{
	menu_state = MENU_CLOSED;
	if (ui_confirm("WIPE ALL KEYS?", MENU_CONFIRM_MS, NULL) != UI_YES)
		return;
	if (!ui_hold("HOLD K1", key1_down, KEY2, MENU_RESET_HOLD_MS,
			MENU_CONFIRM_MS))
		return;
	store_wipe();
	ui_show("WIPED");
	delay_ms(1000);
	/* Start again, so that nothing keeps a copy of a key in RAM */
	system_reset();
}

static void menu_off(void)
{
	uint32_t start = millis();

	menu_state = MENU_CLOSED;
	ui_show("BYE");
	delay_ms(500);
	/* A button that is still down would wake the badge up again */
	while ((btn_is_down(KEY1) || btn_is_down(KEY2)) &&
			(uint32_t)(millis() - start) < 3000)
		delay_ms(10);
	poweroff();
}

static void menu_select(void)
{
	switch (menu_item) {
	case ITEM_INFO:
		menu_info();
		return;
	case ITEM_FLASH:
		menu_flash();
		break;
	case ITEM_RESET:
		menu_reset();
		break;
	case ITEM_OFF:
		menu_off();
		break;
	default:
		break;
	}
	/* Only reached when the action was declined, and in host tests */
	menu_close();
}

/* Closed: watch for both buttons being held together on the idle screen. */
static bool menu_chord(uint32_t now)
{
	bool both = btn_is_down(KEY1) && btn_is_down(KEY2);

	if (!chord) {
		if (!both || !ui_is_idle())
			return false;
		chord = true;
		chord_ms = now;
		return true;
	}
	if (!both || !ui_is_idle()) {
		/* Given up: the presses so far mean nothing */
		chord = false;
		btn_flush();
		return true;
	}
	if ((uint32_t)(now - chord_ms) >= MENU_CHORD_MS) {
		chord = false;
		btn_flush();
		menu_item = 0;
		menu_show_item();
	}
	return true;
}

bool menu_is_open(void)
{
	return menu_state != MENU_CLOSED;
}

bool menu_task(void)
{
	uint32_t now = millis();
	bool press1, press2, long1, long2;

	if (menu_state == MENU_CLOSED)
		return menu_chord(now);

	/* Something else took the display, a request from the host for
	 * instance: the menu is over */
	if (!ui_menu_shown()) {
		menu_state = MENU_CLOSED;
		return false;
	}

	press1 = btn_take_press(KEY1);
	press2 = btn_take_press(KEY2);
	long1 = btn_take_long(KEY1);
	long2 = btn_take_long(KEY2);
	(void)btn_take_down(KEY1);
	(void)btn_take_down(KEY2);

	if (press1 || press2 || long1 || long2)
		menu_input_ms = now;

	if (long2 || (uint32_t)(now - menu_input_ms) >= MENU_TIMEOUT_MS) {
		menu_close();
	} else if (menu_state == MENU_INFO) {
		if (press1 || press2 || long1)
			menu_show_item();
	} else if (press2) {
		menu_item = (menu_item + 1) % ITEM_COUNT;
		menu_show_item();
	} else if (press1) {
		menu_select();
	}
	return true;
}
