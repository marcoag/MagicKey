/* Keyboard transport: typing through boot keyboard reports, see kbd.h. */
#include <string.h>

#include "core/time.h"
#include "transport/kbd.h"
#include "usb/usb.h"

#define SHIFT 0x80 /* in the layout table: with left shift */

/* US layout: the keys that are neither letters nor digits */
static const struct {
	char c;
	uint8_t key;
} punctuation[] = {
	{ ' ', 0x2c },
	{ '!', 0x1e | SHIFT },
	{ '"', 0x34 | SHIFT },
	{ '#', 0x20 | SHIFT },
	{ '$', 0x21 | SHIFT },
	{ '%', 0x22 | SHIFT },
	{ '&', 0x24 | SHIFT },
	{ '\'', 0x34 },
	{ '(', 0x26 | SHIFT },
	{ ')', 0x27 | SHIFT },
	{ '*', 0x25 | SHIFT },
	{ '+', 0x2e | SHIFT },
	{ ',', 0x36 },
	{ '-', 0x2d },
	{ '.', 0x37 },
	{ '/', 0x38 },
	{ ':', 0x33 | SHIFT },
	{ ';', 0x33 },
	{ '<', 0x36 | SHIFT },
	{ '=', 0x2e },
	{ '>', 0x37 | SHIFT },
	{ '?', 0x38 | SHIFT },
	{ '@', 0x1f | SHIFT },
	{ '[', 0x2f },
	{ '\\', 0x31 },
	{ ']', 0x30 },
	{ '^', 0x23 | SHIFT },
	{ '_', 0x2d | SHIFT },
	{ '`', 0x35 },
	{ '{', 0x2f | SHIFT },
	{ '|', 0x31 | SHIFT },
	{ '}', 0x30 | SHIFT },
	{ '~', 0x35 | SHIFT },
	{ '\n', KBD_KEY_ENTER },
	{ '\t', KBD_KEY_TAB },
};

/* What the host has been told last: true if a key or modifier is down */
static bool down;
static uint8_t down_usage, down_mods;

void kbd_init(void)
{
	down = false;
	down_usage = down_mods = 0;
}

void kbd_task(void)
{
	static const uint8_t released[USB_KBD_REPORT_SIZE];

	if (down && usb_kbd_write(released))
		down = false;
}

bool kbd_ready(void)
{
	return usb_configured() && !usb_kbd_tx_busy();
}

/* Key code of a character, with SHIFT; 0 if it cannot be typed. */
static uint8_t key_of(char c)
{
	if (c >= 'a' && c <= 'z')
		return 0x04 + (c - 'a');
	if (c >= 'A' && c <= 'Z')
		return (0x04 + (c - 'A')) | SHIFT;
	if (c >= '1' && c <= '9')
		return 0x1e + (c - '1');
	if (c == '0')
		return 0x27;
	for (size_t i = 0; i < sizeof(punctuation) / sizeof(punctuation[0]);
			i++) {
		if (punctuation[i].c == c)
			return punctuation[i].key;
	}
	return 0;
}

static bool timed_out(uint32_t start)
{
	if (!usb_configured())
		return true;
	return (uint32_t)(millis() - start) >= KBD_REPORT_TIMEOUT_MS;
}

static bool send_report(uint8_t mods, uint8_t usage)
{
	uint8_t report[USB_KBD_REPORT_SIZE] = { mods, 0, usage };
	uint32_t start = millis();

	while (!usb_kbd_write(report)) {
		if (timed_out(start))
			return false;
		delay_ms(1);
	}
	down = mods || usage;
	down_usage = usage;
	down_mods = mods;
	return true;
}

/*
 * Presses one key. The key before it stays down until then, unless it is
 * the same key or the modifiers differ: the host would miss the second
 * press of a repeated key, and must not see a key with the modifiers of
 * its neighbour.
 */
static bool press(uint8_t mods, uint8_t usage)
{
	if (down && (usage == down_usage || mods != down_mods)) {
		if (!send_report(0, 0))
			return false;
	}
	return send_report(mods, usage);
}

/*
 * Releases the last key and waits until the host has that report. True
 * if it has.
 */
static bool finish(void)
{
	uint32_t start;

	if (down && !send_report(0, 0))
		return false;
	start = millis();
	while (usb_kbd_tx_busy()) {
		if (timed_out(start))
			return false;
		delay_ms(1);
	}
	return usb_configured();
}

bool kbd_send_keys(const uint8_t *usage, const uint8_t *mods, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		uint8_t m = mods ? mods[i] : 0;

		if (!usage[i] && !m)
			continue;
		if (!press(m, usage[i]))
			return false;
	}
	return finish();
}

bool kbd_type(const char *ascii)
{
	for (; *ascii; ascii++) {
		uint8_t key = key_of(*ascii);

		if (!key)
			continue;
		if (!press(key & SHIFT ? KBD_MOD_LSHIFT : 0, key & ~SHIFT))
			return false;
	}
	return finish();
}

__attribute__((weak)) void otp_button_event(uint8_t slot)
{
	(void)slot;
}
