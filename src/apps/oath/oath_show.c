/*
 * OATH: codes on the display. Two uses: the code a host has just
 * calculated, and the stand-alone mode, which makes codes from the clock
 * of the badge for the credentials flagged "show on badge".
 */
#include <string.h>

#include "core/time.h"
#include "core/ui.h"
#include "core/ui_ext.h"
#include "core/wipe.h"
#include "apps/oath/oath_int.h"

#define HOST_SHOW_MS 8000 /* a code calculated by a host stays this long */
#define ALONE_SHOW_MS 30000 /* a stand-alone code, unless paged on */
#define NAME_MS 1200 /* a name that fits the display */
#define NAME_PAUSE_MS 900 /* a name that scrolls: rest at both ends, */
#define NAME_CHAR_MS 240 /* and this much per character */
#define NAME_FIT 7
#define NOTE_MS 2000
#define TOUCH_TIMEOUT_MS 15000

enum mode {
	MODE_OFF,
	MODE_NOTE, /* a remark, such as that the clock is not set */
	MODE_HOST, /* the code a host calculated */
	MODE_NAME, /* stand-alone: the name before its code */
	MODE_CODE, /* stand-alone: the code */
};

static struct {
	uint8_t mode;
	uint8_t slot; /* stand-alone: the credential on the display */
	uint8_t next; /* stand-alone: where the search goes on */
	bool touch; /* stand-alone: the user has agreed to this code */
	bool timed; /* the end of the time step is known */
	uint32_t period;
	uint32_t start_ms;
	uint32_t length_ms;
	uint32_t step; /* time step of the code on the display */
	uint32_t drawn; /* clock at the last drawing of the bar */
	char digits[OATH_DIGITS_MAX + 1];
} show;

static void stop(void)
{
	show.mode = MODE_OFF;
	wipe(show.digits, sizeof(show.digits));
}

/* Ends what is shown and gives the display back. */
static void finish(void)
{
	stop();
	ui_idle();
}

static void begin(uint8_t mode, uint32_t length_ms)
{
	show.mode = mode;
	show.start_ms = millis();
	show.length_ms = length_ms;
}

void oath_show_reset(void)
{
	memset(&show, 0, sizeof(show));
}

bool oath_show_active(void)
{
	return show.mode != MODE_OFF;
}

/* Draws the code with what is left of its period at the time now. */
static void draw(uint32_t now)
{
	show.drawn = now;
	/* No bar without the time, or for a period the bar cannot take */
	if (show.timed && show.period <= 255)
		ui_show_code(show.digits,
				(uint8_t)(show.period - now % show.period),
				(uint8_t)show.period);
	else
		ui_show_code(show.digits, 0, 0);
}

void oath_show_host(const struct oath_cred *c, const uint8_t *mac,
		uint8_t mac_len, const uint8_t *chal)
{
	uint32_t period = oath_cred_period(c);
	uint32_t now = clock_get();
	uint32_t step = ((uint32_t)chal[4] << 24) | ((uint32_t)chal[5] << 16) |
		((uint32_t)chal[6] << 8) | chal[7];
	uint32_t length = HOST_SHOW_MS;

	oath_code_digits(oath_truncate(mac, mac_len), c->digits, show.digits);
	show.step = step;
	show.period = period;
	show.timed = false;
	/*
	 * The challenge is the number of the time step and does not say
	 * how far into the step the host is. The bar is drawn only when
	 * the clock of the badge is set and in the same step.
	 */
	if (now && now / period == step &&
			!(chal[0] | chal[1] | chal[2] | chal[3])) {
		uint32_t left = period - now % period;

		show.timed = true;
		if (left < HOST_SHOW_MS / 1000)
			length = left * 1000;
	}
	begin(MODE_HOST, length);
	draw(now);
}

/* Stand-alone: makes the code of the credential in show.slot for now. */
static bool alone_code(uint32_t now)
{
	struct oath_cred c;
	uint8_t mac[OATH_MAC_MAX];
	uint8_t chal[8] = { 0 };
	uint32_t period, step;
	uint8_t len;
	bool ok = false;

	if (oath_cred_load(show.slot, &c))
		return false;
	period = oath_cred_period(&c);
	if (!(c.props & OATH_PROP_SHOW) || !oath_cred_is_totp(&c))
		goto out;
	/* Not without the question it was shown with */
	if ((c.props & OATH_PROP_TOUCH) && !show.touch)
		goto out;
	step = now / period;
	chal[4] = step >> 24;
	chal[5] = step >> 16;
	chal[6] = step >> 8;
	chal[7] = step;
	len = oath_hmac(c.type_algo & OATH_ALGO_MASK, oath_cred_key(&c),
			c.key_len, chal, sizeof(chal), mac);
	oath_code_digits(oath_truncate(mac, len), c.digits, show.digits);
	show.step = step;
	show.period = period;
	show.timed = true;
	ok = true;
out:
	wipe(&c, sizeof(c));
	wipe(mac, sizeof(mac));
	return ok;
}

static void alone_start_code(void)
{
	uint32_t now = clock_get();

	if (!now || !alone_code(now)) {
		finish();
		return;
	}
	begin(MODE_CODE, ALONE_SHOW_MS);
	draw(now);
}

/* The next credential for the display from show.next on, or -1. */
static int alone_find(struct oath_cred *c)
{
	for (uint8_t i = 0; i < OATH_MAX_CREDS; i++) {
		uint8_t slot = (uint8_t)((show.next + i) % OATH_MAX_CREDS);

		if (oath_cred_load(slot, c))
			continue;
		if ((c->props & OATH_PROP_SHOW) && oath_cred_is_totp(c))
			return slot;
	}
	return -1;
}

bool oath_show_next(void)
{
	struct oath_cred c;
	char text[OATH_LABEL_MAX + 2];
	int slot = alone_find(&c);
	bool touch;
	size_t n;

	if (slot < 0) {
		/* Nothing to show: the button does nothing */
		if (show.mode != MODE_OFF)
			finish();
		return false;
	}
	touch = (c.props & OATH_PROP_TOUCH) != 0;
	oath_cred_label(&c, text);
	wipe(&c, sizeof(c));
	n = strlen(text);

	if (!clock_get()) {
		stop();
		ui_show("SET CLOCK");
		begin(MODE_NOTE, NOTE_MS);
		return false;
	}
	stop();
	show.slot = (uint8_t)slot;
	show.next = (uint8_t)((slot + 1) % OATH_MAX_CREDS);
	show.touch = false;

	if (touch) {
		/* The question names the credential */
		text[n] = '?';
		text[n + 1] = '\0';
		if (ui_confirm(text, TOUCH_TIMEOUT_MS, NULL) != UI_YES)
			return false;
		show.touch = true;
		alone_start_code();
		return show.mode == MODE_CODE;
	}
	ui_show(text);
	begin(MODE_NAME, n <= NAME_FIT ? NAME_MS :
			NAME_PAUSE_MS + (uint32_t)n * NAME_CHAR_MS);
	return true;
}

void oath_tick(void)
{
	uint32_t now;
	bool over;

	if (show.mode == MODE_OFF)
		return;
	/*
	 * Something else took the display, and gave it back or still has
	 * it: the code is not drawn over it and not ended with ui_idle().
	 */
	if (ui_is_idle() || ((show.mode == MODE_HOST ||
			show.mode == MODE_CODE) && !ui_code_shown())) {
		stop();
		return;
	}
	over = (uint32_t)(millis() - show.start_ms) >= show.length_ms;

	switch (show.mode) {
	case MODE_NAME:
		if (over)
			alone_start_code();
		return;
	case MODE_HOST:
		if (over) {
			finish();
			return;
		}
		if (!show.timed)
			return;
		now = clock_get();
		/* The clock was taken away or the code has expired */
		if (!now || now / show.period != show.step)
			finish();
		else if (now != show.drawn)
			draw(now);
		return;
	case MODE_CODE:
		now = clock_get();
		if (over || !now) {
			finish();
			return;
		}
		if (now / show.period == show.step) {
			if (now != show.drawn)
				draw(now);
			return;
		}
		/*
		 * A new time step. A credential that requires touch was
		 * confirmed for one code only.
		 */
		if (show.touch || !alone_code(now))
			finish();
		else
			draw(now);
		return;
	default:
		if (over)
			finish();
		return;
	}
}
