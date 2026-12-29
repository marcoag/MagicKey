/* The buttons: a long press types the code of a slot. */
#include <string.h>

#include "apps/otp/otp.h"
#include "core/app.h"
#include "core/rng.h"
#include "core/time.h"
#include "core/ui.h"
#include "core/wipe.h"
#include "transport/kbd.h"

/* How long the texts stay after the typing */
#define OTP_SHOW_MS 800
#define OTP_ERROR_MS 1500

/* The timestamp of the modhex format counts at 8 Hz */
#define OTP_TS_MS 125

/* Key codes of the numeric keypad: 1 to 9, then 0 */
#define KEYPAD_1 0x59
#define KEYPAD_0 0x62

/* Longest text: prefix, code, Enter, NUL */
#define TEXT_MAX (2 * OTP_PREFIX_MAX + OTP_SECRET_MAX + 2)

static struct {
	/* Modhex sessions, per record: one usage counter value each */
	bool started[OTP_SLOTS];
	uint8_t session[OTP_SLOTS];
	/* Timestamp: starts at a random value with the first code */
	bool ts_running;
	uint32_t ts, ts_ms;
	/* Our text is on the display */
	bool shown;
	uint32_t shown_ms;
	uint16_t shown_for;
} st;

void otp_init(void)
{
	memset(&st, 0, sizeof(st));
}

void otp_session_reset(uint8_t phys)
{
	if (phys < OTP_SLOTS)
		st.started[phys] = false;
}

static void ts_update(void)
{
	uint32_t n;

	if (!st.ts_running) {
		uint8_t r[3];

		rng_bytes(r, sizeof(r));
		st.ts = r[0] | ((uint32_t)r[1] << 8) | ((uint32_t)r[2] << 16);
		st.ts_ms = millis();
		st.ts_running = true;
	}
	n = (uint32_t)(millis() - st.ts_ms) / OTP_TS_MS;
	st.ts = (st.ts + n) & 0xffffff;
	st.ts_ms += n * OTP_TS_MS;
}

void otp_tick(void)
{
	/* Keeps the timestamp going across the wrap-around of millis() */
	if (st.ts_running)
		ts_update();
	if (st.shown && (uint32_t)(millis() - st.shown_ms) >= st.shown_for) {
		st.shown = false;
		ui_idle();
	}
}

static void show(const char *text, uint16_t ms)
{
	ui_show(text);
	st.shown = true;
	st.shown_ms = millis();
	st.shown_for = ms;
}

/*
 * Builds the text of a slot and moves its counter on, in the store,
 * before anything is typed. Returns the text for the display on failure.
 */
static const char *make_code(uint8_t slot, struct otp_slot *s, char *text)
{
	uint8_t phys = otp_slot_phys(slot);
	uint8_t rnd[2];
	uint64_t counter;
	size_t n;

	switch (s->type) {
	case OTP_TYPE_STATIC:
		memcpy(text, s->secret, s->secret_len);
		text[s->secret_len] = '\0';
		return NULL;

	case OTP_TYPE_HOTP:
		counter = s->counter;
		if (counter >= UINT64_MAX - 1)
			return "USED UP";
		s->counter = counter + 1;
		if (otp_slot_save(slot, s) != OTP_OK)
			return "ERROR";
		memcpy(text, s->prefix, s->prefix_len);
		otp_hotp(s->secret, s->secret_len, counter, s->digits,
				text + s->prefix_len);
		return NULL;

	case OTP_TYPE_AES:
		if (!st.started[phys] || st.session[phys] == 0xff) {
			/* A new session: the next usage counter value */
			if (s->counter >= OTP_AES_USE_MAX)
				return "USED UP";
			s->counter++;
			if (otp_slot_save(slot, s) != OTP_OK)
				return "ERROR";
			st.started[phys] = true;
			st.session[phys] = 0;
		} else {
			st.session[phys]++;
		}
		ts_update();
		rng_bytes(rnd, sizeof(rnd));
		otp_modhex(s->prefix, s->prefix_len, text);
		n = 2 * s->prefix_len;
		otp_aes_token(s->secret + OTP_AES_UID_LEN, s->secret,
				s->counter, st.ts, st.session[phys],
				rnd[0] | (rnd[1] << 8), text + n);
		text[n + 2 * OTP_AES_BLOCK_LEN] = '\0';
		return NULL;

	default:
		return "ERROR";
	}
}

/* Types the text of a slot. False if the host did not take all of it. */
static bool type_code(const struct otp_slot *s, char *text)
{
	size_t len = strlen(text);
	bool ok = true;

	if (s->type == OTP_TYPE_HOTP && (s->flags & OTP_FLAG_KEYPAD)) {
		uint8_t keys[8 + 1];
		const char *digits = text + s->prefix_len;
		size_t n = 0;

		for (; digits[n]; n++)
			keys[n] = digits[n] == '0' ? KEYPAD_0 :
				KEYPAD_1 + (digits[n] - '1');
		if (s->flags & OTP_FLAG_ENTER)
			keys[n++] = KBD_KEY_ENTER;
		if (s->prefix_len) {
			text[s->prefix_len] = '\0';
			ok = kbd_type(text);
		}
		ok = ok && kbd_send_keys(keys, NULL, n);
		wipe(keys, sizeof(keys));
		return ok;
	}
	if (s->flags & OTP_FLAG_ENTER) {
		text[len++] = '\n';
		text[len] = '\0';
	}
	return kbd_type(text);
}

void otp_button_event(uint8_t slot)
{
	struct otp_slot s;
	char text[TEXT_MAX];
	char label[] = "OTP 1";
	const char *err;
	int r;

	/* One code per press: nothing while the last text is still up */
	if (slot < 1 || slot > OTP_SLOTS || st.shown)
		return;

	r = otp_slot_load(slot, &s);
	if (r != OTP_OK) {
		show(r == OTP_ERR_EMPTY ? "EMPTY" : "ERROR", OTP_ERROR_MS);
		return;
	}
	if (s.type == OTP_TYPE_HMAC) {
		/* Answers the computer only, see the applet */
		show("CR ONLY", OTP_ERROR_MS);
	} else if (!kbd_ready()) {
		show("NO USB", OTP_ERROR_MS);
	} else if ((err = make_code(slot, &s, text)) != NULL) {
		show(err, OTP_ERROR_MS);
	} else {
		label[4] = '0' + slot;
		ui_show(label);
		/* The counter has moved on also when the typing was given up */
		if (type_code(&s, text))
			show(label, OTP_SHOW_MS);
		else
			show("NO USB", OTP_ERROR_MS);
	}
	wipe(&s, sizeof(s));
	wipe(text, sizeof(text));
}
