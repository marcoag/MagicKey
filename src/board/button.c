/*
 * Button debouncing and press detection, from the Badge Magic firmware,
 * turned into polled events.
 */
#include "button.h"
#include "core/rng.h"

#define DEBOUNCE_HIGH_THRES (200) /* 0-255 */
#define DEBOUNCE_LOW_THRES (55) /* 0-255 */
#define LONGPRESS_SCANS (BTN_LONGPRESS_MS / BTN_SCAN_MS)

#define EV_DOWN (1 << 0)
#define EV_PRESS (1 << 1)
#define EV_LONG (1 << 2)

static volatile uint8_t events[KEY_INDEX];
static volatile uint8_t down[KEY_INDEX];
/* Set by btn_flush(): ignore the button until it is released. */
static volatile uint8_t muted[KEY_INDEX];
/* Debounce filter, its output, and the number of scans the button is held */
static int y[KEY_INDEX], flag[KEY_INDEX], hold[KEY_INDEX];

void btn_init(void)
{
#ifndef HOST_TEST
	GPIOA_ModeCfg(KEY1_PIN, KEY1_PULL_MODE);
	GPIOB_ModeCfg(KEY2_PIN, GPIO_ModeIN_PU);
#endif
	for (int k = 0; k < KEY_INDEX; k++) {
		events[k] = down[k] = muted[k] = 0;
		y[k] = flag[k] = hold[k] = 0;
	}
}

static int debounce(int key, int is_press)
{
	/* RC filter */
	y[key] -= y[key] >> 2;
	y[key] += is_press ? 0x3F : 0;

	/* Schmitt trigger */
	if ((y[key] > DEBOUNCE_HIGH_THRES) && (flag[key] == 0))
		flag[key] = 1;
	if ((y[key] < DEBOUNCE_LOW_THRES) && (flag[key] == 1))
		flag[key] = 0;

	return flag[key];
}

static void check(int k)
{
	int was = flag[k];

	if (debounce(k, isPressed(k)) != was)
		/* When a finger moves is something nobody outside knows */
		rng_event(BTN_TIMESTAMP());
	if (flag[k]) {
		down[k] = 1;
		if (muted[k])
			return;
		if (hold[k] == 0)
			events[k] |= EV_DOWN;
		if (hold[k] < LONGPRESS_SCANS) {
			hold[k]++;
			if (hold[k] == LONGPRESS_SCANS)
				events[k] |= EV_LONG;
		}
	} else {
		if (hold[k] > 0 && hold[k] < LONGPRESS_SCANS && !muted[k])
			events[k] |= EV_PRESS;
		down[k] = 0;
		muted[k] = 0;
		hold[k] = 0;
	}
}

void btn_scan(void)
{
	for (int k = 0; k < KEY_INDEX; k++)
		check(k);
}

bool btn_is_down(int key)
{
	if (key < 0 || key >= KEY_INDEX)
		return false;
	return down[key];
}

/* The tick interrupt is the only other writer of events[]. */
static bool take(int key, uint8_t ev)
{
	bool ret;

	if (key < 0 || key >= KEY_INDEX)
		return false;
	BTN_IRQ_OFF();
	ret = events[key] & ev;
	events[key] &= ~ev;
	BTN_IRQ_ON();
	return ret;
}

bool btn_take_down(int key)
{
	return take(key, EV_DOWN);
}

bool btn_take_press(int key)
{
	return take(key, EV_PRESS);
}

bool btn_take_long(int key)
{
	return take(key, EV_LONG);
}

void btn_flush(void)
{
	BTN_IRQ_OFF();
	for (int k = 0; k < KEY_INDEX; k++) {
		events[k] = 0;
		muted[k] = down[k];
	}
	BTN_IRQ_ON();
}
