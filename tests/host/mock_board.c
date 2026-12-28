/* Host mocks of time, random numbers, user interface and flash. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/rng.h"
#include "core/store.h"
#include "core/time.h"
#include "mock.h"

void mock_usb_reset(void);

/* Time */

static uint32_t now_ms;

uint32_t millis(void)
{
	return now_ms;
}

void delay_ms(uint32_t ms)
{
	now_ms += ms;
}

void mock_time_advance(uint32_t ms)
{
	now_ms += ms;
}

/* Random numbers */

static bool rng_is_fixed;
static uint32_t rng_state;

void mock_rng_fixed(uint32_t seed)
{
	rng_is_fixed = true;
	rng_state = seed ? seed : 1;
}

void rng_bytes(uint8_t *buf, size_t len)
{
	if (rng_is_fixed) {
		while (len--) {
			rng_state ^= rng_state << 13;
			rng_state ^= rng_state >> 17;
			rng_state ^= rng_state << 5;
			*buf++ = rng_state >> 24;
		}
		return;
	}

	FILE *f = fopen("/dev/urandom", "rb");

	if (!f || fread(buf, 1, len, f) != len) {
		perror("/dev/urandom");
		abort();
	}
	fclose(f);
}

/* User interface */

#define ANSWER_QUEUE 32

static ui_answer_t answers[ANSWER_QUEUE];
static int answer_head, answer_count;
static int confirm_count;
static char last_confirm[UI_TEXT_MAX + 1];
static char shown[UI_TEXT_MAX + 1];
static bool is_idle;
static bool confirming, cancelled;

static void copy_text(char *dst, const char *src)
{
	strncpy(dst, src, UI_TEXT_MAX);
	dst[UI_TEXT_MAX] = '\0';
}

void mock_ui_push_answer(ui_answer_t answer)
{
	if (answer_count >= ANSWER_QUEUE) {
		fprintf(stderr, "mock_ui_push_answer: queue full\n");
		abort();
	}
	answers[(answer_head + answer_count++) % ANSWER_QUEUE] = answer;
}

int mock_ui_confirm_count(void)
{
	return confirm_count;
}

const char *mock_ui_last_confirm(void)
{
	return last_confirm;
}

const char *mock_ui_text(void)
{
	return shown;
}

ui_answer_t ui_confirm(const char *text, uint32_t timeout_ms, ui_idle_fn idle)
{
	ui_answer_t answer = UI_TIMEOUT;

	if (confirming)
		return UI_NO;
	confirming = true;
	cancelled = false;

	confirm_count++;
	copy_text(last_confirm, text);
	if (answer_count) {
		answer = answers[answer_head];
		answer_head = (answer_head + 1) % ANSWER_QUEUE;
		answer_count--;
	}
	if (idle)
		idle();
	if (cancelled)
		answer = UI_TIMEOUT;
	else if (answer == UI_TIMEOUT)
		now_ms += timeout_ms;

	confirming = false;
	ui_idle();
	return answer;
}

void ui_cancel(void)
{
	if (confirming)
		cancelled = true;
}

void ui_show(const char *text)
{
	copy_text(shown, text);
	is_idle = false;
}

void ui_idle(void)
{
	shown[0] = '\0';
	is_idle = true;
}

bool ui_is_idle(void)
{
	return is_idle;
}

void ui_tick(void)
{
}

/* Flash */

static uint8_t flash_data[FLASH_AREA_DATA_SIZE];
static uint8_t flash_code[FLASH_AREA_CODE_SIZE];
static uint32_t erase_counts[FLASH_AREA_COUNT]
	[FLASH_AREA_CODE_SIZE / FLASH_BLOCK_SIZE];
static int flash_failures;

static uint8_t *flash_mem(flash_area_t area)
{
	return area == FLASH_AREA_DATA ? flash_data : flash_code;
}

uint32_t flash_area_size(flash_area_t area)
{
	switch (area) {
	case FLASH_AREA_DATA:
		return FLASH_AREA_DATA_SIZE;
	case FLASH_AREA_CODE:
		return FLASH_AREA_CODE_SIZE;
	default:
		return 0;
	}
}

static int flash_in_range(flash_area_t area, uint32_t off, size_t len)
{
	uint32_t size = flash_area_size(area);

	return off <= size && len <= size - off;
}

int flash_read(flash_area_t area, uint32_t off, void *buf, size_t len)
{
	if (!flash_in_range(area, off, len))
		return -1;
	memcpy(buf, flash_mem(area) + off, len);
	return 0;
}

int flash_write(flash_area_t area, uint32_t off, const void *buf, size_t len)
{
	const uint8_t *src = buf;
	uint8_t *dst;

	if (!flash_in_range(area, off, len))
		return -1;
	if ((off | len) % FLASH_WRITE_ALIGN)
		return -1;
	if (flash_failures > 0) {
		flash_failures--;
		return -1;
	}
	dst = flash_mem(area) + off;
	for (size_t i = 0; i < len; i++)
		dst[i] &= src[i];
	return 0;
}

int flash_erase(flash_area_t area, uint32_t off, size_t len)
{
	if (!flash_in_range(area, off, len))
		return -1;
	if ((off | len) % FLASH_BLOCK_SIZE)
		return -1;
	if (flash_failures > 0) {
		flash_failures--;
		return -1;
	}
	memset(flash_mem(area) + off, 0xff, len);
	for (size_t b = off / FLASH_BLOCK_SIZE;
			b < (off + len) / FLASH_BLOCK_SIZE; b++)
		erase_counts[area][b]++;
	return 0;
}

uint32_t mock_flash_erase_count(flash_area_t area, uint32_t block)
{
	if (area >= FLASH_AREA_COUNT ||
			block >= flash_area_size(area) / FLASH_BLOCK_SIZE)
		return 0;
	return erase_counts[area][block];
}

void mock_flash_fail_next(int n)
{
	flash_failures = n;
}

/* Reset */

void mock_reset(void)
{
	now_ms = 0;
	rng_is_fixed = false;

	answer_head = answer_count = 0;
	confirm_count = 0;
	last_confirm[0] = '\0';
	shown[0] = '\0';
	is_idle = false;
	confirming = cancelled = false;

	memset(flash_data, 0xff, sizeof(flash_data));
	memset(flash_code, 0xff, sizeof(flash_code));
	memset(erase_counts, 0, sizeof(erase_counts));
	flash_failures = 0;

	mock_usb_reset();
	store_init();
	clock_set(0);
}
