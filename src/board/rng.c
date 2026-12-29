/*
 * Random numbers: collects noise from the chip and feeds the generator in
 * src/core/drbg.c. The sources, what they are assumed to be worth and
 * what has not been measured yet are described in docs/RNG.md. Nothing
 * here has run on a badge yet.
 *
 * Build with -DRNG_RAW_DUMP=1 for a firmware that does nothing but record
 * raw samples in the data flash (docs/RNG.md), and with -DRNG_STRICT=1 to
 * refuse also when the noise fails its tests while a trusted seed file
 * exists.
 */
#include <stdbool.h>
#include <string.h>

#include "CH58x_common.h"

#include "core/drbg.h"
#include "core/rng.h"
#include "core/time.h"
#include "core/ui.h"
#include "core/wipe.h"
#include "flash.h"

/*
 * Collected at the first call. The temperature sensor samples and the
 * 32 kHz captures are the two tested noise sources; one of them passing
 * its tests is enough.
 */
#define START_TEMP_SAMPLES 2048
#define START_VBAT_SAMPLES 256
#define START_OSC_SAMPLES 1024
#define START_ATTEMPTS 3
/* For every call of rng_bytes() */
#define CALL_TEMP_SAMPLES 64
#define CALL_OSC_SAMPLES 4

/* Conversions thrown away after switching the ADC input */
#define ADC_SETTLE 8
/* Gives up on the ADC when a conversion takes more polls than this */
#define ADC_POLLS 5000
/* Gives up waiting for the 32 kHz capture after this many polls */
#define OSC_POLLS 100000

/* End of .bss: the stack is everything from here to the end of RAM */
extern char _end[];

static bool started;
static bool failed;
static bool adc_dead;
/* Tests on the samples taken while running, across calls */
static struct entropy_health run_temp, run_osc;

struct adc_state {
	uint8_t channel, cfg, tem, tkey;
};

static void adc_save(struct adc_state *s)
{
	s->channel = R8_ADC_CHANNEL;
	s->cfg = R8_ADC_CFG;
	s->tem = R8_TEM_SENSOR;
	s->tkey = R8_TKEY_CFG;
}

static void adc_restore(const struct adc_state *s)
{
	R8_ADC_CHANNEL = s->channel;
	R8_ADC_CFG = s->cfg;
	R8_TEM_SENSOR = s->tem;
	R8_TKEY_CFG = s->tkey;
}

/* One conversion. Once the ADC has not answered, 0 without waiting. */
static uint16_t adc_sample(void)
{
	uint32_t polls = ADC_POLLS;

	if (adc_dead)
		return 0;
	R8_ADC_CONVERT = RB_ADC_START;
	while (R8_ADC_CONVERT & RB_ADC_START) {
		if (!--polls) {
			adc_dead = true;
			return 0;
		}
	}
	return R16_ADC_DATA & RB_ADC_DATA;
}

static void adc_settle(void)
{
	for (int i = 0; i < ADC_SETTLE; i++)
		(void)adc_sample();
}

/* Internal temperature sensor, differential, highest gain */
static void adc_select_temp(void)
{
	ADC_InterTSSampInit();
	adc_settle();
}

/* Supply voltage through the internal divider */
static void adc_select_vbat(void)
{
	ADC_InterBATSampInit();
	adc_settle();
}

/*
 * Starts the counter that measures 32 kHz periods in system clock ticks.
 * The 32 kHz clock is the internal RC oscillator unless someone selected
 * the crystal; the system clock comes from the 32 MHz crystal.
 */
static void osc_start(void)
{
	if (!(R8_CK32K_CONFIG & (RB_CLK_INT32K_PON | RB_CLK_XT32K_PON))) {
		sys_safe_access_enable();
		R8_CK32K_CONFIG |= RB_CLK_INT32K_PON;
		sys_safe_access_disable();
	}
	/* 4 periods per capture: about 7300 ticks at 60 MHz, 14 bits fit */
	sys_safe_access_enable();
	R8_OSC_CAL_CTRL = (R8_OSC_CAL_CTRL & ~RB_OSC_CNT_TOTAL) | 2;
	sys_safe_access_enable();
	R8_OSC_CAL_CTRL |= RB_OSC_CNT_EN;
	sys_safe_access_disable();
	R16_OSC_CAL_CNT |= RB_OSC_CAL_OV_CLR;
}

static void osc_stop(void)
{
	sys_safe_access_enable();
	R8_OSC_CAL_CTRL &= ~RB_OSC_CNT_EN;
	sys_safe_access_disable();
}

/* One capture. Returns false if the counter does not deliver. */
static bool osc_sample(uint16_t *value)
{
	uint32_t polls = OSC_POLLS;

	while (!(R8_OSC_CAL_CTRL & RB_OSC_CNT_HALT))
		if (!--polls)
			return false;
	*value = R16_OSC_CAL_CNT & RB_OSC_CAL_CNT;
	while (R8_OSC_CAL_CTRL & RB_OSC_CNT_HALT)
		if (!--polls)
			return false;
	return true;
}

/* The counters that tell when, to the clock tick, this is called. */
static void add_time(struct entropy *e)
{
	uint32_t t[4];

	t[0] = R32_TMR0_COUNT;
	t[1] = R32_RTC_CNT_32K;
	t[2] = millis();
	t[3] = R16_OSC_CAL_CNT;
	entropy_extra(e, t, sizeof(t));
}

/*
 * Takes count captures, hashes them and feeds them to the tests in h.
 * Returns how many there were.
 */
static int add_osc(struct entropy *e, struct entropy_health *h, int count)
{
	uint16_t v;
	int n = 0;

	osc_start();
	/* The first capture is of unknown length */
	if (osc_sample(&v)) {
		while (n < count && osc_sample(&v)) {
			entropy_extra(e, &v, sizeof(v));
			entropy_health_sample(h, v);
			n++;
		}
	}
	osc_stop();
	return n;
}

/* What the RAM between .bss and the stack pointer happens to hold. */
static void add_ram(struct entropy *e)
{
	const char *from = _end;
	const char *to = (const char *)__builtin_frame_address(0) - 64;

	if (to > from)
		entropy_extra(e, from, (size_t)(to - from));
}

__attribute__((noreturn)) static void rng_fail(void)
{
	ui_show("RNG ERR");
	for (;;)
		;
}

#if RNG_RAW_DUMP

/*
 * Fills the data flash with raw samples and stops:
 *   0x0000  8192 samples of the temperature sensor
 *   0x4000  4096 samples of the supply voltage
 *   0x6000  4096 captures of the 32 kHz period (0xffff: no capture)
 * Each sample is 2 bytes, little-endian.
 */
static void dump(uint32_t off, uint32_t samples, int source)
{
	uint16_t page[128];

	while (samples) {
		for (int i = 0; i < 128; i++) {
			if (source < 2)
				page[i] = adc_sample();
			else if (!osc_sample(&page[i]))
				page[i] = 0xffff;
		}
		(void)flash_write(FLASH_AREA_DATA, off, page, sizeof(page));
		off += sizeof(page);
		samples -= 128;
	}
}

__attribute__((noreturn)) static void raw_dump(void)
{
	uint16_t v;

	ui_show("RNGDUMP");
	(void)flash_erase(FLASH_AREA_DATA, 0, FLASH_AREA_DATA_SIZE);
	adc_select_temp();
	dump(0x0000, 8192, 0);
	adc_select_vbat();
	dump(0x4000, 4096, 1);
	osc_start();
	(void)osc_sample(&v);
	dump(0x6000, 4096, 2);
	osc_stop();
	ui_show("DUMP OK");
	for (;;)
		;
}

#endif /* RNG_RAW_DUMP */

/* Collects everything there is. Returns whether the noise looks healthy. */
static bool collect_start(uint8_t out[32])
{
	struct entropy e;
	struct entropy_health osc;
	struct adc_state adc;
	bool temp_ok, osc_ok;

	adc_dead = false;
	entropy_init(&e);
	entropy_health_init(&osc);
	add_time(&e);
	add_ram(&e);

	adc_save(&adc);
	adc_select_temp();
	for (int i = 0; i < START_TEMP_SAMPLES; i++)
		entropy_sample(&e, adc_sample());
	add_time(&e);
	adc_select_vbat();
	for (int i = 0; i < START_VBAT_SAMPLES; i++) {
		uint16_t v = adc_sample();

		entropy_extra(&e, &v, sizeof(v));
	}
	adc_restore(&adc);

	osc_ok = add_osc(&e, &osc, START_OSC_SAMPLES) >= ENTROPY_MIN_SAMPLES &&
		!osc.failed;
	add_time(&e);
	temp_ok = entropy_finish(&e, out);
	return temp_ok || osc_ok;
}

void rng_init(void)
{
	uint8_t noise[32];
	uint8_t id[8] = { 0 };
	bool healthy = false;
	drbg_state_t state;

	if (started)
		return;
#if RNG_RAW_DUMP
	raw_dump();
#endif
	entropy_health_init(&run_temp);
	entropy_health_init(&run_osc);
	for (int i = 0; i < START_ATTEMPTS && !healthy; i++)
		healthy = collect_start(noise);

	GET_UNIQUE_ID(id);
	state = drbg_seed(noise, healthy, id, sizeof(id));
	wipe(noise, sizeof(noise));
	failed = state == DRBG_FAILED;
#if RNG_STRICT
	failed = state != DRBG_OK;
#endif
	started = true;
}

/* A little fresh noise for every call. */
static void stir(void)
{
	struct entropy e;
	struct adc_state adc;
	uint8_t noise[32];

	entropy_init(&e);
	add_time(&e);
	adc_save(&adc);
	adc_select_temp();
	for (int i = 0; i < CALL_TEMP_SAMPLES; i++) {
		uint16_t v = adc_sample();

		entropy_extra(&e, &v, sizeof(v));
		entropy_health_sample(&run_temp, v);
	}
	adc_restore(&adc);
	(void)add_osc(&e, &run_osc, CALL_OSC_SAMPLES);
	add_time(&e);
	(void)entropy_finish(&e, noise);
	drbg_reseed(noise, sizeof(noise));
	wipe(noise, sizeof(noise));

	/* Both sources have failed since the start */
	if (run_temp.failed && run_osc.failed) {
		drbg_degrade();
#if RNG_STRICT
		failed = true;
#endif
	}
}

void rng_bytes(uint8_t *buf, size_t len)
{
	rng_init();
	if (!failed)
		stir();
	if (failed || !drbg_generate(buf, len))
		rng_fail();
}
