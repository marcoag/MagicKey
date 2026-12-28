#include "CH58x_common.h"

#include "button.h"
#include "core/time.h"
#include "fb.h"
#include "leddrv.h"
#include "tick.h"

#define TICKS_PER_MS (LED_SCAN_HZ / 1000)

static volatile uint32_t ms_count;

void tick_init(void)
{
	TMR0_TimerInit(FREQ_SYS / LED_SCAN_HZ);
	TMR0_ITCfg(ENABLE, TMR0_3_IT_CYC_END);
	PFIC_EnableIRQ(TMR0_IRQn);
}

__INTERRUPT
__HIGH_CODE
void TMR0_IRQHandler(void)
{
	static uint8_t sub_ms, btn_ms;

	if (TMR0_GetITFlag(TMR0_3_IT_CYC_END)) {
		TMR0_ClearITFlag(TMR0_3_IT_CYC_END);

		led_scan_step(fb, fb_brightness());

		if (++sub_ms >= TICKS_PER_MS) {
			sub_ms = 0;
			ms_count++;
			if (++btn_ms >= BTN_SCAN_MS) {
				btn_ms = 0;
				btn_scan();
			}
		}
	}
}

uint32_t millis(void)
{
	return ms_count;
}

void delay_ms(uint32_t ms)
{
	uint32_t start = millis();

	/* One more tick, as the current millisecond is partly over. */
	while ((uint32_t)(millis() - start) <= ms)
		;
}
