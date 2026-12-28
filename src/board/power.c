/*
 * Power off, battery status and the way into the boot loader, from the
 * Badge Magic firmware.
 */
#include "CH58x_common.h"

#include "button.h"
#include "leddrv.h"
#include "power.h"

void poweroff(void)
{
	/* Stop wasting energy */
	GPIOA_ModeCfg(GPIO_Pin_All, GPIO_ModeIN_Floating);
	GPIOB_ModeCfg(GPIO_Pin_All, GPIO_ModeIN_Floating);

	/* Configure wake-up */
	GPIOA_ModeCfg(KEY1_PIN, KEY1_PULL_MODE);
	GPIOA_ITModeCfg(KEY1_PIN, KEY1_WAKE_EDGE);
	GPIOA_ModeCfg(CHARGE_STT_PIN, GPIO_ModeIN_PU);
	GPIOA_ITModeCfg(CHARGE_STT_PIN, GPIO_ITMode_FallEdge);
	PFIC_EnableIRQ(GPIO_A_IRQn);
	PWR_PeriphWakeUpCfg(ENABLE, RB_SLP_GPIO_WAKE, Long_Delay);

	LowPower_Shutdown(0);
	for (;;)
		;
}

void system_reset(void)
{
	SYS_ResetExecute();
	for (;;)
		;
}

int boot_key(void)
{
#ifdef SWAP_KEYS
	return KEY1;
#else
	return KEY2;
#endif
}

bool boot_key_down(void)
{
	return isBootKeyPressed();
}

void enter_bootloader(void)
{
	/* Stop the display refresh and leave no LED lit */
	PFIC_DisableIRQ(TMR0_IRQn);
	leds_releaseall();

	/* As reset_jump() of the Badge Magic firmware */
	asm volatile("j 0x00");
	for (;;)
		;
}

#define STR2(x) #x
#define STR(x) STR2(x)

const char *board_flags(void)
{
	return
#if defined(HARDWARE_REV1)
		"REV1"
#elif defined(HARDWARE_REV3)
		"REV3"
#else
		"REV2"
#endif
		" KEYS" STR(HW_KEY_COUNT)
#ifdef LED_T_PB6
		" PB6"
#endif
#ifdef KEY1_ACTIVE_LOW
		" K1LOW"
#endif
#ifdef SWAP_KEYS
		" SWAP"
#endif
		;
}

void power_init(void)
{
	GPIOA_ModeCfg(GPIO_Pin_5, GPIO_ModeIN_Floating);
	ADC_ExtSingleChSampInit(SampleFreq_3_2, ADC_PGA_0);
	ADC_DataCalib_Rough();
	ADC_ChannelCfg(1);
}

int batt_raw(void)
{
	int sum = 0;

	for (int i = 0; i < 20; i++)
		sum += ADC_ExcutSingleConver();
	return sum / 20;
}

int charging_status(void)
{
	GPIOA_ModeCfg(CHARGE_STT_PIN, GPIO_ModeIN_PU);
	return GPIOA_ReadPortPin(CHARGE_STT_PIN) == 0;
}

/*
 * The battery is on a 182k/100k divider in front of a 12-bit ADC with a
 * full scale of 2.1 V, which makes 1.4458 mV of battery voltage per step.
 * 0 % is 3.3 V, 100 % is 4.2 V.
 */
#define BATT_UV_PER_STEP (1446)
#define BATT_EMPTY_MV (3300)
#define BATT_FULL_MV (4200)

int batt_raw2percent(int raw)
{
	int mv = raw * BATT_UV_PER_STEP / 1000;

	if (mv <= BATT_EMPTY_MV)
		return 0;
	if (mv >= BATT_FULL_MV)
		return 100;
	return (mv - BATT_EMPTY_MV) * 100 / (BATT_FULL_MV - BATT_EMPTY_MV);
}
