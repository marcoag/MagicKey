#ifndef BOARD_BUTTON_H
#define BOARD_BUTTON_H

#include <stdbool.h>
#include <stdint.h>

/*
 * The two buttons every badge has. Boards with HW_KEY_COUNT == 4 have two
 * more on an ADC input; the firmware does not use them.
 */
enum keys {
	KEY1 = 0,
	KEY2,
	KEY_INDEX,
};

#ifdef HOST_TEST

/*
 * On the host the pins are functions of the test, and there is no
 * interrupt to keep out.
 */
bool host_key_raw(int key);
bool host_boot_key_raw(void);

#define isPressed(key) host_key_raw(key)
#define isBootKeyPressed() host_boot_key_raw()
#define BTN_IRQ_OFF() ((void)0)
#define BTN_IRQ_ON() ((void)0)
#define BTN_TIMESTAMP() (0u)

#else /* HOST_TEST */

#include "CH58x_common.h"

#define KEY2_PIN (GPIO_Pin_22) /* PB */
#define KEY1_PIN (GPIO_Pin_1) /* PA */

/*
 * KEY1 normally connects PA1 to VCC. On some 2-key USB-C boards it connects
 * PA1 to GND instead (build with KEY1_ACTIVE_LOW=1).
 */
#ifdef KEY1_ACTIVE_LOW
#define KEY1_PULL_MODE (GPIO_ModeIN_PU)
#define KEY1_WAKE_EDGE (GPIO_ITMode_FallEdge)
#define KEY1_IS_DOWN() (!GPIOA_ReadPortPin(KEY1_PIN))
#else
#define KEY1_PULL_MODE (GPIO_ModeIN_PD)
#define KEY1_WAKE_EDGE (GPIO_ITMode_RiseEdge)
#define KEY1_IS_DOWN() (GPIOA_ReadPortPin(KEY1_PIN))
#endif

/*
 * PB22 is also the boot pin of the chip. It is read directly here and does
 * not follow SWAP_KEYS.
 */
#define isBootKeyPressed() (!GPIOB_ReadPortPin(KEY2_PIN))

/*
 * SWAP_KEYS=1 exchanges the roles of the two buttons: the PB22 button acts
 * as KEY1 and the PA1 button as KEY2.
 */
#ifdef SWAP_KEYS
#define isPressed(key) ((key) ? \
				KEY1_IS_DOWN() : \
				!GPIOB_ReadPortPin(KEY2_PIN))
#else
#define isPressed(key) ((key) ? \
				!GPIOB_ReadPortPin(KEY2_PIN) : \
				KEY1_IS_DOWN())
#endif

/* The tick interrupt calls btn_scan(). */
#define BTN_IRQ_OFF() PFIC_DisableIRQ(TMR0_IRQn)
#define BTN_IRQ_ON() PFIC_EnableIRQ(TMR0_IRQn)

/*
 * A count that does not run in step with the button scan, for the random
 * number generator: the 32 kHz oscillator is independent of the system
 * clock that times the scan.
 */
#define BTN_TIMESTAMP() (R32_RTC_CNT_32K)

#endif /* HOST_TEST */

/* Period of btn_scan() in milliseconds. */
#define BTN_SCAN_MS (20)
/* A press held this long is a long press. */
#define BTN_LONGPRESS_MS (500)

/* Sets up the pins and forgets all state. Call before the tick runs. */
void btn_init(void);

/* Samples and debounces the buttons. Called from the tick interrupt. */
void btn_scan(void);

/* Debounced state of a button. */
bool btn_is_down(int key);

/*
 * Events. Each call returns true once per event and clears it.
 *   down:  the button went down
 *   press: the button was released before BTN_LONGPRESS_MS
 *   long:  the button has been held for BTN_LONGPRESS_MS
 */
bool btn_take_down(int key);
bool btn_take_press(int key);
bool btn_take_long(int key);

/*
 * Drops all pending events. A button that is down at this moment produces
 * no further event until it has been released.
 */
void btn_flush(void);

#endif /* BOARD_BUTTON_H */
