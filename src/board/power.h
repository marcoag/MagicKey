#ifndef BOARD_POWER_H
#define BOARD_POWER_H

#include <stdbool.h>

#define CHARGE_STT_PIN GPIO_Pin_0 /* PA0 */

/* Prepares the ADC for batt_raw(). */
void power_init(void);

/*
 * Switches the badge off. The PA1 button (KEY1, or KEY2 with SWAP_KEYS)
 * or a charger wakes it up through a reset. Does not return.
 */
void poweroff(void);

/* Restarts the firmware. Does not return. */
void system_reset(void);

/*
 * The boot pin of the chip, PB22, has one of the two buttons on it: KEY2,
 * or KEY1 with SWAP_KEYS. boot_key() tells which, boot_key_down() reads
 * the pin itself, without debouncing.
 */
int boot_key(void);
bool boot_key_down(void);

/*
 * Hands over to the ISP boot loader of the chip, so that new firmware can
 * be loaded over USB. The boot loader only stays if the button on the boot
 * pin is held down at this moment. Does not return.
 */
void enter_bootloader(void);

/* The board flags of this build as text, for example "REV2 KEYS4 SWAP". */
const char *board_flags(void);

/* Battery voltage as an averaged 12-bit ADC reading. */
int batt_raw(void);
/* Converts batt_raw() to percent, 0..100. */
int batt_raw2percent(int raw);

/* True while the battery is charging. */
int charging_status(void);

#endif /* BOARD_POWER_H */
