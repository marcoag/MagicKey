#ifndef BOARD_POWER_H
#define BOARD_POWER_H

#define CHARGE_STT_PIN GPIO_Pin_0 /* PA0 */

/* Prepares the ADC for batt_raw(). */
void power_init(void);

/* Switches the badge off. KEY1 (the PA1 button) or a charger wakes it up
 * through a reset. Does not return. */
void poweroff(void);

/* Battery voltage as an averaged 12-bit ADC reading. */
int batt_raw(void);
/* Converts batt_raw() to percent, 0..100. */
int batt_raw2percent(int raw);

/* True while the battery is charging. */
int charging_status(void);

#endif /* BOARD_POWER_H */
