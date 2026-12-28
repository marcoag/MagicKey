/* Keyboard transport. STUB: see kbd.h. */
#include "transport/kbd.h"
#include "usb/usb.h"

void kbd_init(void)
{
}

void kbd_task(void)
{
}

bool kbd_ready(void)
{
	return usb_configured() && !usb_kbd_tx_busy();
}

void kbd_type(const char *ascii)
{
	/* Not implemented yet */
	(void)ascii;
}

__attribute__((weak)) void otp_button_event(uint8_t slot)
{
	(void)slot;
}
