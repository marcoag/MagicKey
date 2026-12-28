/* CCID transport and ISO 7816-4 dispatcher. STUB: see ccid.h. */
#include <stddef.h>
#include <string.h>

#include "transport/ccid.h"
#include "usb/usb.h"

/*
 * Weak references to the applets: an applet that is not linked has the
 * address 0. The attribute is only on these local declarations.
 */
extern const applet_t applet_oath __attribute__((weak));
extern const applet_t applet_openpgp __attribute__((weak));
extern const applet_t applet_piv __attribute__((weak));

static const applet_t *const applets[] = {
	&applet_oath,
	&applet_openpgp,
	&applet_piv,
};

#define APPLET_SLOTS ((int)(sizeof(applets) / sizeof(applets[0])))

int ccid_applet_count(void)
{
	int n = 0;

	for (int i = 0; i < APPLET_SLOTS; i++) {
		if (applets[i])
			n++;
	}
	return n;
}

const applet_t *ccid_applet_get(int index)
{
	for (int i = 0; i < APPLET_SLOTS; i++) {
		if (applets[i] && index-- == 0)
			return applets[i];
	}
	return NULL;
}

const applet_t *ccid_applet_find(const uint8_t *aid, uint8_t aid_len)
{
	for (int i = 0; i < APPLET_SLOTS; i++) {
		const applet_t *a = applets[i];

		if (!a || a->aid_len == 0 || a->aid_len > aid_len)
			continue;
		if (memcmp(a->aid, aid, a->aid_len) == 0)
			return a;
	}
	return NULL;
}

void ccid_init(void)
{
}

void ccid_task(void)
{
	uint8_t packet[USB_PACKET_SIZE];
	uint8_t slot, seq;

	/* Nothing is implemented yet: drop what the host sends */
	while (usb_ccid_read(packet) >= 0)
		;
	(void)usb_ccid_take_abort(&slot, &seq);
}

void ccid_keepalive(void)
{
}
