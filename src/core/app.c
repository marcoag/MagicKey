#include "core/app.h"

/*
 * Weak references: a hook that no feature defines has the address 0. The
 * attribute is only on these local declarations, so the definitions in
 * the features stay ordinary strong symbols.
 */
#define WEAK_HOOK(name) extern void name(void) __attribute__((weak))

WEAK_HOOK(u2f_init);
WEAK_HOOK(fido2_init);
WEAK_HOOK(otp_init);
WEAK_HOOK(oath_init);
WEAK_HOOK(openpgp_init);
WEAK_HOOK(piv_init);

/* The random number generator of the badge; absent in host tests */
WEAK_HOOK(rng_init);

WEAK_HOOK(u2f_tick);
WEAK_HOOK(fido2_tick);
WEAK_HOOK(otp_tick);
WEAK_HOOK(oath_tick);
WEAK_HOOK(openpgp_tick);
WEAK_HOOK(piv_tick);

/* The stand-alone display of the OATH feature, for the button */
extern bool oath_show_next(void) __attribute__((weak));
extern bool oath_show_active(void) __attribute__((weak));

typedef void (*hook_fn)(void);

static void call_all(const hook_fn *hooks, int count)
{
	for (int i = 0; i < count; i++) {
		if (hooks[i])
			hooks[i]();
	}
}

void app_init_all(void)
{
	static const hook_fn hooks[] = {
		u2f_init, fido2_init, otp_init,
		oath_init, openpgp_init, piv_init,
	};

	/* Before the features: they may want random numbers right away */
	if (rng_init)
		rng_init();
	call_all(hooks, sizeof(hooks) / sizeof(hooks[0]));
}

void app_tick_all(void)
{
	static const hook_fn hooks[] = {
		u2f_tick, fido2_tick, otp_tick,
		oath_tick, openpgp_tick, piv_tick,
	};

	call_all(hooks, sizeof(hooks) / sizeof(hooks[0]));
}

bool app_show_active(void)
{
	return oath_show_active && oath_show_active();
}

void app_show_next(void)
{
	if (oath_show_next)
		(void)oath_show_next();
}
