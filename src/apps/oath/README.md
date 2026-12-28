# OATH (TOTP and HOTP) applet

Not yet implemented.

Defines the applet `applet_oath` for the CCID dispatcher: stores OATH credentials and computes TOTP and HOTP codes.

Everything of this feature lives in this directory: every `.c` file here is
compiled for the firmware and for the host tests without any change to the
Makefile. Optional hooks: `oath_init()` (called once at boot) and
`oath_tick()` (called on every pass of the main loop). Records in the
store use the owner `STORE_OWNER_OATH`. Tests go to
`tests/host/test_oath*.c`.

See [docs/ARCHITECTURE.md](../../../docs/ARCHITECTURE.md) for the interfaces
and the rules.
