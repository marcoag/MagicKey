# PIV applet

Not yet implemented.

Defines the applet `applet_piv` for the CCID dispatcher: a PIV card (NIST SP 800-73) with its key slots and certificates.

Everything of this feature lives in this directory: every `.c` file here is
compiled for the firmware and for the host tests without any change to the
Makefile. Optional hooks: `piv_init()` (called once at boot) and
`piv_tick()` (called on every pass of the main loop). Records in the
store use the owner `STORE_OWNER_PIV`. Tests go to
`tests/host/test_piv*.c`.

See [docs/ARCHITECTURE.md](../../../docs/ARCHITECTURE.md) for the interfaces
and the rules.
