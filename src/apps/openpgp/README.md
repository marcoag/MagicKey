# OpenPGP card applet

Not yet implemented.

Defines the applet `applet_openpgp` for the CCID dispatcher: an OpenPGP card with signature, decryption and authentication keys.

Everything of this feature lives in this directory: every `.c` file here is
compiled for the firmware and for the host tests without any change to the
Makefile. Optional hooks: `openpgp_init()` (called once at boot) and
`openpgp_tick()` (called on every pass of the main loop). Records in the
store use the owner `STORE_OWNER_OPENPGP`. Tests go to
`tests/host/test_openpgp*.c`.

See [docs/ARCHITECTURE.md](../../../docs/ARCHITECTURE.md) for the interfaces
and the rules.
