# FIDO U2F (CTAP1)

Not yet implemented.

Implements the hook `u2f_handle_apdu()` of the CTAPHID transport: the U2F raw messages REGISTER, AUTHENTICATE and VERSION.

Everything of this feature lives in this directory: every `.c` file here is
compiled for the firmware and for the host tests without any change to the
Makefile. Optional hooks: `u2f_init()` (called once at boot) and
`u2f_tick()` (called on every pass of the main loop). Records in the
store use the owner `STORE_OWNER_U2F`. Tests go to
`tests/host/test_u2f*.c`.

See [docs/ARCHITECTURE.md](../../../docs/ARCHITECTURE.md) for the interfaces
and the rules.
