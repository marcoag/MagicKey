# FIDO2 (CTAP2)

Not yet implemented.

Implements the hook `ctap2_handle_cbor()` of the CTAPHID transport: the CTAP2 commands (authenticatorGetInfo, MakeCredential, GetAssertion, ClientPIN, Reset, ...).

Everything of this feature lives in this directory: every `.c` file here is
compiled for the firmware and for the host tests without any change to the
Makefile. Optional hooks: `fido2_init()` (called once at boot) and
`fido2_tick()` (called on every pass of the main loop). Records in the
store use the owner `STORE_OWNER_FIDO2`. Tests go to
`tests/host/test_fido2*.c`.

See [docs/ARCHITECTURE.md](../../../docs/ARCHITECTURE.md) for the interfaces
and the rules.
