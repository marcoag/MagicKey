# One-time passwords typed as a keyboard

Not yet implemented.

Implements the hook `otp_button_event()`: on a long press of KEY1 (slot 1) or KEY2 (slot 2) it types the one-time password of that slot with `kbd_type()`.

Everything of this feature lives in this directory: every `.c` file here is
compiled for the firmware and for the host tests without any change to the
Makefile. Optional hooks: `otp_init()` (called once at boot) and
`otp_tick()` (called on every pass of the main loop). Records in the
store use the owner `STORE_OWNER_OTP`. Tests go to
`tests/host/test_otp*.c`.

See [docs/ARCHITECTURE.md](../../../docs/ARCHITECTURE.md) for the interfaces
and the rules.
