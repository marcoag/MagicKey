# One-time passwords typed as a keyboard

Two slots, fired by a long press of KEY1 (slot 1) or KEY2 (slot 2) on the
idle screen, each typing a static password, an OATH-HOTP code or a
44-character modhex one-time password; HMAC-SHA1 challenge-response and
the programming of the slots go through a management applet on the CCID
interface. [docs/otp.md](../../../docs/otp.md) describes all of it.

Status: written and host-tested, not yet tested on hardware.

| File | |
|------|-|
| `otp.h` | types, limits, record ids |
| `otp.c` | `otp_button_event()`, `otp_init()`, `otp_tick()`: counters, typing, display |
| `otp_code.c` | HOTP, HMAC-SHA1, CRC, modhex, the AES block |
| `otp_slot.c` | slots in the store, validation, swap |
| `otp_applet.c` | `applet_otp`, AID `F0 4D 4B 45 59 4F 54 50` |

Store records (`STORE_OWNER_OTP`): `0x00` slot order, `0x01` and `0x02`
the slots, `0x10` the access code.

Static RAM: 29 bytes. Stack: about 1.2K in the deepest path, BearSSL
included (estimate).

Tests: `tests/host/test_otp.c`, `tests/host/test_otp_applet.c`; for the
host tool `python3 tools/otp/test_magickey_otp.py`.
