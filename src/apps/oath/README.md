# OATH (TOTP and HOTP) applet

Defines the applet `applet_oath` for the CCID dispatcher: stores up to 32
OATH credentials, computes TOTP and HOTP codes for a host, shows TOTP
codes on the display and, once a host has set the clock, shows them
without a host.

See [docs/oath.md](../../../docs/oath.md) for the protocol, the
extensions, the limits and how to test.

| File | |
|------|-|
| `oath.c` | the applet: commands, data objects, responses in parts |
| `oath_cred.c` | credentials and settings in the store, HMAC, codes |
| `oath_show.c` | codes on the display, `oath_tick()`, `oath_show_next()` |
| `oath.h` | what the feature exports |
| `oath_int.h` | shared by the three files |

Store records: `STORE_ID(STORE_OWNER_OATH, 0)` for the settings, 1 to 32
for the credentials. Static RAM: 118 bytes. Tests:
`tests/host/test_oath.c`, `tests/host/test_oath_show.c`. A script for a
real badge: `tools/oath/oath_demo.py`.
