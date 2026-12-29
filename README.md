# MagicKey

![The boot logo on the 11x44 display](assets/logo.png)
![MAGIC KEY, as the display writes it](assets/words.png)

(The boot animation is [assets/boot.gif](assets/boot.gif); every screen is
in [assets/screens.png](assets/screens.png).)

MagicKey is open-source security key firmware for the LED name badge with
the WCH CH582M chip (11x44 LED matrix, two buttons, USB), the badge that
the [Badge Magic firmware](https://github.com/fossasia/badgemagic-firmware)
runs on. It turns the badge into one USB device with a FIDO interface, a
keyboard and a smart card reader, speaks the standard protocols that
security keys speak, asks on its display before it uses a key and takes
the answer from its buttons. It is written for learning and tinkering:
**nothing in it has run on a real badge yet**, and the chip cannot keep a
secret from someone who holds it (see the warning below).

This is an independent hobby project. It is not a product of, and not
affiliated with, any vendor of security keys, and it is not a replacement
for one. Where it works with tools written for commercial keys, that is
because it implements the same published protocols.

## Features

| Feature | What it is | Host interface | Details |
|---------|------------|----------------|---------|
| FIDO U2F | second factor for web sites, `ecdsa-sk` keys of OpenSSH | FIDO HID | [docs/u2f.md](docs/u2f.md) |
| FIDO2 | passkeys and PIN (CTAP 2.1), up to 24 stored on the badge, `hmac-secret` | FIDO HID | [docs/fido2.md](docs/fido2.md) |
| Typed passwords | two slots: HOTP, a static password, a counter-based OTP, or HMAC-SHA1 challenge-response | keyboard, and a small applet for programming | [docs/otp.md](docs/otp.md) |
| OATH | up to 32 TOTP and HOTP credentials for authenticator programs; codes also on the display | smart card (CCID) | [docs/oath.md](docs/oath.md) |
| OpenPGP card | signature, decryption and authentication key (RSA 2048, P-256; X25519 for decryption) for GnuPG | smart card (CCID) | [docs/openpgp.md](docs/openpgp.md) |
| PIV | key slots with certificates (RSA 2048, P-256) for PKCS#11 middleware | smart card (CCID) | [docs/piv.md](docs/piv.md) |

Underneath: [docs/transport.md](docs/transport.md) (CTAPHID, CCID and the
keyboard), [docs/core.md](docs/core.md) (the store in flash, PINs, shared
FIDO keys), [docs/RNG.md](docs/RNG.md) (random numbers),
[docs/ui.md](docs/ui.md) (display, buttons, menu) and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (how the parts fit together
and how to add a feature).

## Warning: the keys are not hardware-protected

**Use this for learning and for low-value accounts only.**

- The CH582M has **no secure element**. Keys, PIN hashes and stored
  passwords are in ordinary flash, not encrypted.
- The read protection of the chip **can be bypassed**. Whoever holds the
  badge can read every secret on it, PIN or no PIN, and can load a
  modified firmware through the boot loader in ROM.
- The chip has **no hardware random number generator**. The firmware
  seeds a generator from analog noise of the chip (ADC, temperature
  sensor, the jitter between two oscillators) and from a seed kept in
  flash, tests the noise roughly and refuses to make keys when the tests
  fail. **How much entropy these sources really deliver has not been
  measured**; see [docs/RNG.md](docs/RNG.md).
- There is no protection against side channels or fault injection.
- Nothing here has been audited or certified.

## Buttons

KEY1 means yes, KEY2 means no.

| When | Button | Does |
|------|--------|------|
| A question on the display (`LOGIN?`, `SIGN?`, ...) | KEY1 | yes |
| | KEY2 | no |
| Idle screen | KEY1 held 0.5 s | types the content of OTP slot 1 |
| | KEY2 held 0.5 s | types the content of OTP slot 2 |
| | KEY2 pressed shortly | shows the next OATH code that is flagged for the display (needs the clock, which a host sets) |
| | both held 1 s | opens the menu |
| An OATH code on the display | KEY2 pressed shortly | the next one |
| Menu | KEY2 | next item |
| | KEY1 | select |
| | KEY2 held 0.5 s | close |

The menu has INFO (version and board flags), FLASH (boot loader, for new
firmware), RESET (erases every key and setting, after a question and a
3 s hold), OFF and EXIT. [docs/ui.md](docs/ui.md) has the details.

## Default PINs

The smart card applets start with the usual defaults, which every tool
and every attacker knows. **Change them before you put a key on the
badge.**

| Applet | Secret | Default |
|--------|--------|---------|
| OpenPGP | user PIN (PW1) | `123456` |
| | admin PIN (PW3) | `12345678` |
| PIV | PIN | `123456` |
| | PUK | `12345678` |
| | management key (3DES) | `010203040506070801020304050607080102030405060708` |
| OATH | access code | none set |
| Typed passwords | access code for programming | none set |

Three wrong tries block a PIN. A PIN keeps programs on the computer from
using a key; it does not protect against someone who reads the flash.

## Supported boards

The same boards and build flags as the Badge Magic firmware:

| Badge | Build command |
|-------|---------------|
| First-gen (Micro USB), 4 keys | `HARDWARE_REV1=1 make` |
| First-gen (Micro USB), 2 keys | `HARDWARE_REV1=1 KEY_COUNT=2 make` |
| Second-gen (USB-C), 4 keys (default) | `make` |
| Second-gen (USB-C), 2 keys | `KEY_COUNT=2 make` |
| Second-gen (USB-C), 2 keys, alternate wiring | `KEY_COUNT=2 LED_T_PB6=1 KEY1_ACTIVE_LOW=1 SWAP_KEYS=1 make` |
| Third-gen (USB-C), 4 keys | `HARDWARE_REV3=1 make` |
| Third-gen (USB-C), 2 keys | `HARDWARE_REV3=1 KEY_COUNT=2 make` |

| Flag | Values | Meaning |
|------|--------|---------|
| `HARDWARE_REV1` | `1` | first-gen (Micro USB) board |
| `HARDWARE_REV3` | `1` | third-gen (USB-C) board; with neither flag the build is for second-gen |
| `KEY_COUNT` | `4` (default), `2` | number of buttons. Only KEY1 and KEY2 are used, so this changes nothing yet |
| `LED_T_PB6` | `1` | second-gen board with LED pin T on PB6 instead of PB23 |
| `KEY1_ACTIVE_LOW` | `1` | KEY1 connects PA1 to GND when pressed, instead of to VCC |
| `SWAP_KEYS` | `1` | exchange the roles of KEY1 and KEY2 |
| `BUILD_DIR` | directory | where the output goes, `build/` by default |
| `EXTRA_CFLAGS` | compiler options | added to the compiler flags of everything, in the firmware and in the host tests, for example `EXTRA_CFLAGS=-DU2F_KEEPALIVE=0`. A change rebuilds what is affected |
| `V` | `1` | show the full compiler command lines |

## Build

You need the RISC-V GCC from MounRiver Studio (`riscv-none-embed-gcc`, the
MRS toolchain; the interrupt handlers use its `WCH-Interrupt-fast`
attribute). Point `PREFIX` at it and add the flags of your board from the
table above:

```sh
export PREFIX=/path/to/MRS_Toolchain_Linux_x64/RISC-V_Embedded_GCC/bin/riscv-none-embed-
make                                                          # second-gen, 4 keys
KEY_COUNT=2 LED_T_PB6=1 KEY1_ACTIVE_LOW=1 SWAP_KEYS=1 make    # another board
```

The result is `build/magickey.bin`, a single image for address 0 of the
code flash (about 100K of the 384K kept for the firmware). A change of the board flags or of
`EXTRA_CFLAGS` rebuilds what depends on them, no `make clean` needed.

## Flash

Install [wchisp](https://github.com/ch32-rs/wchisp) and put the badge
into the ISP mode of the chip: disconnect the battery and hold KEY2 (the
button near the USB port) while plugging in USB, as described for the
[Badge Magic firmware](https://github.com/fossasia/badgemagic-firmware#installation);
with MagicKey running, the menu item FLASH does the same. The chip stays
in that mode for about ten seconds. Then:

```sh
wchisp flash build/magickey.bin
```

To go back, flash a Badge Magic release, or a dump of the firmware your
badge came with if you made one, in the same way.

The USB IDs are the pid.codes test IDs (`1209:0001`). They are for
development only; a product ID of its own has to be requested before any
build is distributed.

## Tests

```sh
make test
```

builds the portable part of the firmware with the host compiler (with the
address and undefined behaviour sanitizers if it has them) against mocks of
the hardware and runs the unit tests in `tests/host`. No badge, no cross
compiler and no Python are needed for that.

```sh
make test-tools
```

runs the tests of the scripts in `tools/` (every `tools/*/test_*.py`)
with `python3`, and is skipped where there is none. They talk to no
device.

## Status

| Part | Status |
|------|--------|
| Board drivers (display, buttons, tick, power, flash access) | written; display and button logic host-tested; not yet run on hardware |
| Screens and menu | written and host-tested, not yet run on hardware |
| USB composite device (FIDO HID, keyboard, CCID) | written, only compiled; not yet run on hardware |
| Random number generator | written and host-tested, not yet run on hardware; entropy of the sources not measured |
| Store for keys and settings, in flash | written and host-tested (with power cuts), not yet run on hardware |
| CTAPHID transport | written and host-tested, not yet run on hardware |
| CCID transport and APDU dispatcher | written and host-tested, not yet run on hardware |
| Keyboard typing | written and host-tested, not yet run on hardware |
| FIDO U2F | written and host-tested, not yet run on hardware |
| FIDO2 | written and host-tested, not yet run on hardware |
| Typed passwords (OTP) | written and host-tested, not yet run on hardware |
| OATH | written and host-tested, not yet run on hardware |
| OpenPGP card | written and host-tested, not yet run on hardware |
| PIV | written and host-tested, not yet run on hardware |

## What has and has not been tested

Tested: the portable code (everything but the hardware drivers), on a PC,
by the unit tests of `make test`, against mocks of the flash, the USB
packet layer, the clock and the buttons. The firmware builds for the
boards above without warnings.

Not tested: **anything on a real badge.** The firmware has never been
flashed, and no program on a computer (browser, OpenSSH, GnuPG, a PKCS#11
module, an authenticator application) has ever talked to it. Expect the
first run to fail somewhere. The parts most likely to need work, each
with a list of open points in its document:

1. **The USB device core** (`src/usb`): new code for the USB controller
   of the chip, never run. If enumeration fails, nothing else can be
   tried.
2. **Flash writes**: the store erases and writes the data flash and part
   of the code flash with interrupts off; timing, the behaviour at a
   power cut and wear are taken from the data sheet and simulated
   ([docs/core.md](docs/core.md)).
3. **The noise sources of the random number generator**: whether they
   deliver noise at all on every board, and how much
   ([docs/RNG.md](docs/RNG.md)). Until that is measured, keys made on
   the badge may be weaker than they look.
4. **RSA timing**: a private key operation with RSA 2048 is estimated at
   1.4 to 3 s, generating a key at minutes, during which the
   host is asked to wait. Neither the time nor the patience of the hosts
   has been measured ([docs/openpgp.md](docs/openpgp.md),
   [docs/piv.md](docs/piv.md)).
5. **Interoperability with host middleware**: the protocols were written
   from their specifications and from the sources of the usual host
   programs, not against the programs themselves.

## Source layout

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the module map, the
memory map, the interfaces between the modules and how to add a feature.

## License

Apache-2.0, see [LICENSE.md](LICENSE.md). The board drivers come from the
Badge Magic firmware (Apache-2.0). Third-party code is in `third_party/`
under its own terms: BearSSL (MIT) and the WCH CH58x peripheral library.
