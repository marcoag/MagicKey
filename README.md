# magickey

Security key firmware for the LED name badge with the WCH CH582M chip
(11x44 LED matrix, two buttons, USB): the badge that the
[Badge Magic firmware](https://github.com/fossasia/badgemagic-firmware) runs
on. The aim is one USB device that offers

- FIDO U2F and FIDO2 (CTAPHID),
- one-time passwords typed as a keyboard,
- OATH (TOTP/HOTP), an OpenPGP card and PIV over CCID,

with the display asking for confirmation and the buttons giving it.

This is an independent hobby project. It is not affiliated with any vendor
of security keys and is not a replacement for one.

## Warning: the keys are not hardware-protected

**Use this for learning and for low-value accounts only.**

- The CH582M has **no secure element**. Keys are stored in ordinary flash.
- The read protection of the chip **can be bypassed**. Whoever gets hold of
  the badge can read out every secret on it, and can also load a modified
  firmware through the boot loader in ROM.
- The chip has **no hardware random number generator**. Right now the
  firmware does not have a usable one at all, see the status below.
- There is no protection against side channels or fault injection.
- Nothing here has been audited or certified.

## Status

The platform is in place: board drivers, the build, the USB composite device
and the interfaces between the modules. The features themselves are still
missing. Nothing has been tested on a real badge yet.

| Part | Status |
|------|--------|
| Board drivers (display, buttons, tick, flash access) | written, not yet tested on hardware |
| USB composite device (FIDO HID, keyboard, CCID) | descriptors and packet layer written, not yet tested on hardware |
| Random number generator | **insecure placeholder** (predictable), must be replaced |
| Store for keys and settings | placeholder that keeps records in RAM, lost at reset |
| CTAPHID transport | written, host-tested, not yet tested on hardware |
| CCID transport and APDU dispatcher | written, host-tested, not yet tested on hardware |
| Keyboard typing | written, host-tested, not yet tested on hardware |
| FIDO U2F | not yet implemented |
| FIDO2 | not yet implemented |
| OTP (typed) | not yet implemented |
| OATH | not yet implemented |
| OpenPGP card | not yet implemented |
| PIV | not yet implemented |

The USB IDs are the pid.codes test IDs (`1209:0001`). They are for
development only; a product ID of its own has to be requested before any
build is distributed.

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
| `V` | `1` | show the full compiler command lines |

KEY1 means yes, KEY2 means no.

## Build

You need the RISC-V GCC from MounRiver Studio (`riscv-none-embed-gcc`, the
MRS toolchain; the interrupt handlers use its `WCH-Interrupt-fast`
attribute). Point `PREFIX` at it:

```sh
export PREFIX=/path/to/MRS_Toolchain_Linux_x64/RISC-V_Embedded_GCC/bin/riscv-none-embed-
make
```

The result is `build/magickey.bin`, a single image for address 0 of the
code flash. A change of the board flags rebuilds what depends on them, no
`make clean` needed.

## Tests

```sh
make test
```

builds the portable part of the firmware with the host compiler (with the
address and undefined behaviour sanitizers if it has them) against mocks of
the hardware and runs the unit tests in `tests/host`. No badge and no cross
compiler are needed for that.

## Source layout

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the module map, the
memory map, the interfaces between the modules and how to add a feature.

## License

Apache-2.0, see [LICENSE.md](LICENSE.md). The board drivers come from the
Badge Magic firmware (Apache-2.0). Third-party code is in `third_party/`
under its own terms: BearSSL (MIT) and the WCH CH58x peripheral library.
