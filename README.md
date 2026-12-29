# MagicKey

![The boot logo on the 11x44 display](assets/logo.png)
![MAGIC KEY, as the display writes it](assets/words.png)

(The boot animation is [assets/boot.gif](assets/boot.gif); every screen is
in [assets/screens.png](assets/screens.png). [Using it](#using-it) shows
where each feature is used and what the display says at each step.)

MagicKey is open-source security key firmware for the LED name badge with
the WCH CH582M chip (11x44 LED matrix, two buttons, USB), the badge that
the [Badge Magic firmware](https://github.com/fossasia/badgemagic-firmware)
runs on. It turns the badge into one USB device with a FIDO interface, a
keyboard and a smart card reader, speaks the standard protocols that
security keys speak, asks on its display before it uses a key and takes
the answer from its buttons. It is written for learning and tinkering:
**almost none of it has been tried on a real badge yet** (see
[what has and has not been tested](#what-has-and-has-not-been-tested)),
and the chip cannot keep a secret from someone who holds it (see the
warning below).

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

## Using it

Where each feature is used on the computer, what the display shows at
each step, and which button to press.

**The pictures are renderings, not photographs.** They are drawn from
the frames that the display code of the firmware produces when it runs
on a PC ([docs/ui.md](docs/ui.md#seeing-it-without-a-badge)); one dot is
one LED. The texts are the ones the firmware shows.

**What has been run on a real badge so far**, on one badge: the firmware
boots and shows its screens; it enumerates on USB as "MagicKey"
(`1209:0001`) with its FIDO, keyboard and smart card interfaces; and it
answers the FIDO2 device information query printed
[below](#check-that-the-badge-is-recognised). Nothing else: every other
step in this section describes what the firmware is written to do and
what is **expected** to happen, not something that has been observed.
Expect some of it to fail.

Everywhere: **KEY1 means yes, KEY2 means no.** A question shows a tick
that blinks at the edge of the display and, on the bottom row, the time
left to answer. Then the answer is shown for a moment:

| KEY1: yes | KEY2: no | no button in time, or the computer gave up |
|---|---|---|
| <img src="assets/usage/answer-yes.png" width="280" alt="a tick"> | <img src="assets/usage/answer-no.png" width="280" alt="a cross"> | <img src="assets/usage/answer-timeout.png" width="280" alt="an hourglass"> |

### First plug-in

**Where:** any USB port; nothing to install for the badge itself.

| On the badge | |
|---|---|
| <img src="assets/usage/boot.gif" width="280" alt="the key slides in, its button blinks, the name MagicKey follows"> | The boot animation, 3.8 s. The computer can already talk to the badge while it plays. |
| <img src="assets/usage/idle.png" width="280" alt="a small dim key"> | The idle screen: a small, dim key that wanders slowly. The badge waits for the computer or for a button. |
| <img src="assets/usage/menu-open.gif" width="280" alt="the idle screen, then INFO, FLASH, RESET, OFF, EXIT"> | Hold KEY1 and KEY2 together for 1 s: the [menu](#device-menu). KEY2 goes to the next item, KEY1 selects, holding KEY2 closes it. |
| <img src="assets/usage/rng-err.png" width="280" alt="RNG ERR"> | Not expected: the random number generator found no usable noise and no stored seed, and the firmware has stopped ([docs/RNG.md](docs/RNG.md)). |

On the idle screen the buttons do this: KEY1 or KEY2 held for half a
second types the [password](#typed-passwords) of slot 1 or 2, a short
press of KEY2 shows the next [OATH code](#oath-codes), both held for 1 s
open the menu.

### Check that the badge is recognised

**Where:** a terminal, with the tools of libfido2 (package `fido2-tools`
or `libfido2`). `fido2-token -L` lists the FIDO devices; look for vendor
`0x1209`, product `0x0001`. The number of the `hidraw` device differs
from machine to machine.

This is the output of a real badge, the one step of this section that
has been run:

```
$ fido2-token -I /dev/hidraw0
proto: 0x02
major: 0x00
minor: 0x01
build: 0x00
caps: 0x05 (wink, cbor, msg)
version strings: U2F_V2, FIDO_2_0, FIDO_2_1
extension strings: credProtect, hmac-secret
transport strings: usb
algorithms: es256 (public-key)
aaguid: 585d2d0318ea0e90f1619e61428214cd
options: rk, up, credMgmt, noclientPin, pinUvAuthToken, makeCredUvNotRqd
fwversion: 0x0
maxmsgsiz: 1200
maxcredcntlst: 8
maxcredlen: 65
maxcredblob: 0
maxlargeblob: 0
remaining rk(s): 24
minpinlen: 4
pin protocols: 2, 1
pin retries: 8
pin change required: false
uv retries: undefined
long touch for reset: false
```

**On the badge:** nothing; this query needs no button.

**Next:** if the device is listed but cannot be opened, the user has no
access to it: [docs/u2f.md](docs/u2f.md#8-trying-it-on-a-badge) has the
udev rule.

### Passkeys and web logins (FIDO2)

**Where:** a browser, on a site that offers passkeys or security keys.
To try it without an account that matters: <https://webauthn.io>
(register, then log in). The browser asks for the security key; then
the badge asks.

| On the badge | |
|---|---|
| <img src="assets/usage/fido2-register.gif" width="280" alt="REGISTER webauthn.io? scrolls by, then a tick"> | Registering: `REGISTER <site>?` scrolls by. Read the name of the site, then press KEY1. |
| <img src="assets/usage/fido2-login.gif" width="280" alt="LOGIN github.com? scrolls by, then a tick"> | Logging in: `LOGIN <site>?`. KEY1 logs in, KEY2 refuses; after 30 s without a button the request is refused too. |

**Next:** the browser should report success, and the badge goes back to
the idle screen. The site name on the display is what the browser told
the badge. A PIN, stored passkeys and the tools to manage them are in
[docs/fido2.md](docs/fido2.md#11-trying-it-on-a-badge).

### Second factor (U2F)

**Where:** a site or program that still speaks the older U2F protocol
to the key. The tools of libfido2 do it with `-u`; the commands are in
[docs/u2f.md](docs/u2f.md#8-trying-it-on-a-badge).

| On the badge | |
|---|---|
| <img src="assets/usage/u2f-register.gif" width="280" alt="REGISTER? scrolls by, then a tick"> | Registering: `REGISTER?`, without a name, because U2F gives the badge only a hash of it. KEY1 allows it. |
| <img src="assets/usage/u2f-login.gif" width="280" alt="LOGIN? with a blinking tick, then a tick"> | Logging in: `LOGIN?`. KEY1 allows it. After KEY2 the display stays quiet although the program keeps asking for a while. |

**Next:** the site or program should go on as with any security key.

### SSH keys

**Where:** a terminal, with OpenSSH 8.2 or later. Only ECDSA keys: the
badge has no Ed25519.

```sh
ssh-keygen -t ecdsa-sk -f ~/.ssh/id_badge      # makes the key: KEY1
ssh-copy-id -i ~/.ssh/id_badge.pub host
ssh -i ~/.ssh/id_badge host                    # every login: KEY1
```

| On the badge | |
|---|---|
| <img src="assets/usage/ssh-register.gif" width="280" alt="REGISTER ssh:? scrolls by, then a tick"> | `ssh-keygen` waits for the key: `REGISTER ssh:?` (OpenSSH registers its keys under the name `ssh:`). Press KEY1. |
| <img src="assets/usage/ssh-login.gif" width="280" alt="LOGIN ssh:? scrolls by, then a tick"> | `ssh` waits for the key: `LOGIN ssh:?`. Press KEY1. |

If OpenSSH talks U2F to the badge instead, the questions are the
`REGISTER?` and `LOGIN?` of the section above.

**Next:** `ssh-keygen` should write the key file, which is useless
without the badge, and `ssh` should log in. Keys stored on the badge
(`-O resident`): [docs/fido2.md](docs/fido2.md#11-trying-it-on-a-badge).

### Typed passwords

The badge types like a keyboard: a static password or a one-time
password, from one of two slots.

**Where:** first a terminal, to fill a slot with
`tools/otp/magickey-otp.py` (needs Python 3, pyscard and a running
`pcscd`); later any place where a password can be typed.

```sh
cd tools/otp
./magickey-otp.py status            # what is in the slots
./magickey-otp.py static 1 --enter  # a password for slot 1, asked for twice
```

| On the badge | |
|---|---|
| <img src="assets/usage/otp-program.gif" width="280" alt="PROGRAM OTP 1? scrolls by, then a tick"> | The tool wants to write slot 1: `PROGRAM OTP 1?`. Press KEY1. |
| <img src="assets/usage/otp-typing.png" width="280" alt="OTP 1"> | Later: put the cursor where the password belongs and hold KEY1 for half a second (KEY2 for slot 2). `OTP 1` stays while the badge types. |
| <img src="assets/usage/otp-empty.png" width="280" alt="EMPTY"> | Nothing is in that slot. |
| <img src="assets/usage/otp-no-usb.png" width="280" alt="NO USB"> | The computer does not take keystrokes from the badge (yet). |

**Next:** the password should appear at the cursor, followed by Enter
because of `--enter`. The other kinds of slot (HOTP, one-time passwords
for a validation server, challenge-response) and how to check them:
[docs/otp.md](docs/otp.md#programming-and-testing-a-badge).

### OATH codes

The six-digit codes of authenticator applications (TOTP), with the
secrets on the badge.

**Where:** a terminal, with `tools/oath/oath_demo.py` (needs pyscard).
It stores a credential, flags it for the display, sets the clock of the
badge and asks for the current code:

```sh
tools/oath/oath_demo.py
tools/oath/oath_demo.py --name Example:me --secret JBSWY3DPEHPK3PXP
```

| On the badge | |
|---|---|
| <img src="assets/usage/oath-code.gif" width="280" alt="287 082 and a bar that shrinks"> | The code that the computer asked for, for 8 s. The bar on the bottom row is the time for which the code is still valid. |
| <img src="assets/usage/oath-label.png" width="280" alt="Demo"> | Without the computer: a short press of KEY2 on the idle screen shows the name of the next credential that is flagged for the display, here `Demo`, ... |
| <img src="assets/usage/oath-code.gif" width="280" alt="287 082 and a bar that shrinks"> | ... and then its code, renewed when the bar runs out. KEY2 again: the next credential. After 30 s the idle screen comes back. |
| <img src="assets/usage/oath-set-clock.gif" width="280" alt="SET CLOCK scrolls by"> | The badge does not know the time, so it cannot make a code. A host tool has to set the clock, as `oath_demo.py` does. |

**Next:** type the code into the site that asks for it; any TOTP
application with the same secret should show the same one. What other
host software is expected to do with the badge:
[docs/oath.md](docs/oath.md#on-a-badge).

### OpenPGP

**Where:** GnuPG, in a terminal.

> **Use a separate GnuPG home directory for experiments**, and unplug
> any real security key first: GnuPG remembers every card it has seen
> in its keyring, talks to the first reader it finds, and some of its
> card commands change keys for good. The whole warning is in
> [docs/openpgp.md](docs/openpgp.md#trying-it-with-gnupg).

```sh
export GNUPGHOME=$(mktemp -d)        # a new, empty home; note the path
chmod 700 "$GNUPGHOME"
gpg --card-status                    # the badge as a card, three empty slots
echo hello | gpg --clearsign         # once there is a key: SIGN?
```

| On the badge | |
|---|---|
| <img src="assets/usage/openpgp-keygen.gif" width="280" alt="KEYGEN, a mark runs along the bottom row"> | `generate` in `gpg --card-edit` with RSA keys: `KEYGEN`, and a mark that runs back and forth while the badge works. This is expected to take minutes; P-256 keys are quick. |
| <img src="assets/usage/openpgp-sign.gif" width="280" alt="SIGN? with a blinking tick, then a tick"> | A signature, after GnuPG has asked for the PIN: `SIGN?`. Press KEY1. |
| <img src="assets/usage/openpgp-decrypt.gif" width="280" alt="DECRYPT? scrolls by, then a tick"> | `gpg -d`: `DECRYPT?`. Press KEY1. |
| <img src="assets/usage/openpgp-auth.gif" width="280" alt="AUTH? with a blinking tick, then a tick"> | A login with the authentication key, for instance SSH through GnuPG: `AUTH?`. Press KEY1. |

**Next:** GnuPG should print the signed or decrypted text; with KEY2,
or after 30 s, it should report an error instead. Making and importing
keys, PINs and the touch setting:
[docs/openpgp.md](docs/openpgp.md#trying-it-with-gnupg). The default
PINs are [below](#default-pins).

### PIV

**Where:** OpenSC in a terminal, and through its PKCS#11 module any
program that uses one (`ssh -I`). **If another token is
connected, name the reader in every command**; the setup that comes
first (a key and its certificate in slot 9A) is in
[docs/piv.md](docs/piv.md#on-a-badge).

```sh
opensc-tool -l                       # the readers; the badge is one
M=/usr/lib/opensc-pkcs11.so          # the path depends on the distribution
pkcs11-tool --module $M --login --pin 123456 --sign --id 01 \
	-m ECDSA-SHA256 --signature-format openssl -i data.txt -o data.sig
```

| On the badge | |
|---|---|
| <img src="assets/usage/piv-keygen.gif" width="280" alt="RSA GEN, a mark runs along the bottom row"> | While an RSA key is generated (`piv-tool ... -G 9A:07`): `RSA GEN` and the mark that says the badge is working, expected for minutes. A P-256 key (`-G 9A:11`) is quick. |
| <img src="assets/usage/piv-sign.gif" width="280" alt="SIGN 9A? scrolls by, then a tick"> | A signature with the key in slot 9A: `SIGN 9A?`. Press KEY1. Other operations name themselves and their slot the same way (`DECRYPT 9D?`, `ECDH 9D?`). |

**Next:** `pkcs11-tool` should write the signature to `data.sig`; with
KEY2 or after 30 s it should fail instead.

### Device menu

**Where:** on the badge alone. Hold KEY1 and KEY2 together for 1 s on
the idle screen; KEY2 steps through the items, KEY1 selects one.

| On the badge | |
|---|---|
| <img src="assets/usage/menu-info.png" width="280" alt="INFO"> | `INFO` scrolls the version of the firmware and the flags of the board it was built for. Any button goes back. |
| <img src="assets/usage/menu-flash.png" width="280" alt="FLASH"> | `FLASH` is for new firmware, see the next row. |
| <img src="assets/usage/menu-flash-mode.gif" width="280" alt="FLASH, FLASH MODE? scrolls by, HOLD K2 with a bar that fills"> | After KEY1 on `FLASH`: `FLASH MODE?`, KEY1 again, then `HOLD K2`: hold KEY2 for half a second, until the bar is full. The firmware stops and the boot loader of the chip waits for `wchisp flash build/magickey.bin` (see [Flash](#flash)). |
| <img src="assets/usage/menu-reset.png" width="280" alt="RESET"> | `RESET` is the factory reset, see the next row. |
| <img src="assets/usage/menu-wipe.gif" width="280" alt="RESET, WIPE ALL KEYS? scrolls by, HOLD K1 with a bar that fills, WIPED"> | After KEY1 on `RESET`: `WIPE ALL KEYS?`, KEY1 again, then `HOLD K1`: let go, press KEY1 again and hold it for 3 s. Every key, PIN and setting is erased, `WIPED` is shown and the badge starts again. KEY2 gives up at any point. |
| <img src="assets/usage/menu-off.png" width="280" alt="OFF"> | `OFF` switches the badge off, see the next row. |
| <img src="assets/usage/menu-bye.gif" width="280" alt="OFF, then BYE"> | After KEY1 on `OFF`: `BYE`, and the display goes dark. KEY1 or a charger wakes the badge up. |

**Next:** `EXIT`, holding KEY2, or 15 s without a button closes the
menu. The details, and which button is which on boards built with
`SWAP_KEYS`, are in [docs/ui.md](docs/ui.md#menu).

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
3 s hold), OFF and EXIT. [Device menu](#device-menu) shows them, and
[docs/ui.md](docs/ui.md) has the details.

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
| Board drivers (display, buttons, tick, power, flash access) | written; display and button logic host-tested; on one badge the firmware boots and the display works; buttons, power-off and flash access not yet tried there |
| Screens and menu | written and host-tested; on one badge the firmware shows its screens; questions, buttons and the menu not yet tried there |
| USB composite device (FIDO HID, keyboard, CCID) | written; on one badge it enumerates as "MagicKey" (`1209:0001`) with its three interfaces; only the FIDO interface has carried a request |
| Random number generator | written and host-tested, not yet run on hardware; entropy of the sources not measured |
| Store for keys and settings, in flash | written and host-tested (with power cuts), not yet run on hardware |
| CTAPHID transport | written and host-tested; on one badge it has carried the FIDO2 information query, nothing else |
| CCID transport and APDU dispatcher | written and host-tested, not yet run on hardware |
| Keyboard typing | written and host-tested, not yet run on hardware |
| FIDO U2F | written and host-tested, not yet run on hardware |
| FIDO2 | written and host-tested; on one badge only the information query (`fido2-token -I`) has been run: no key made, no registration, no login |
| Typed passwords (OTP) | written and host-tested, not yet run on hardware |
| OATH | written and host-tested, not yet run on hardware |
| OpenPGP card | written and host-tested, not yet run on hardware |
| PIV | written and host-tested, not yet run on hardware |

## What has and has not been tested

Tested: the portable code (everything but the hardware drivers), on a PC,
by the unit tests of `make test`, against mocks of the flash, the USB
packet layer, the clock and the buttons. The firmware builds for the
boards above without warnings.

Seen on a real badge, one badge so far:

- the firmware boots and shows its screens;
- the badge enumerates on USB as "MagicKey" (`1209:0001`) with its FIDO,
  keyboard and smart card interfaces;
- it answers the FIDO2 device information query; the output is under
  [Check that the badge is recognised](#check-that-the-badge-is-recognised).

Not tested: **everything else on a real badge.** No key has been
generated on one, nothing has been written to its flash store, no
registration or login has been done, the smart card features (OATH,
OpenPGP, PIV, programming a password slot) have not been used and no
password has been typed. No browser, OpenSSH, GnuPG, PKCS#11 module or
authenticator application has talked to it. Expect the first run of
each to fail somewhere. The parts most likely to need work, each with a
list of open points in its document:

1. **The USB device core** (`src/usb`): new code for the USB controller
   of the chip. It enumerates and has carried one FIDO request and its
   answer; the keyboard and the smart card interface have carried
   nothing yet.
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
