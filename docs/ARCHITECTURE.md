# Architecture

This document is the contract between the platform and the code built on
top of it. If the code and this document disagree, that is a bug in one of
them: fix it, do not work around it.

Contents:

1. [Module map](#1-module-map)
2. [Rules](#2-rules)
3. [Main loop and interrupts](#3-main-loop-and-interrupts)
4. [USB device](#4-usb-device)
5. [Memory map](#5-memory-map)
6. [Core services](#6-core-services)
7. [Transports and feature hooks](#7-transports-and-feature-hooks)
8. [Adding a feature](#8-adding-a-feature)
9. [Host tests](#9-host-tests)
10. [Build](#10-build)
11. [What is still open](#11-what-is-still-open)

This document says how the parts fit together. What each part does in
detail is in a document of its own, named in the module map; where one of
those is more precise than the text here, it is the one to follow.

## 1. Module map

```
Makefile                 cross build, host tests
src/main.c               boot and main loop (target only)
src/board/               hardware (target only, except flash.h)   docs/ui.md
    board.c/h            clock and start of the drivers below
    leddrv.c/h           charlieplexed 11x44 LED matrix
    fb.c/h, font*.c      framebuffer, text and bitmap drawing
    glyphs.c/h           bitmaps, generated from assets/glyphs.txt
    logo.c/h             boot animation
    button.c/h           KEY1/KEY2 debouncing and events, board flags
    tick.c/h             TMR0: display refresh, millis(), button scan
    flash.c, flash.h     access to the flash regions of the store
    power.c/h            power off, reset, boot loader, battery, charger
    rng.c                noise sources, rng_init(), rng_bytes()
                                                          docs/RNG.md
    ui.c, ui_board.h     the screens: ui_confirm() and friends
    menu.c/h             the menu on the badge
    startup_CH583.S      vector table and reset code
    link.ld              linker script
src/usb/                 USB device
    desc.c/h             the composite device: IDs, interfaces, endpoints,
                         all descriptors (portable)
    usb.h                packet interface for the transports (portable)
    dev.c                hardware, interrupt, endpoints, queues (target)
    ctrl.c               control requests (target)
src/core/                services (portable)                docs/core.md
    time.h, clock.c      millis(), delay_ms(), wall clock
    rng.h                random numbers
    drbg.c/h             generator, health tests, seed file  docs/RNG.md
    crypto_rng.c/h       BearSSL PRNG on top of rng_bytes()
    store.c/h            persistent records in flash
    counter.c/h          persistent counter
    fidokey.c/h          credentials and attestation of U2F and FIDO2
    pin.c/h              PIN objects with retry counters
    wipe.c/h             wiping memory and stack, constant-time compare
    ui.h, ui_ext.h       user interface                       docs/ui.md
    app.c/h              hooks of the features into the main loop
src/transport/           protocols on top of the USB interfaces (portable)
                                                       docs/transport.md
    ctaphid.c/h          FIDO HID transport
    ccid.c/h             CCID and ISO 7816-4 applet dispatcher
    kbd.c/h              typing on the keyboard interface
src/apps/                the features, one directory each (portable)
    u2f/                 FIDO U2F                             docs/u2f.md
    fido2/               FIDO2 (docs/fido2.md)
    otp/                 typed one-time and static passwords  docs/otp.md
    oath/                TOTP and HOTP, codes on the display docs/oath.md
    openpgp/             OpenPGP card                     docs/openpgp.md
    piv/                 PIV card                             docs/piv.md
third_party/bearssl/     BearSSL (MIT)
third_party/wch/         WCH peripheral library, without Bluetooth
tests/host/              host unit tests and mocks
tools/                   scripts for the host: bitmaps and previews of the
                         display, and one directory per feature
assets/                  the bitmaps as text, pictures of the screens
```

Dependencies go downwards only:

```
            src/apps/*            features
               |
        src/transport/*           ctaphid, ccid, kbd
               |
   src/core/*      src/usb/usb.h  services, packet interface
               |
   src/board/*     src/usb/dev.c  hardware (or tests/host/mock_*.c)
```

"Portable" means: compiles for the badge and for the host, includes no WCH
header and touches no hardware. On the host, everything marked "target" is
replaced by the mocks in `tests/host`.

Where a service has a hardware-bound implementation, the header is in
`src/core` and the implementation in `src/board` (`millis()` in `tick.c`,
`rng_bytes()` in `rng.c`, the `ui_*` functions in `ui.c`). That way every
`.c` file under `src/core`, `src/transport` and `src/apps` is portable
without exception, and the build needs no list of what to leave out on the
host.

There is no Bluetooth and no TMOS. The firmware does not use the heap:
there is no `malloc()` in it, and features must not introduce one.

## 2. Rules

1. **One feature = one directory under `src/apps`.** A feature registers
   itself by defining functions and objects with the names given in
   sections 6 and 7 (weak hooks). It touches no shared file: not the
   Makefile, not `main.c`, not a table somewhere. If a feature seems to need
   a change outside its directory, the interface is missing something;
   that is a change to the platform and to this document, made on its own.
2. **Hardware stays behind `src/board` and `src/usb`.** Nothing in
   `src/core`, `src/transport` or `src/apps` includes a WCH header
   (`CH58x_*.h`, `CH583SFR.h`, `core_riscv.h`) or a header from `src/board`
   other than `board/flash.h`.
3. **Includes** are written relative to `src`: `#include "core/store.h"`,
   `#include "transport/ccid.h"`, `#include "usb/usb.h"`. BearSSL is
   `#include "bearssl.h"`.
4. **Names.** Everything a feature exports starts with its name: `u2f_`,
   `fido2_`, `otp_`, `oath_`, `openpgp_`, `piv_` (and `applet_oath`,
   `applet_openpgp`, `applet_piv`, `applet_otp`). Everything else in a
   feature is `static`.
5. **Store records** belong to the module named in the high byte of the id.
   A module reads and writes only its own records.
6. **Crypto** is BearSSL, called directly. No wrapper layer, no second
   crypto library, no home-made primitives. No crypto in interrupt
   handlers.
7. **No blocking in the main loop** except while a request is being
   handled, see section 3.
8. **Code style:** C (gnu11), tabs, LF, no trailing whitespace, short
   factual comments. The firmware builds without warnings.
9. **Naming of the product:** the device does not present itself as the
   product of another vendor, in USB strings, identifiers or elsewhere.
   The USB IDs are defined once, in `src/usb/desc.h`.

## 3. Main loop and interrupts

`main()` in `src/main.c`:

```
board_init()            clock 60 MHz, display, buttons, tick
ui_init(); ui_boot()    boot animation, played by ui_tick() below
store_init()
usb_init()
ctaphid_init(); ccid_init(); kbd_init()
app_init_all()          rng_init(), then <name>_init() of every linked
                        feature
loop forever:
    ctaphid_task()      FIDO HID reports  -> u2f_handle_apdu(),
                                             ctap2_handle_cbor()
    ccid_task()         CCID packets      -> applet process()
    kbd_task()
    app_tick_all()      <name>_tick() of every linked feature
    buttons             menu_task(): both buttons held open the menu,
                        which gets the buttons while it is open;
                        otherwise a short press of KEY2 on the idle
                        screen or over a code -> app_show_next()
                        and a long press on the idle screen
                                          -> otp_button_event()
    clock_tick()
    ui_tick()           animation, scrolling
```

The loop is cooperative. Every function in it returns quickly when there is
nothing to do. A request, once complete, is handled to the end inside the
`_task()` call that found it: the hook of the feature runs, may compute for
a long time and may call `ui_confirm()`, and the response is sent before
the call returns. While that happens the rest of the loop stands still:
requests on the other interfaces stay queued (their endpoints answer NAK
when the queues are full), and no other `ui_confirm()` can start.

A feature that computes for long keeps the host informed: on the FIDO
interface by calling `ctaphid_keepalive()`, on CCID by calling
`ccid_keepalive()`, every 100 ms or more often, or `ccid_extend()` once
before a computation that cannot call anything. `ui_confirm()` does this
through its idle callback.

Interrupts do the minimum:

| Interrupt | Rate | Does |
|-----------|------|------|
| TMR0 (`src/board/tick.c`) | 8 kHz | refreshes the display from `fb[]` (91 times a second); every 8th call counts a millisecond; every 20 ms scans and debounces the buttons, and tells the random number generator of an edge (`rng_event()`) |
| USB (`src/usb/dev.c`) | per packet | control requests; copies received packets into the queues, and tells the random number generator (`rng_event()`); marks sent packets as done |

No other timer is in use: TMR1 to TMR3 and SysTick are free. The
millisecond count is derived from the display timer, so the two cannot
drift or collide.

Nothing else runs in interrupt context. Functions of `usb/usb.h`, the store
and the UI are for the main loop only. The flash routines switch
interrupts off while they write or erase: `millis()` stands still for that
time, the display is not refreshed and USB packets wait (`docs/core.md`).

## 4. USB device

One configuration, three interfaces, all defined in `src/usb/desc.c` and
`src/usb/desc.h` and nowhere else.

| | |
|---|---|
| Vendor / product ID | `0x1209` / `0x0001` (pid.codes test ID; a real PID must be requested before distribution), `USB_VID` / `USB_PID` in `desc.h` |
| Manufacturer / product string | "MagicKey project" / "MagicKey" |
| Serial number string | the firmware version (`git describe`), for now |
| USB version, speed | 2.0, full speed, 64-byte control endpoint |
| Power | bus powered, 100 mA |

### Endpoint assignment

The CH582 has EP0 and EP1 to EP7.

| Endpoint | Address | Type | Size | Interval | Interface |
|----------|---------|------|------|----------|-----------|
| EP0 | 0x00 / 0x80 | control | 64 | | |
| EP1 OUT | 0x01 | interrupt | 64 | 5 ms | 0: FIDO HID |
| EP1 IN | 0x81 | interrupt | 64 | 5 ms | 0: FIDO HID |
| EP2 OUT | 0x02 | bulk | 64 | | 2: CCID |
| EP2 IN | 0x82 | bulk | 64 | | 2: CCID |
| EP3 IN | 0x83 | interrupt | 8 | 10 ms | 1: boot keyboard |
| EP5 IN | 0x85 | interrupt | 8 | 255 ms | 2: CCID (slot change notification) |
| EP4, EP6, EP7 | | unused | | | |

EP4 is left out on purpose: on this chip it shares the buffer of EP0.

### Interfaces

| No. | Class | Details |
|-----|-------|---------|
| 0 | HID, no subclass | FIDO: usage page 0xF1D0, usage 0x01, 64-byte input and output reports without report id |
| 1 | HID, boot subclass, keyboard protocol | standard boot keyboard report: 8 bytes in (modifiers, reserved, 6 key codes), 1 byte out (LEDs, through SET_REPORT on EP0) |
| 2 | Smart card (CCID 1.10) | one slot; T=1; short and extended APDU level exchange (`dwFeatures` 0x000400FE); `dwMaxCCIDMessageLength` 2067 (`USB_CCID_MAX_MESSAGE`); no PIN pad, no display |

Control requests handled in `ctrl.c`: the standard device, interface and
endpoint requests (including endpoint halt); HID GET_DESCRIPTOR,
GET_REPORT, SET_REPORT, GET_IDLE, SET_IDLE, GET_PROTOCOL, SET_PROTOCOL;
CCID ABORT, GET_CLOCK_FREQUENCIES, GET_DATA_RATES. Everything else is
answered with STALL.

### Packet interface: `src/usb/usb.h`

This is what the transports use. None of the functions block.

```c
#define USB_PACKET_SIZE 64
#define USB_KBD_REPORT_SIZE 8
#define USB_CCID_NOTIFY_SIZE 8
#define USB_CCID_MAX_MESSAGE 2067

void usb_init(void);
bool usb_configured(void);

bool usb_fido_read(uint8_t report[USB_PACKET_SIZE]);
bool usb_fido_write(const uint8_t report[USB_PACKET_SIZE]);
bool usb_fido_tx_busy(void);

int usb_ccid_read(uint8_t packet[USB_PACKET_SIZE]);
bool usb_ccid_write(const uint8_t *packet, uint8_t len);
bool usb_ccid_tx_busy(void);
bool usb_ccid_notify(const uint8_t *msg, uint8_t len);
bool usb_ccid_take_abort(uint8_t *slot, uint8_t *seq);

bool usb_kbd_write(const uint8_t report[USB_KBD_REPORT_SIZE]);
bool usb_kbd_tx_busy(void);
uint8_t usb_kbd_leds(void);
```

- **Receiving.** The interrupt queues up to 4 packets per OUT endpoint.
  While a queue is full the endpoint answers NAK, so the host retries and
  nothing is lost. `usb_fido_read()` returns false and `usb_ccid_read()`
  returns -1 when the queue is empty. FIDO reports are always 64 bytes
  (shorter ones are padded with zeros). `usb_ccid_read()` returns the
  length of the packet, 0 to 64; the buffer must hold 64 bytes. A CCID
  message ends with a packet shorter than 64 bytes; if its length is a
  multiple of 64, a packet of length 0 follows.
- **Sending.** Each IN endpoint holds one packet. A `_write()` returns
  true when it has taken the packet, false when the previous one has not
  been fetched by the host yet or the device is not configured; the caller
  tries again later (with a timeout of its own). `_tx_busy()` tells
  whether a packet is still waiting. `usb_ccid_write()` with `len` 0 sends
  an empty packet.
- A bus reset or SET_CONFIGURATION empties all queues and drops packets
  that wait to be sent.
- `usb_ccid_take_abort()` returns true once after the host sent the CCID
  class request ABORT, with the slot and sequence number of the request.

## 5. Memory map

### Flash

The chip has 512K of flash in four fixed parts.

| Address | Size | Use |
|---------|------|-----|
| 0x00000 - 0x5FFFF | 384K | code flash: the firmware, one image at address 0 |
| 0x60000 - 0x6FFFF | 64K | code flash, reserved for the store: `FLASH_AREA_CODE` |
| 0x70000 - 0x77FFF | 32K | data flash, used by the store: `FLASH_AREA_DATA` |
| 0x78000 - 0x7DFFF | 24K | boot loader of the chip, never written |
| 0x7E000 - 0x7FFFF | 8K | configuration of the chip, never written |

The store has 96K in total. The linker script (`src/board/link.ld`) gives
the firmware only the first 384K: when the image grows beyond that, the
link fails with a region overflow. `FLASH_AREA_CODE_BASE` in
`src/board/flash.h` and the linker script must agree; an assertion in the
linker script checks it.

The data flash is where the original firmware of the badge and the Badge
Magic firmware keep their settings and pictures. They are lost once the
store writes there.

### RAM

32K at 0x20003800, as in the Badge Magic firmware.

| Part | Size now | Notes |
|------|----------|-------|
| `.highcode` | about 2.8K | vector table and the code that must run from RAM: interrupt entries, clock setup, the flash routines of the WCH library |
| `.data` + `.bss` | about 10.6K | see below |
| stack | the rest, about 19.4K | grows down from the end of RAM; there is no heap |

(K is 1000 bytes here, of 32768; the figures are those of the default
build with the five features that are merged.) The largest static data:

| Buffer | Size |
|--------|------|
| CTAPHID request and response, 2 x `CTAPHID_MAX_MESSAGE` | 2400 |
| CCID message, `USB_CCID_MAX_MESSAGE` | 2067 |
| CCID response, `CCID_RESP_MAX` | 2048 |
| store: index, block table, buffers | about 1900 |
| USB endpoint buffers and receive queues | about 1100 |
| random number generator | about 150 |
| the five features together | about 150 |

The stack needs room for BearSSL: an RSA operation with the `i31` code
puts about 2.5K on it (for keys of up to 4096 bits), a P-256 signature up
to 2.8K, and the paths that wipe the stack afterwards are 4K to 5K deeper
than their caller. The deepest path that has been added up is about 6.9K
(`docs/openpgp.md`; `docs/piv.md` and `docs/core.md` have the others).
Plan with at least 8K of stack and keep large buffers `static`, not on the
stack. A feature states the static RAM it adds in its README.

## 6. Core services

### Time: `src/core/time.h`

```c
uint32_t millis(void);
void delay_ms(uint32_t ms);
void clock_set(uint32_t unix_time);
uint32_t clock_get(void);
void clock_tick(void);
```

- `millis()`: milliseconds since boot, from the TMR0 interrupt. Wraps
  after 49.7 days; compare with subtraction:
  `(uint32_t)(millis() - start) >= interval`.
- `delay_ms()`: busy-waits at least `ms` milliseconds. Interrupts keep
  running, the main loop does not.
- `clock_set()`: sets the wall clock, seconds since 1970-01-01 UTC. Setting
  0 makes it unset again.
- `clock_get()`: the wall clock, or 0 if it was never set since boot. The
  badge has no clock that survives a reset.
- `clock_tick()`: called by the main loop; carries the clock across the
  wrap-around of `millis()`.

### Random numbers: `src/core/rng.h`

```c
void rng_bytes(uint8_t *buf, size_t len);
void rng_init(void);
void rng_event(uint32_t value);
```

`rng_bytes()` fills `buf` with `len` random bytes for keys and nonces. It
returns no error: if the generator has nothing to seed from, the call does
not return, the display shows `RNG ERR` and the firmware stops. On the
badge it is an HMAC-DRBG (`src/core/drbg.c`) seeded by `src/board/rng.c`
from the analog noise the chip offers and from a seed file in the store.
**The chip has no hardware random number generator, and how much entropy
the sources deliver has not been measured**; `docs/RNG.md` says what they
are and when the generator refuses. A call takes a millisecond or two and
may write the store. The host version reads `/dev/urandom`.

`rng_init()` collects noise and seeds the generator (a few hundred
milliseconds; `app_init_all()` calls it). `rng_event()` takes a time
stamp of something that happens at a moment nobody outside knows; the
button scan and the USB interrupt call it.

### Crypto: BearSSL and `src/core/crypto_rng.h`

Modules call BearSSL directly. The one adapter:

```c
const br_prng_class **crypto_rng(void);
```

A BearSSL PRNG that draws from `rng_bytes()`, for the functions that take
one, such as `br_ec_keygen(crypto_rng(), ...)` and
`br_rsa_i31_keygen(crypto_rng(), ...)`.

Which implementations to use on this chip (32-bit, hardware multiplier, no
64-bit, no AES instructions):

| For | Use |
|-----|-----|
| P-256 | `br_ec_p256_m31` |
| ECDSA | `br_ecdsa_i31_sign_raw`, `_sign_asn1`, `_vrfy_raw`, `_vrfy_asn1` |
| ECDH | `br_ec_p256_m31.mul()` |
| EC keys | `br_ec_keygen()`, `br_ec_compute_pub()` |
| RSA | `br_rsa_i31_private`, `_public`, `_pkcs1_sign`, `_keygen` |
| AES | `br_aes_ct_*` (constant time), CBC and CTR |
| DES / 3DES | `br_des_ct_*` |
| Hashes, MAC, KDF, DRBG | `br_sha1_*`, `br_sha256_*`, `br_sha384_*`, `br_sha512_*`, `br_hmac_*`, `br_hkdf_*`, `br_hmac_drbg_*` |

Name the implementation explicitly instead of the `*_default` and
`*_get_default()` selectors: the selectors pull in every candidate and the
table-based, non constant-time ones (`aes_big`, `des_tab`) must not be
used for secrets. The whole of BearSSL except TLS and X.509 is compiled;
the linker drops what is not referenced.

### Store: `src/core/store.h`

```c
enum store_owner {
	STORE_OWNER_CORE = 0x00,
	STORE_OWNER_U2F = 0x01,
	STORE_OWNER_FIDO2 = 0x02,
	STORE_OWNER_OTP = 0x03,
	STORE_OWNER_OATH = 0x04,
	STORE_OWNER_OPENPGP = 0x05,
	STORE_OWNER_PIV = 0x06,
};

#define STORE_ID(owner, n) ((uint16_t)(((owner) << 8) | ((n) & 0xff)))
#define STORE_MAX_RECORD 2048

#define STORE_ERR_NOT_FOUND (-1)
#define STORE_ERR_SIZE (-2)
#define STORE_ERR_FULL (-3)
#define STORE_ERR_IO (-4)

void store_init(void);
int store_read(uint16_t id, void *buf, size_t max);
int store_write(uint16_t id, const void *buf, size_t len);
int store_delete(uint16_t id);
void store_wipe(void);
```

Records are identified by a 16-bit id: the high byte is the owner, the low
byte is the owner's business (256 records per owner). A record holds 0 to
2048 bytes.

- `store_init()`: once at boot, before any other call.
- `store_read()`: returns the length of the record (0 is a valid length)
  and copies it to `buf`, or returns `STORE_ERR_NOT_FOUND`. If the record
  is longer than `max`, nothing is copied and `STORE_ERR_SIZE` is
  returned. `store_read(id, NULL, 0)` tests for existence: 0 or
  `STORE_ERR_SIZE` means the record exists.
- `store_write()`: creates or replaces the record. Returns 0, or
  `STORE_ERR_SIZE` (`len` over 2048), `STORE_ERR_FULL`, `STORE_ERR_IO`.
  Replacing is atomic: after a failure or a power loss the record has
  either the old or the new content, never a mix and never nothing.
- `store_delete()`: returns 0 or `STORE_ERR_NOT_FOUND`.
- `store_wipe()`: removes all records of all modules and overwrites their
  content. This is the factory reset.

The store may take tens of milliseconds for a write (erasing a block),
with interrupts off for the time. It is not to be called from interrupt
handlers.

The records are kept in the two flash regions of section 5 as a log of 24
blocks, with atomic replacement, garbage collection and wear levelling;
replaced and deleted content is overwritten in flash. At most 256
records; id 0xffff is reserved. **The flash is not encrypted: whoever can
read it has every secret.** `docs/core.md` has the layout, the
guarantees, the limits and what has not been verified on the chip. The
store reaches the flash through `src/board/flash.h`:

```c
typedef enum { FLASH_AREA_DATA, FLASH_AREA_CODE, FLASH_AREA_COUNT } flash_area_t;

#define FLASH_AREA_DATA_SIZE 0x8000
#define FLASH_AREA_CODE_SIZE 0x10000
#define FLASH_BLOCK_SIZE 4096
#define FLASH_WRITE_ALIGN 4

uint32_t flash_area_size(flash_area_t area);
int flash_read(flash_area_t area, uint32_t off, void *buf, size_t len);
int flash_write(flash_area_t area, uint32_t off, const void *buf, size_t len);
int flash_erase(flash_area_t area, uint32_t off, size_t len);
```

Offsets are relative to the area. All three return 0 or -1 (range,
alignment, failure of the chip). Erased flash reads 0xFF; a write can only
clear bits. `flash_write()` takes offsets and lengths that are multiples of
4, `flash_erase()` multiples of 4096. The host mock has the same semantics
and counts erases per block.

### Counter: `src/core/counter.h`

```c
uint32_t counter_next(void);
```

One global counter for everything that needs a signature counter. Returns
1 on the first call ever and a strictly larger value on each later call,
across resets. Returns 0 if it could not be stored or the counter is
exhausted; the caller must then fail its operation and not use the value.
The store record `STORE_ID_COUNTER` (`STORE_ID(STORE_OWNER_CORE, 0x01)`,
4 bytes little-endian) holds the highest value that may have been handed
out; it is moved ahead 32 values at a time, before the first of them is
returned, so a reset makes the counter jump by up to 32 and never go
back. It starts again at 1 after `store_wipe()`.

### FIDO keys, PINs, wiping: `src/core/fidokey.h`, `pin.h`, `wipe.h`

Shared by several features and described in `docs/core.md`: the
credentials and the attestation key of U2F and FIDO2 (`fidokey_*`), PIN
objects with retry counters for the applets (`pin_*`), and `wipe()`,
`equal_ct()`, `wipe_stack()` and `wipe_stack_bytes()`.

### User interface: `src/core/ui.h`

```c
typedef void (*ui_idle_fn)(void);
typedef enum { UI_YES, UI_NO, UI_TIMEOUT } ui_answer_t;

#define UI_TEXT_MAX 63

ui_answer_t ui_confirm(const char *text, uint32_t timeout_ms, ui_idle_fn idle);
void ui_cancel(void);
void ui_show(const char *text);
void ui_idle(void);
bool ui_is_idle(void);
void ui_tick(void);
```

- `ui_confirm()`: asks the user. Blocks while scrolling `text` until KEY1
  is pressed (`UI_YES`), KEY2 is pressed (`UI_NO`), or `timeout_ms` have
  passed or `ui_cancel()` was called (both `UI_TIMEOUT`). A button that is
  already held down when the call starts does not count until it has been
  released, and a button held on after the answer triggers nothing else.
  While waiting, `idle` (unless NULL) is called at least every 50 ms (the
  target calls it every 10 ms). `idle` must not call `ui_confirm()`; a
  nested call returns `UI_NO` at once. Afterwards the idle screen is
  shown.
- `ui_cancel()`: makes the running `ui_confirm()` return `UI_TIMEOUT`
  right away. Meant to be called from the idle callback when the host
  cancels the request; the caller of `ui_confirm()` tells a cancel from a
  timeout by asking its transport (`ctaphid_cancelled()`). Does nothing
  when no `ui_confirm()` is running.
- `ui_show()`: shows a status text and returns at once. The text is copied
  (at most `UI_TEXT_MAX` characters, printable ASCII). Up to 7 characters
  fit the display and are centred; longer texts scroll. It stays until the
  next `ui_show()`, `ui_confirm()` or `ui_idle()`.
- `ui_idle()`: shows the screen for when nothing happens. A feature that
  used `ui_show()` calls it when it is done.
- `ui_is_idle()`: true while the idle screen is shown.
- `ui_tick()`: advances the scrolling; called by the main loop.

`ui_cancel()`, `ui_is_idle()` and `ui_tick()` are additions to the
originally planned interface: without the first a CTAP2 cancel could not
end a confirmation early, the second is the condition for the OTP button,
the third drives the scrolling without a timer of its own.

`src/core/ui_ext.h` adds `ui_show_code()` (a numeric code, large, with a
bar for its validity), `ui_code_shown()` and `ui_busy()` (a mark that
shows the badge is working). They, the screens, the buttons and the menu
are described in `docs/ui.md`, which also says where the behaviour is
more precise than the list above.

Features do not draw on the display or read buttons themselves.
`src/board/fb.h` (framebuffer, `fb_draw_text()`, `fb_scroll_text()`,
`fb_draw_xbm()`) and `src/board/button.h` (`btn_take_down()`,
`btn_take_press()`, `btn_take_long()`, `btn_flush()`) are the board layer
underneath, for `ui.c` and `main.c`.

### Feature hooks into the main loop: `src/core/app.h`

```c
void u2f_init(void);      void u2f_tick(void);
void fido2_init(void);    void fido2_tick(void);
void otp_init(void);      void otp_tick(void);
void oath_init(void);     void oath_tick(void);
void openpgp_init(void);  void openpgp_tick(void);
void piv_init(void);      void piv_tick(void);

void app_init_all(void);
void app_tick_all(void);

bool app_show_active(void);
void app_show_next(void);
```

All twelve hooks are optional. A feature that defines `<name>_init()` gets
it called once at boot, after the board, the store, the USB device and the
transports are initialised. A feature that defines `<name>_tick()` gets it
called on every pass of the main loop; it must return quickly. The order
is u2f, fido2, otp, oath, openpgp, piv. `app_init_all()` and
`app_tick_all()` are what the main loop calls; they refer to the hooks as
weak symbols and skip the ones that are not linked. On the badge
`app_init_all()` first seeds the random number generator (`rng_init()`).

`app_show_next()` and `app_show_active()` are for the short press of KEY2:
they call `oath_show_next()` and `oath_show_active()` of the OATH feature
(`docs/oath.md`), again through weak references. Without the feature the
first does nothing and the second is false.

## 7. Transports and feature hooks

How the weak hooks work: the transport contains a default definition
marked weak, or refers to a symbol weakly. A feature defines the function
or object under the same name in its own directory, as an ordinary
(strong) definition, and the linker picks that one. Nothing is registered
at run time and no shared file changes. Defining the same hook in two
places is a link error.

### CTAPHID: `src/transport/ctaphid.h`

```c
#define CTAPHID_MAX_MESSAGE 1200

#define CTAPHID_CAP_WINK 0x01
#define CTAPHID_CAP_CBOR 0x04
#define CTAPHID_CAP_NMSG 0x08

#define CTAPHID_STATUS_PROCESSING 1
#define CTAPHID_STATUS_UPNEEDED 2

uint16_t u2f_handle_apdu(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max);
uint16_t ctap2_handle_cbor(const uint8_t *req, uint16_t req_len,
		uint8_t *resp, uint16_t resp_max);

extern uint8_t ctaphid_capabilities;

void ctaphid_init(void);
void ctaphid_task(void);
void ctaphid_keepalive(uint8_t status);
void ctaphid_keepalive_upneeded(void);
void ctaphid_keepalive_processing(void);
bool ctaphid_cancelled(void);
```

The transport implements the CTAPHID framing on the FIDO interface: INIT,
PING, MSG, CBOR, CANCEL, KEEPALIVE, WINK, ERROR, channel allocation, the
transaction timeout and the busy answer for other channels.
`docs/transport.md` has the details for this and the other two
transports.

Messages are limited to **1200 bytes** (`CTAPHID_MAX_MESSAGE`) in both
directions instead of the 7609 bytes the protocol allows. A longer request
is answered with the error `CTAP1_ERR_INVALID_LENGTH`. The FIDO2 feature
announces this as `maxMsgSize` in authenticatorGetInfo.

Hooks, implemented by the features:

- `u2f_handle_apdu()` (U2F feature, CTAPHID_MSG): `req` is the raw U2F
  APDU. The response data followed by the two status word bytes goes to
  `resp`, at most `resp_max` bytes; the return value is its length, at
  least 2. Weak default: status word 0x6D00.
- `ctap2_handle_cbor()` (FIDO2 feature, CTAPHID_CBOR): `req` is the CTAP2
  command byte followed by its CBOR parameters. The status byte followed
  by the CBOR response goes to `resp`; the return value is its length, at
  least 1. Weak default: `CTAP1_ERR_INVALID_COMMAND` (0x01).

For both: called from the main loop, may block. `req` and `resp` do not
overlap. `req_len` and `resp_max` are at most `CTAPHID_MAX_MESSAGE`. A
return value of 0 is a bug in the hook; the transport answers it with a
CTAPHID error. `req` is valid during the call only: the transport
overwrites the request afterwards.

Services for the features:

- `ctaphid_capabilities`: the capability flags of the INIT response.
  `ctaphid_init()` derives them from the hooks that are linked:
  `CTAPHID_CAP_CBOR` if a feature defines `ctap2_handle_cbor()`,
  `CTAPHID_CAP_NMSG` if no feature defines `u2f_handle_apdu()`; and
  always `CTAPHID_CAP_WINK`. A feature may change the flags in its
  `_init()` hook.
- `ctaphid_keepalive(status)`: sends a KEEPALIVE with the given status on
  the channel of the request in progress, at once on the first call and
  when the status changes, otherwise at most once every 100 ms however
  often it is called, and looks at incoming reports for a CANCEL of that
  request, on which it calls `ui_cancel()`. Does nothing when no request
  is in progress. To be called regularly from long computations. While a
  MSG (U2F) is handled it is only safe if `CTAPHID_CAP_CBOR` is
  announced, see `docs/transport.md`.
- `ctaphid_keepalive_upneeded()`, `ctaphid_keepalive_processing()`: the
  same with a fixed status, to pass to `ui_confirm()` as idle callback:
  `ui_confirm("LOGIN?", 30000, ctaphid_keepalive_upneeded)`.
- `ctaphid_cancelled()`: true if the host has cancelled the request in
  progress; reset when the next request starts. After `ui_confirm()`
  returned `UI_TIMEOUT`, this tells a cancel
  (`CTAP2_ERR_KEEPALIVE_CANCEL`) from a timeout.

### CCID and the applet dispatcher: `src/transport/ccid.h`

```c
#define CCID_DATA_MAX 2048
#define CCID_APDU_MAX (CCID_DATA_MAX + 9)
#define CCID_RESP_MAX 2048

typedef struct {
	uint8_t cla, ins, p1, p2;
	const uint8_t *data;
	uint16_t lc;
	uint32_t le;
} apdu_t;

typedef struct {
	const uint8_t *aid;
	uint8_t aid_len;
	void (*select)(void);
	void (*deselect)(void);
	uint16_t (*process)(const apdu_t *cmd, uint8_t *resp,
			uint16_t resp_max, uint16_t *resp_len); /* returns SW */
} applet_t;

extern const applet_t applet_oath;
extern const applet_t applet_openpgp;
extern const applet_t applet_piv;
extern const applet_t applet_otp;

void ccid_init(void);
void ccid_task(void);
void ccid_keepalive(void);
void ccid_extend(uint8_t multiplier);

int ccid_applet_count(void);
const applet_t *ccid_applet_get(int i);
const applet_t *ccid_applet_find(const uint8_t *aid, uint8_t aid_len);
```

The transport implements:

- CCID: PC_to_RDR_IccPowerOn, IccPowerOff, GetSlotStatus, XfrBlock, the
  parameter messages and Abort, on one slot with the card always present.
  The exchange is at **APDU level with extended length**, as announced in
  the class descriptor: one XfrBlock carries one complete command APDU,
  short or extended, and the answer one complete response APDU. Other
  messages are answered as not supported.
- The ISO 7816-4 dispatcher. SELECT by AID (INS 0xA4, P1 0x04) selects the
  applet whose AID is a prefix of, or equal to, the requested one
  (`ccid_applet_find()`). Command chaining (CLA bit 0x10) is resolved
  there: the data fields are joined, up to `CCID_DATA_MAX` bytes, and the
  applet sees one command. GET RESPONSE (INS 0xC0) is handled there too:
  when the response does not fit the Le of a short APDU, the dispatcher
  keeps it and hands it out in pieces with status 61xx.

So an applet always sees whole commands and returns whole responses.

The applet interface:

- `aid`, `aid_len`: the AID, or the leading part of it that selects the
  applet.
- `select()`: called when the applet becomes selected, before `process()`
  sees the SELECT command. `deselect()`: called when another applet is
  selected and when the card is powered off or reset; the applet forgets
  verified PINs here. Either may be NULL.
- `process()`: handles one command while the applet is selected, including
  the SELECT that selected it (to return its select response). `cmd->cla`
  has the chaining bit removed; `cmd->data` points to `cmd->lc` bytes
  (`lc` may be 0); `cmd->le` is the expected response length, 0 if absent,
  at most 65536. The applet writes up to `resp_max` (`CCID_RESP_MAX`,
  2048) bytes of response data to `resp`, sets `*resp_len` and returns the
  status word (`SW_OK` 0x9000 and others in `ccid.h`). `cmd->data` and
  `resp` do not overlap, and both are valid during the call only: the
  dispatcher overwrites the command afterwards and the response once the
  host has fetched it. It may block; while it waits for the user it
  passes `ccid_keepalive` to `ui_confirm()` as the idle callback.
- With no applet selected, and for a SELECT with an unknown AID, the
  dispatcher answers itself (6A82 for the unknown AID).

Registration: a feature defines its object, for example

```c
const applet_t applet_oath = {
	.aid = oath_aid,
	.aid_len = sizeof(oath_aid),
	.select = oath_select,
	.deselect = oath_deselect,
	.process = oath_process,
};
```

`ccid.c` refers to the four names as weak symbols and skips the ones that
are not linked: `ccid_applet_count()`, `ccid_applet_get()` (the i-th
linked applet or NULL, in the order oath, openpgp, piv, otp) and
`ccid_applet_find()`.

- `ccid_keepalive()`: asks the host for more time for the command in
  progress (a time extension, good for 11.4 s), at most once per second
  however often it is called. Does nothing when no command is in
  progress.
- `ccid_extend(multiplier)`: sends one time extension at once, for that
  many times 11.4 s. For the moment before a computation that cannot be
  interrupted, such as an RSA private key operation.

### Keyboard: `src/transport/kbd.h`

```c
#define KBD_REPORT_TIMEOUT_MS 500

void kbd_init(void);
void kbd_task(void);
bool kbd_ready(void);
bool kbd_type(const char *ascii);
bool kbd_send_keys(const uint8_t *usage, const uint8_t *mods, size_t n);

void otp_button_event(uint8_t slot);
```

- `kbd_ready()`: true if the device is configured and no report waits to
  be sent.
- `kbd_type()`: types the string as key presses of a keyboard with US
  layout: printable ASCII, `'\n'` (Enter) and `'\t'` (Tab); other
  characters are skipped. Blocks until everything has been sent. Gives up
  without typing the rest if the host does not fetch a report within
  `KBD_REPORT_TIMEOUT_MS`. Returns true only if the host has fetched
  everything, the release of the last key included.
- `kbd_send_keys()`: the same for raw key codes with modifiers,
  independent of a layout.
- `otp_button_event()` is the hook of the OTP feature: the main loop calls
  it on a long press (0.5 s) of KEY1 (`slot` 1) or KEY2 (`slot` 2) while
  the idle screen is shown. Weak default: does nothing.

## 8. Adding a feature

Take OATH as the example.

1. Put the code in `src/apps/oath/`: any number of `.c` and `.h` files.
   They are compiled for the badge and for the host tests automatically.
2. Define what the platform looks for:
   `const applet_t applet_oath = { ... };` and, if needed,
   `void oath_init(void)` and `void oath_tick(void)`. For the other
   features: `u2f_handle_apdu()`, `ctap2_handle_cbor()`,
   `otp_button_event()`, `applet_otp`, `applet_openpgp`, `applet_piv`.
3. Use only: `core/*.h`, `transport/*.h`, `bearssl.h`, the C library
   (newlib-nano: `string.h`, `stdint.h` and the like; no `printf`, no
   `malloc`).
4. Keep records under `STORE_ID(STORE_OWNER_OATH, n)`.
5. Add tests as `tests/host/test_oath*.c` (section 9).
6. Replace the text of `src/apps/oath/README.md` with what the feature
   does, its status, which store records it uses and how much static RAM
   it takes. The status table in the top-level `README.md` is brought up
   to date when the feature is merged, not by the feature itself.

If two features need the same helper (a CBOR or TLV coder, for example),
it does not get copied and one feature does not include files of another:
it is proposed for `src/core` as a change of its own.

## 9. Host tests

`make test` builds and runs every `tests/host/test_*.c` as a program of
its own, with the host compiler and `-fsanitize=address,undefined` when
available. Each is linked with

- all of `src/core`, `src/transport` and `src/apps`, and
  `src/usb/desc.c`,
- BearSSL,
- the mocks `tests/host/mock_*.c`, which stand in for the target-only
  code.

To add tests for a feature, add `tests/host/test_<feature>.c` (or several,
`test_<feature>_<topic>.c`). Nothing else changes: the Makefile finds the
file by its name.

```c
#include "core/store.h"
#include "test.h"

TEST(remembers_a_credential)
{
	CHECK_EQ(store_write(STORE_ID(STORE_OWNER_OATH, 1), "x", 1), 0);
	CHECK(mock_ui_confirm_count() == 0);
}

TEST_MAIN()
```

`tests/host/test.h` is the framework: `TEST(name)` defines and registers a
test, `CHECK(cond)`, `CHECK_EQ(a, b)`, `CHECK_MEM(a, b, len)` and
`CHECK_STR(a, b)` report failures with file and line and go on,
`TEST_MAIN()` (once, at the end of the file) runs the tests in order and
makes the program exit with 1 if a check failed. Before every test
`mock_reset()` puts the mocks, the store and the clock into their initial
state.

The mocks (`tests/host/mock.h`):

| What | Behaviour | Controls |
|------|-----------|----------|
| time | `millis()` starts at 0 and only moves when told; `delay_ms()` moves it | `mock_time_advance()` |
| random | `/dev/urandom` | `mock_rng_fixed(seed)` for a fixed sequence |
| UI | `ui_confirm()` takes scripted answers in order, `UI_TIMEOUT` when there are none (and then moves the time by the timeout); calls the idle callback once; honours `ui_cancel()` | `mock_ui_push_answer()`, `mock_ui_confirm_count()`, `mock_ui_last_confirm()`, `mock_ui_text()` |
| USB | packet queues in both directions; the test plays the host | `mock_usb_host_fido_send()`, `mock_usb_host_fido_recv()`, `mock_usb_host_ccid_send()`, `mock_usb_host_ccid_recv()`, `mock_usb_host_ccid_recv_notify()`, `mock_usb_host_ccid_abort()`, `mock_usb_host_kbd_recv()`, `mock_usb_host_set_kbd_leds()`, `mock_usb_set_configured()`, `mock_usb_set_tx_busy()` |
| flash | two RAM areas with flash semantics (erase to 0xFF, writes clear bits) | `mock_flash_erase_count()`, `mock_flash_fail_next()` |

More controls have been added since (power cuts and snapshots of the
flash, a budget of packets the host takes, the mocks of `core/ui_ext.h`);
`tests/host/mock.h` and `tests/host/mock_ui_ext.h` list them. The real
display, button and menu code runs in host tests too, through
`tests/host/ui_host.h` (`docs/ui.md`).

A test drives a feature the way the firmware does: through its hook
directly (`u2f_handle_apdu(...)`, `applet_oath.process(...)`), or by
sending packets as the host and calling `ctaphid_task()` / `ccid_task()`.

A test must not define a function or object that a feature defines, as
that is a duplicate symbol. The exception is for tests of the platform
that need fake features: a test file that contains the word
`TEST_NO_APPS` (in a comment) is linked without `src/apps` and may define
the hooks and applets itself. `test_hooks_strong.c` is the example.

Helpers shared by several test files of one feature go into a header,
`tests/host/<feature>_util.h`, as `static` functions; only `test_*.c` and
`mock_*.c` are compiled.

## 10. Build

```sh
PREFIX=/path/to/riscv-none-embed- make     # build/magickey.bin
make test                                  # host tests
make test-tools                            # tests of tools/, needs python3
make clean
```

- Every `.c` file under `src/` is compiled, found by `find`. The WCH files
  in use are listed in the Makefile (`WCH_SOURCES`); from BearSSL the
  directories in `BEARSSL_PARTS`.
- The compiler flags of the reference firmware are kept: `-march=rv32imac
  -mabi=ilp32 -Os`, function and data sections, `--gc-sections`,
  `--specs=nano.specs`.
- The board flags (`HARDWARE_REV1`, `HARDWARE_REV3`, `KEY_COUNT`,
  `LED_T_PB6`, `KEY1_ACTIVE_LOW`, `SWAP_KEYS`) are described in the
  README. They reach the code as `-D` defines (`HW_KEY_COUNT` for
  `KEY_COUNT`) and are used in `src/board/leddrv.c` and
  `src/board/button.h` only. Changing them rebuilds what depends on them.
- The version is `git describe --tags --always --dirty`, reduced to
  letters, digits, `.`, `_` and `-` and to 30 characters, "unknown"
  without git. It is written to `build/gen/version.h` as `VERSION` and
  used for the USB serial number string.
- `BUILD_DIR=dir` puts the output elsewhere, `V=1` shows the commands.
- `EXTRA_CFLAGS=...` is added to the compiler flags of everything, in the
  cross build and in the host tests (a `-D` option of a feature,
  `--coverage`). A change rebuilds what was compiled with the old value.
- `make test` needs a C compiler and nothing else. `make test-tools` runs
  every `tools/*/test_*.py` with `python3` and is skipped without it.
- The interrupt handlers use `__attribute__((interrupt("WCH-Interrupt-fast")))`,
  which only the GCC of the MounRiver toolchain knows.

## 11. What is still open

**Nothing has run on a badge yet.** Every part named in the module map is
written and tested on the host against mocks of the hardware, except the
target-only code (`src/board` apart from the display, button and menu
logic, `src/usb/dev.c` and `ctrl.c`, `src/main.c`), which has only been
compiled. The display and button code is taken from the Badge Magic
firmware with small changes; the USB device code is new. Each module
document ends with a list of what is not verified on hardware; the README
has the summary.

What is a stand-in, or undecided:

| Part | State | To do |
|------|-------|-------|
| `src/apps/fido2` | written, host-tested | the FIDO2 feature, see `docs/fido2.md` |
| USB product ID | the pid.codes test ID | request a PID before any build is distributed |
| serial number string | firmware version, same on every badge | a per-device value |
| entropy of the noise sources | assumed, not measured (`docs/RNG.md`) | measure on badges, adjust the health tests |
| attestation of U2F | a key per badge or one shared in the source (`docs/u2f.md`, `docs/core.md`) | decide before registration is offered to users |
| read protection of the chip | not set by the firmware, and known to be bypassable | nothing protects the flash; see the warning in the README |
