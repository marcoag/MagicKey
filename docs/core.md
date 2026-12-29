# Core services: store, counter, random numbers, FIDO keys, PINs

This document describes the services in `src/core` that the features build
on, beyond what `docs/ARCHITECTURE.md` says, and lists what changed against
the first plan of that document (section 8). Random numbers have a document
of their own, `docs/RNG.md`.

Nothing described here has run on a badge yet. Section 9 lists what is
most likely to be wrong.

Contents:

1. [Records of the core](#1-records-of-the-core)
2. [Store](#2-store)
3. [Counter](#3-counter)
4. [Random numbers](#4-random-numbers)
5. [FIDO keys](#5-fido-keys)
6. [PINs](#6-pins)
7. [Small helpers](#7-small-helpers)
8. [Changes to the contract](#8-changes-to-the-contract)
9. [Not verified on hardware](#9-not-verified-on-hardware)

## 1. Records of the core

`STORE_OWNER_CORE` (0x00) holds what several features share:

| Id | Name | Content |
|----|------|---------|
| 0x0001 | `STORE_ID_COUNTER` | counter: highest value that may have been handed out, 4 bytes little-endian |
| 0x0002 | `STORE_ID_RNG_SEED` | seed file of the random number generator, 32 bytes and a flag byte |
| 0x0003 | `STORE_ID_FIDO_MASTER` | master secret of the FIDO credentials, 32 bytes |
| 0x0004 | `STORE_ID_FIDO_ATTEST_KEY` | attestation private key, 32 bytes |
| 0x0005 | `STORE_ID_FIDO_ATTEST_CERT` | attestation certificate, DER (can be made again from the key) |

## 2. Store

`src/core/store.c`, interface in `src/core/store.h` unchanged.

### Layout

The two flash areas are one pool of 24 blocks of 4096 bytes: blocks 0 to 7
are the data flash, 8 to 23 the reserved end of the code flash. All blocks
are equal.

A block starts with 16 bytes:

| Offset | Size | |
|--------|------|-|
| 0 | 4 | magic `"BGS1"` |
| 4 | 4 | how often the block has been erased |
| 8 | 4 | CRC-32 of the 8 bytes before |
| 12 | 4 | mark: `0xffffffff` or `0` on an ordinary block, `0x0000ffff` while the block takes the copies of a garbage collection |

Records follow, one after the other, each a multiple of 4 bytes:

| Offset | Size | |
|--------|------|-|
| 0 | 2 | id |
| 2 | 2 | length of the data, 0 to 2048 |
| 4 | 1 | generation: one more than the record this one replaces |
| 5 | 1 | `0xff` |
| 6 | 2 | low half of the CRC-32 of the 6 bytes before |
| 8 | 4 | CRC-32 of the data |
| 12 | 4 | state |
| 16 | | data, padded with `0xff` to a multiple of 4 |

The state word only ever loses bits:

| State | Meaning |
|-------|---------|
| `0xffffffff` | being written |
| `0xffff5aa5` | valid |
| `0x00005aa5` | being removed: the data is about to be overwritten |
| `0x00000000` | removed, data overwritten with zeros |
| anything else | a torn write; treated as "being removed" |

All numbers are little-endian. A record never crosses a block.

### How the operations work

- **Write.** Find a block with room (the fullest one that fits; an empty
  one only if a second empty one remains), write header and data, write
  the state `valid`. If the id existed: remove the old record. The moment
  the state word of the new record is programmed is the moment the record
  changes.
- **Remove** (delete, or the old record after a replace): state `being
  removed`, data overwritten with zeros, state `removed`.
- **Garbage collection**, when no block has room: the block with the most
  removed bytes is the victim. Its valid records are copied (generation
  plus one) to free space in other blocks and, if that does not suffice,
  to the one empty block that is always kept in reserve. That block gets
  the mark `0x0000ffff` before the first copy and `0` after the last.
  Then the victim's header is destroyed and the victim is erased, and it
  becomes the new reserve.
- **Wear.** An empty block is taken into use lowest erase count first.
  When, after a collection, the least erased block that holds data is 32
  erases (`STORE_WEAR_SPREAD`) behind the most erased block, its data is
  moved so that it takes part in the rotation.
- **Wipe.** A marker record (id 0xffff) is written, then every block is
  erased, the one with the marker last.
- **Start** (`store_init()`). Every block is read. A block without valid
  header, or with the mark of an unfinished collection, is erased (this
  is also how the areas are formatted on the first start, and how the data
  of the previous firmware in the data flash disappears). Records in the
  states `being written`, `being removed` or torn are removed for good.
  Of two valid records with the same id the one with the higher
  generation stays. The state word of the last record of each block is
  programmed once more, in case it was written just as power failed. If a
  wipe marker is found, the wipe is done again. If there is no empty
  block, garbage is collected until there is one.

### Guarantees

- **Atomic.** After a power cut at any point of `store_write()`,
  `store_delete()` or a garbage collection, each record is either as
  before the call or as after it; other records are untouched. The host
  tests cut the power at every single flash operation of a replace, a
  create, a delete, two garbage collections and a wipe, with three kinds
  of half-done operation each, and check this.
- **A call that returned 0 is durable.**
- **Old content is gone when the call returns 0.** After `store_write()`
  replaced a record, or `store_delete()` removed one, the old data has
  been overwritten with zeros in flash (and `src/board/flash.c` has read
  the zeros back). No compaction is needed for that. Copies made by
  garbage collection do not outlive it: the block they were copied from
  is erased before the collection returns. If the power fails in between,
  the next `store_init()` finishes the overwriting or the erase before
  anything else happens. After `store_wipe()` every block has been
  erased.
- What this does not cover: the headers of removed records (id and
  length) stay readable until their block is erased; a call that returned
  `STORE_ERR_IO` may have left old content in place (it is removed at the
  next start, if the flash works then); and nothing is claimed about what
  a laboratory can recover from erased or overwritten flash cells.
- **Damage is detected.** `store_read()` checks the CRC of the data and
  returns `STORE_ERR_IO` when it is wrong.
- **Not protected.** The flash is not encrypted. Whoever can read it
  (through the boot loader, unless read protection is set, or with a
  programmer) reads every secret.

### Limits

- 24 blocks of 4080 usable bytes, one of them kept empty: about 93K for
  records including 16 bytes of header each.
- At most 256 records (`STORE_MAX_RECORDS`); more gives `STORE_ERR_FULL`.
- Two records fit a block only if each is at most 2024 bytes long. A
  record of 2025 to 2048 bytes takes a block for itself (small records
  still fill the rest).
- Id 0xffff is reserved: writing it gives `STORE_ERR_FULL`.
- A block whose header is damaged is erased at start with what it holds.

### Cost

- RAM: 1024 bytes of index (2 x 2 bytes per possible record), 288 bytes
  for the blocks, a 256-byte buffer, and 256 bytes more in
  `src/board/flash.c`: about 1.9K, instead of the 4K of the placeholder.
- Time: a replace is 6 flash write calls. A garbage collection copies up
  to 4K and erases one block. The WCH flash routines switch interrupts
  off for each call; the long one is the block erase (tens of
  milliseconds according to typical NOR flash figures, not measured).
  `store_wipe()` erases 24 blocks; `store_init()` reads all 96K once.
- Wear: one block erase per about 4000 bytes written. In the host test
  that rewrites a 4-byte record 200000 times beside 200 records that never
  change, the 24 blocks are erased 34 to 72 times each, 1002 times in
  total.

## 3. Counter

`src/core/counter.c`. `counter_next()` as in the architecture document,
with one difference in what the record holds.

The record `STORE_ID_COUNTER` holds the highest value that may have been
handed out. It is moved ahead `COUNTER_RESERVE` (32) values at a time,
before the first of them is returned; the values in between are counted
in RAM and cost no flash write. After a reset the counter continues one
above the stored value. So:

- The counter never repeats and never goes back, whenever the power fails.
- A reset makes it jump ahead by up to 32.
- Each call reads the record: a `store_wipe()` starts the counter at 1
  again, and a value written into the record by someone else is honoured.
- `counter_resync()` forgets the RAM state as a reset does (for tests).

Endurance. One counter update appends 20 bytes to the store. From the
wear test above: about one block erase per 200 updates, that is per 6400
counter values, spread over 24 blocks, the most used block taking 1.7
times the average. If a block lasts 10000 erases (an assumption; the
figure for this chip has not been looked up), the counter alone wears the
flash out after about 10000 x 24 x 6400 / 1.7 = 900 million values; with
100000 erases it never does within 32 bits. Everything else written to the
store draws on the same budget: for comparison, a PIN check costs two
records of 66 bytes, about 7 times a counter update.

## 4. Random numbers

See `docs/RNG.md`. For the features: `rng_bytes()` and `crypto_rng()` as
before. `rng_event()` (section 8) is called by the button scan and by the
USB interrupt.

## 5. FIDO keys

`src/core/fidokey.c`, `src/core/fidokey.h`: what U2F and FIDO2 share.

### Credentials

Credentials are not stored on the badge. There is one master secret (32
random bytes, made at the first `fidokey_create()`, record 0x0003). A
credential is its key handle:

```
handle      = version (1 byte, 0x01) | nonce (32 bytes) | mac (32 bytes)
private key = HMAC-SHA256(master, 0x01 | version | n | appid | nonce)
mac         = HMAC-SHA256(master, 0x02 | version | appid | nonce)
```

- `appid` is the 32-byte application parameter (U2F) or rpIdHash (FIDO2).
- `nonce` comes from `rng_bytes()`.
- `n` is a byte: 0, unless the result is not a valid private key for
  P-256 (zero, or not below the group order), in which case 1 is tried,
  and so on. That happens once in 2^32 handles. Taking the first valid
  value keeps the key uniformly distributed.
- The MAC makes the handle valid only on this badge and only for this
  appid. It is checked, in constant time, before a key is derived. A
  handle of another site, another badge, another length or version, or a
  changed one, gives `FIDOKEY_ERR_HANDLE`.
- The first byte is the version of the format. A later format (shorter
  handles, flags inside the MAC) gets a new number; version 1 handles keep
  working as long as the code for them is kept.

```c
#define FIDOKEY_HANDLE_LEN 65
#define FIDOKEY_PUBKEY_LEN 65      /* 0x04 | X | Y */
#define FIDOKEY_SIG_RAW_LEN 64     /* r | s */
#define FIDOKEY_SIG_DER_MAX 72
#define FIDOKEY_CERT_MAX 320

int fidokey_create(const uint8_t appid[32], uint8_t handle[65],
		uint8_t pubkey[65]);
int fidokey_check(const uint8_t appid[32], const uint8_t *handle,
		size_t handle_len);
int fidokey_pubkey(const uint8_t appid[32], const uint8_t *handle,
		size_t handle_len, uint8_t pubkey[65]);
int fidokey_sign_der(const uint8_t appid[32], const uint8_t *handle,
		size_t handle_len, const uint8_t hash[32], uint8_t sig[72]);
int fidokey_sign_raw(const uint8_t appid[32], const uint8_t *handle,
		size_t handle_len, const uint8_t hash[32], uint8_t sig[64]);

int fidokey_attest_cert(uint8_t *cert, size_t max);
int fidokey_attest_sign_der(const uint8_t hash[32], uint8_t sig[72]);
int fidokey_attest_sign_raw(const uint8_t hash[32], uint8_t sig[64]);

int fidokey_reset(void);
```

All return 0 or a negative error (`FIDOKEY_ERR_HANDLE`, `_STORE`,
`_CRYPTO`, `_SIZE`), except `fidokey_sign_der()`,
`fidokey_attest_sign_der()` and `fidokey_attest_cert()`, which return the
length of what they wrote. `hash` is the SHA-256 of the data to sign; the
caller computes it. Signatures are ECDSA on P-256 with the deterministic
nonce of RFC 6979 (`br_ecdsa_i31_sign_*` with `br_ec_p256_m31`), so
signing does not depend on the random number generator.

Secrets are read from the store for each operation and not kept in RAM.
The copies on the stack are overwritten before the functions return, and
so is the stack area below them that BearSSL used (`wipe_stack()`, 4096
bytes).

Neither `fidokey_create()` nor the signing functions ask the user or
count: user presence and `counter_next()` are the business of the
feature.

### Attestation

The attestation key is a P-256 key made on the badge at first use (record
0x0004). The certificate is X.509 v3, DER, self-signed:

- subject and issuer `CN=MagicKey U2F`
- serial number: 8 bytes taken from the SHA-256 of the public key
- valid from 2025-01-01 to 9999-12-31 (the badge has no clock)
- basicConstraints critical, cA FALSE
- signature ecdsa-with-SHA256

It is made from the key when first asked for and kept in record 0x0005 to
save a signature each time; if that record is lost it is made again and
comes out the same.

Such an attestation proves nothing about the device. And because the key
is unique to the badge and shown to every site at registration, **sites
can recognise the same badge across accounts by it**. The usual remedy, a
key shared by a large batch of devices, is not available to open
firmware; a key published in the source and shared by all badges would
give the same (worthless) assurance without the tracking. This is a
decision to take before U2F registration is offered to users; FIDO2 can
avoid the question with attestation "none" or self attestation.

### Reset

`fidokey_reset()` removes the master secret, then the certificate, then
the attestation key (overwritten in flash, see section 2). All credentials
are invalid from then on and cannot be brought back. New secrets are made
at next use. If the power fails in between, the master secret is gone
first.

## 6. PINs

`src/core/pin.c`, `src/core/pin.h`: PIN objects for OpenPGP, PIV and
FIDO2, each feature using record ids of its own.

```c
struct pin_cfg {
	uint16_t id;       /* the store record */
	uint8_t min_len;   /* limits for pin_set() */
	uint8_t max_len;   /* at most PIN_MAX_LEN (127) */
	uint8_t tries;     /* wrong attempts until blocked, 1 to 255 */
};

int pin_set(const struct pin_cfg *cfg, const uint8_t *pin, size_t len);
int pin_verify(const struct pin_cfg *cfg, const uint8_t *pin, size_t len);
int pin_change(const struct pin_cfg *cfg, const uint8_t *old_pin,
		size_t old_len, const uint8_t *new_pin, size_t new_len);
int pin_unblock(const struct pin_cfg *cfg, const struct pin_cfg *unblock_cfg,
		const uint8_t *unblock_pin, size_t unblock_len,
		const uint8_t *new_pin, size_t new_len);
int pin_reset_tries(const struct pin_cfg *cfg);
int pin_clear(const struct pin_cfg *cfg);
int pin_tries(const struct pin_cfg *cfg);
```

Results: `PIN_OK` (0), `PIN_ERR_WRONG`, `PIN_ERR_BLOCKED`,
`PIN_ERR_NOT_SET`, `PIN_ERR_LENGTH`, `PIN_ERR_STORE`; `pin_tries()`
returns the number of tries left.

The record (50 bytes):

```
version (1, 0x01) | tries left (1) | salt (16) | HMAC-SHA256(salt, PIN) (32)
```

- `pin_verify()` reads the object; refuses if no try is left or the
  length is outside the limits (neither uses a try); writes the object
  with one try less; only then computes and compares, in constant time;
  after a match writes the object with all tries. If the first write
  fails, nothing is compared and `PIN_ERR_STORE` is returned. A power cut
  can therefore cost a try, never win one.
- `pin_change()` and `pin_unblock()` check the length of the new PIN
  first, then verify (the old PIN, or the PIN of the unblocking object,
  which has its own counter), then set.
- `pin_reset_tries()` and `pin_clear()` ask nothing: the feature decides
  when they are allowed.
- There is no default PIN. A feature that needs one calls `pin_set()`
  when `pin_tries()` returns `PIN_ERR_NOT_SET`.
- Whether a PIN has been verified in this session is state of the
  feature, not kept here.
- What is compared is up to the feature: the PIN as sent, or a value made
  from it. FIDO2 would pass the 16 bytes it keeps of the SHA-256 of the
  PIN.

The salted hash keeps the PIN from being read off a flash dump directly
and makes equal PINs look different. It does not slow down guessing: with
a dump, all 6-digit PINs are tried in seconds. A slow hash would not
change that on this chip, and the dump contains the keys anyway (section
2).

## 7. Small helpers

`src/core/wipe.h`:

```c
void wipe(void *p, size_t len);           /* zero, not optimised away */
int equal_ct(const void *a, const void *b, size_t len);  /* constant time */
void wipe_stack_bytes(size_t n);          /* zero n bytes of stack below the caller */
#define WIPE_STACK_BYTES 4096
void wipe_stack(void);                    /* wipe_stack_bytes(WIPE_STACK_BYTES) */
```

`wipe_stack_bytes()` takes the n bytes as a local array of a function
that is not inlined, so they lie where the calls the caller made before
had their frames, and they are in use for the duration of the call: a
path that ends with a wipe is at least n bytes deep.

What the callers have to cover, from the frame sizes of the cross
compiler as the feature documents report them:

| Below the caller | Bytes | Source |
|------------------|-------|--------|
| ECDSA P-256 signature, raw | 2.3K | `docs/u2f.md` |
| ECDSA P-256 signature, DER, with SHA-256 | 2.8K | `docs/piv.md` |
| P-256 multiplication (ECDH, public key) | 1.3K | `docs/openpgp.md` |
| HMAC with SHA-512, one credential of OATH | under 2.6K from `ccid_task()` | `docs/oath.md` |
| ECDSA with a SHA-512 hash below it | 3.2K | `docs/openpgp.md` |
| RSA 2048 private key operation | 2.5K | `docs/piv.md` |
| RSA key generation drawing random numbers | 5.0K | `docs/openpgp.md` |

The default of 4096 covers every row but the last with at least 0.9K to
spare (the 3072 it used to be left 0.3K over the P-256 signature and
nothing over the SHA-512 row). It is what `fidokey` and OATH use. The
OpenPGP and PIV applets wipe 5120 and 4096 bytes with functions of their
own, which have fixed frames that `-fstack-usage` can report;
`wipe_stack_bytes()` has a frame of variable size, which that option
reports as "dynamic" without the n bytes.

What it costs: the deepest paths through `wipe_stack()` are U2F with about
4.5K from the entry of its hook (4.9K when it makes its certificate) and
OATH with about 5.4K from `ccid_task()`. Both stay below the deepest path of
the firmware, 6.9K in the OpenPGP applet, of the 19.4K that the 13.3K of
static data leave for the stack.

## 8. Changes to the contract

These are the points where the core differs from the first plan in
`docs/ARCHITECTURE.md`. That document has since been corrected where it
called these parts placeholders (its sections 1, 5, 6 and 11); the details
are only here.

Section 1 (module map):
- `src/board/rng.c` and `src/core/store.c` are no placeholders any more.
- New in `src/core`: `drbg.c/h` (generator, health tests),
  `fidokey.c/h`, `pin.c/h`, `wipe.c/h`.

Section 5 (memory map), RAM: the store takes about 1.9K instead of 4K
(section 2, Cost); the generator 150 bytes. `-DSTORE_RAM_SIZE` in the
Makefile has no effect any more.

Section 6:
- **Time.** `millis()` stands still while a flash routine runs with
  interrupts off, so it loses the duration of every write and erase, and
  the wall clock with it. The display is not refreshed during that time
  (one LED may stay lit for the length of a block erase) and USB packets
  wait.
- **Random numbers.** The text about the placeholder is obsolete.
  `rng_bytes()` still returns no error, but:
  - the generator is seeded by `rng_init()`, which takes a few hundred
    milliseconds, needs `store_init()` to have run and writes the store.
    `app_init_all()` now calls it before the feature hooks (through a
    weak reference; host tests have no `rng_init()`). Without that call
    the first `rng_bytes()` would do it;
  - every call takes a millisecond or two and may write the store (once
    after a `store_wipe()`);
  - if the generator could not be seeded the call does not return, the
    display shows "RNG ERR" (`docs/RNG.md`). Booting is not affected.
  - New: `void rng_event(uint32_t value)` in `core/rng.h`, to be called
    with a fine time stamp when something happens whose timing is not
    predictable from outside. It may be called from interrupt handlers,
    and is: by `btn_scan()` on every debounced edge of a button, with the
    count of the 32 kHz oscillator (`R32_RTC_CNT_32K`), and by the USB
    interrupt for every packet it queues on the FIDO and CCID endpoints,
    with the count of the display timer (`R32_TMR0_COUNT`, 60 MHz). Each
    call is a rotation and two XORs into 16 bytes that the next
    `rng_bytes()` mixes in. The generator works without them.
- **Store.** The paragraph about the placeholder is obsolete. Added
  limits: 256 records, id 0xffff reserved, records over 2024 bytes take a
  block each (section 2, Limits). The remark that `store_wipe()`
  overwrites is now true.
- **Feature hooks.** `app_init_all()` calls `rng_init()` first, see
  above. This is the one change to `src/core/app.c`.
- **Counter.** The record holds the highest value reserved, not the last
  value returned; a reset skips up to 32 values; `counter_resync()` is
  new (section 3).

Section 9 (host tests), the flash mock gained (`tests/host/mock.h`,
`tests/host/mock_board.c`): power cuts (`mock_flash_cut_after()`,
`mock_flash_is_off()`, `mock_flash_power_on()`), an operation counter
(`mock_flash_ops()`), a snapshot (`mock_flash_save()`,
`mock_flash_restore()`), and raw access (`mock_flash_contains()`,
`mock_flash_raw()`). `mock_flash_fail_next()` is unchanged. The host
`rng_bytes()` is still `/dev/urandom`; the generator itself is tested
through `core/drbg.h`.

Section 11: the rows for `rng.c` and `store.c` can go; what remains open
of them is in section 9 here and in `docs/RNG.md`.

## 9. Not verified on hardware

In the order of how likely it is to need work:

1. **The noise sources** (`docs/RNG.md`): whether the temperature sensor
   and the 32 kHz capture deliver what is assumed, and whether the capture
   register behaves as read from the header. If both fail their tests on
   a new badge, the first `rng_bytes()` stops with "RNG ERR".
2. **Code flash writes while running from it.** The disassembly of
   `libISP583.a` shows that the routines run from RAM, switch interrupts
   off, and accept addresses up to the boot loader, and Badge Magic uses
   the data flash calls. Writing the code flash at 0x60000 from a running
   program has not been tried. The chip also has a write protection
   setting in its configuration word; if it covers this range, the 16
   code flash blocks fail to format and the store runs on the 8 data flash
   blocks alone (it marks blocks that cannot be written as unusable).
3. **Overwriting programmed flash** with zeros and clearing more bits of a
   programmed word. The store depends on it for state words, and the
   erasure guarantee depends on it. It is how NOR flash works, and the
   library issues plain page program commands, but it has not been seen
   working on this chip. `flash_write()` reads back and reports failure.
4. **Timing.** How long writes and erases block interrupts, what the
   display and USB do meanwhile, and how long `store_init()` takes on a
   full store.
5. **Flash endurance** of this chip: the estimate in section 3 assumes a
   figure.
6. **Stack.** `wipe_stack()` assumes BearSSL uses less than 4K below the
   caller for P-256 (section 7); the figures are frame sizes added up
   along the call graph, not a high-water mark measured on the chip.
7. **`rng_event()` from the interrupts**: that the two counters it is
   given run and are not in step with the events (`docs/RNG.md`).
