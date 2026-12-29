# PIV applet

`src/apps/piv` implements the card commands of the PIV card application
(NIST SP 800-73-4, part 2) on the CCID interface, for use with OpenSC
(`pkcs11-tool`, `piv-tool`), with `ssh` through a PKCS#11 module, and with
the open-source PIV management tools.

Nothing described here has run on a badge yet. Everything was tested on
the host only, against the tests in `tests/host/test_piv.c`; no middleware
has talked to it. Section 12 lists what is most likely to be wrong.

Contents:

1. [Security](#1-security)
2. [What is implemented](#2-what-is-implemented)
3. [Slots and algorithms](#3-slots-and-algorithms)
4. [Defaults](#4-defaults)
5. [PIN, PUK and management key](#5-pin-puk-and-management-key)
6. [Data objects](#6-data-objects)
7. [Key operations, PIN and touch policy](#7-key-operations-pin-and-touch-policy)
8. [Extensions](#8-extensions)
9. [Storage](#9-storage)
10. [RAM, stack and timing](#10-ram-stack-and-timing)
11. [Testing](#11-testing)
12. [Known limits and what is not verified](#12-known-limits-and-what-is-not-verified)

## 1. Security

**The keys are extractable.** The chip has no secure element. Private
keys, the management key and the PIN hashes are ordinary records in the
flash of the chip, not encrypted. Whoever holds the badge can read the
flash and has every key; the PIN protects nothing against that, a PIN of
six digits is found from its hash in no time. There is no protection
against side channels or fault injection either. "Generated on the card
and never leaves it" does not hold here.

What the applet does do:

- A private key is never part of a response.
- By default every private key operation asks on the display and waits
  for KEY1 (section 7). This is the only thing that stands between a
  program on the host that knows the PIN and a signature.
- Key material is read from the store for one operation and wiped from
  RAM afterwards, including the stack that BearSSL used.
- PINs and the answer to the management key challenge are compared in
  constant time.
- A key or object that is replaced or deleted is overwritten in flash
  (a guarantee of the store, `docs/core.md`).

**Change the default PIN, PUK and management key** (section 4) before
using the badge for anything. With the default management key any program
on the host can replace keys and certificates.

## 2. What is implemented

| Command | INS | |
|---------|-----|-|
| SELECT | A4 | by `A0 00 00 03 08`, by the 9-byte AID or the full AID with any version; answers the application property template |
| GET DATA | CB | section 6 |
| PUT DATA | DB | section 6; after management key authentication |
| VERIFY | 20 | application PIN (80): check, status query, logout |
| CHANGE REFERENCE DATA | 24 | PIN (80), PUK (81) |
| RESET RETRY COUNTER | 2C | new PIN with the PUK |
| GENERAL AUTHENTICATE | 87 | management key (9B): challenge/response and mutual; key slots: signature, RSA decryption, ECDH |
| GENERATE ASYMMETRIC KEY PAIR | 47 | RSA 2048, P-256; after management key authentication |
| extensions | F7, F8, FA, FB, FD, FE, FF | section 8 |

The class byte must be 00 (command chaining, bit 10, is resolved by the
dispatcher). Everything else is answered with 6D00 or 6E00.

Select response:

```
61 28
   4F 06 00 00 10 00 01 00                 application identifier (PIX)
   79 07 4F 05 A0 00 00 03 08              tag allocation authority (RID)
   AC 15 80 01 03  80 01 08  80 01 0A      algorithms: 3DES, AES-128, -192,
         80 01 0C  80 01 07  80 01 11      AES-256, RSA 2048, P-256
         06 01 00
```

### Not implemented

- Secure messaging, the virtual contact interface and the pairing code
  (the device has no contactless interface).
- The global PIN (00), biometrics (on-card comparison, 96 to 98), the
  PIV secure messaging key (04).
- RSA 1024, 3072 and 4096, P-384, Ed25519, X25519. RSA is limited to 2048
  bits on purpose: the time of a larger key is out of proportion on this
  chip.
- Data objects other than those of section 6: fingerprints, facial image,
  iris, the BIT group template, the secure messaging certificate signer,
  the pairing code reference data. They are answered with 6A82.
- Retired slots beyond the first four (compile-time option).
- Attestation (INS F9): it needs an attestation key and certificate and
  an X.509 encoder, and an attestation of this device proves nothing.
- Moving and deleting keys (INS F6) and the other newer extensions.
- PIN policies bound to biometrics, the "PIN or OCC" variants.
- Logical channels (refused by the dispatcher).

## 3. Slots and algorithms

| Slot | Use | Certificate object | Default PIN policy | PKCS#11 id in OpenSC |
|------|-----|--------------------|--------------------|----------------------|
| 9A | PIV authentication | 5FC105 | once per session | 01 |
| 9C | digital signature | 5FC10A | always: VERIFY right before every operation | 02 |
| 9D | key management | 5FC10B | once per session | 03 |
| 9E | card authentication | 5FC101 | never | 04 |
| 82 to 85 | retired key management 1 to 4 | 5FC10D to 5FC110 | once per session | 05 to 08 |
| 9B | management key | | | |

The number of retired slots is `PIV_RETIRED_SLOTS` in
`src/apps/piv/piv_internal.h` (4; up to 20, the record numbers leave room
for all). Four keeps the worst case of the storage (section 9) at a
quarter of the store.

| Algorithm | Id | Slots | Operations |
|-----------|----|-------|------------|
| 3DES (three keys) | 03, 00 | 9B | management key, the default |
| AES-128 / -192 / -256 | 08 / 0A / 0C | 9B | management key |
| RSA 2048 | 07 | key slots | raw private key operation on 256 bytes: the host does the padding (PKCS#1 v1.5, PSS, OAEP all work that way) |
| ECC P-256 | 11 | key slots | ECDSA over a hash supplied by the host; ECDH |

BearSSL does the work: `br_rsa_i31_*`, `br_ec_p256_m31`,
`br_ecdsa_i31_sign_asn1` (deterministic nonce, RFC 6979),
`br_des_ct_*` and `br_aes_ct_*` (constant time).

## 4. Defaults

Made at the first SELECT, and again by the reset of section 8:

| | Default |
|---|---|
| PIN | `123456` |
| PUK | `12345678` |
| Tries of PIN and PUK | 3 each |
| Management key | 3DES, `010203040506070801020304050607080102030405060708` |
| CHUID (5FC102) | non-federal FASC-N, a random GUID, expiry 2099-12-31, no signature |
| CCC (5FC107) | card identifier with 14 random bytes, otherwise the usual empty template |
| Serial number (INS F8) | 31 random bits, kept across resets of the applet |

**Change PIN, PUK and management key before use.** They are the values
every PIV tool tries first.

## 5. PIN, PUK and management key

PIN and PUK are PIN objects of `src/core/pin` (records 0x0601 and 0x0602):
a salted hash and a retry counter that is taken down in flash before the
comparison, so cutting the power cannot win a try. The applet hands the 8
bytes of the command to it as they are, padding included.

| Command | Data | Answer |
|---------|------|--------|
| VERIFY `00 20 00 80` | 8 bytes | 9000; 63Cx with x tries left; 6983 blocked |
| | none | 9000 if verified in this session, otherwise 63Cx or 6983 |
| VERIFY `00 20 FF 80` | none | 9000; the PIN is not verified any more |
| CHANGE REFERENCE DATA `00 24 00 80` / `81` | old, new (8 + 8) | as VERIFY; a changed PIN counts as verified |
| RESET RETRY COUNTER `00 2C 00 80` | PUK, new PIN (8 + 8) | 9000; 63Cx or 6983 for the PUK |

- **PIN format:** 6 to 8 bytes followed by `FF` up to 8. Any byte but
  `FF` is accepted as a PIN character, not only digits. A PIN of another
  form (too short, `FF` in the middle, a data field that is not 8 or 16
  bytes) is answered with 6A80 and costs no try.
- **PUK format:** 8 bytes, compared as they are.
- A wrong PIN ends the verified state. So do selecting the applet again,
  another applet, and a reset of the card.
- Other key references: 6A88.

The management key is not counted: a wrong answer gives 6982, as often as
tried. GENERAL AUTHENTICATE with P2 = 9B and the algorithm of the key in
P1 (00 is taken as 03):

```
challenge and response (OpenSC "external authenticate"):
  -> 7C 02 81 00                      <- 7C 0A 81 08 <challenge>
  -> 7C 0A 82 08 <E(challenge)>       <- 9000

mutual (the management tools):
  -> 7C 02 80 00                      <- 7C 0A 80 08 <E(witness)>
  -> 7C 14 80 08 <witness>
           81 08 <challenge>          <- 7C 0A 82 08 <E(challenge)>
```

E is one block of the cipher under the management key (8 bytes for 3DES,
16 for AES). An empty `82 00` after witness and challenge is accepted.
The second command of a pair must be the very next command; anything in
between, and a second answer, gives 6985. The form in which the card
would encrypt a challenge of the host without proving anything first is
not offered. Authentication lasts until the applet is selected again or
the card is reset.

## 6. Data objects

| Object | Tag | Read | |
|--------|-----|------|-|
| Discovery object | 7E | always | fixed: the AID, PIN usage policy `40 00` (application PIN); cannot be written (6A81) |
| CHUID | 5FC102 | always | default made at first use |
| CCC | 5FC107 | always | default made at first use |
| Certificates of 9A, 9C, 9D, 9E | 5FC105, 5FC10A, 5FC10B, 5FC101 | always | |
| Certificates of 82 to 85 | 5FC10D to 5FC110 | always | |
| Key history | 5FC10C | always | stored only; the applet does not make one |
| Security object | 5FC106 | always | stored only |
| Printed information | 5FC109 | after the PIN | |
| Vendor object | 5FFF00 | always | extension: the object the management tools keep their own notes in |

- GET DATA `00 CB 3F FF`, data `5C 03 5F C1 xx` (`5C 01 7E`): answers
  `53 <length> <content>` (the discovery object as it is). 6A82 if the
  object is unknown or empty, 6982 if it needs the PIN.
- PUT DATA `00 DB 3F FF`, data `5C 03 5F C1 xx 53 <length> <content>`:
  6982 without management key authentication. An empty content removes
  the object. 6A84 when the budget or the store is full.
- The applet does not look into the objects: a certificate is whatever
  the host stored (with its `70`, `71`, `FE` elements).

**Limits.**

- One object: **2039 bytes** of content (`PIV_OBJ_MAX`). This is set by
  the transport, not by the store: the data field of a command holds 2048
  bytes after joining a chain, and PUT DATA spends 9 of them on tags. (The
  response buffer of 2048 bytes would allow 2044.) A certificate with an
  RSA 2048 key and a short chain of extensions fits; a larger one needs
  the transport buffers to grow.
- All objects together: **16384 bytes** of content (`PIV_OBJ_BUDGET`).

**Storage.** An object is kept in up to three records of 1000 bytes
(`PIV_OBJ_CHUNK`; four such records fit a flash block, while a record of
more than 2024 bytes would take a block for itself). A directory record
holds the length of every object and is what makes an object exist. A
write clears the entry, writes the records, removes surplus ones and
sets the entry. After a power cut at any point the object is the old one,
the new one or absent, never a mix; records of a write that was not
finished are removed at the next start (`piv_init()`). An object that was
being replaced can thus be lost by a power cut, which the single-record
replace of the store would not do; that is the price of the chunks.

## 7. Key operations, PIN and touch policy

GENERAL AUTHENTICATE `00 87 <algorithm> <slot>` with one template `7C`
that fills the data field:

| | Request | Answer |
|---|---------|--------|
| ECDSA | `7C .. 82 00 81 <n> <hash>`, 1 to 32 bytes | `7C .. 82 <n> <signature>`, DER: SEQUENCE of r and s |
| RSA signature or decryption | `7C 82 01 06 82 00 81 82 01 00 <256 bytes>` | `7C 82 01 04 82 82 01 00 <256 bytes>` |
| ECDH | `7C 45 82 00 85 41 04 <X> <Y>` | `7C 22 82 20 <X of the shared point>` |

- A hash shorter than 32 bytes is used as the same number (zeros in
  front). A longer one is refused, not truncated.
- The RSA input must be below the modulus; the point of the other side
  must be on the curve. Otherwise 6A80.
- The template is parsed strictly: `7C` alone and filling the data field,
  inside it only 80, 81, 82 and 85, each at most once, lengths of at most
  two bytes and within the data. Anything else: 6A80.
- 6A86: the slot does not exist, or P1 is not the algorithm of the key.
  6A88: the slot is empty. 6982: PIN or touch missing.

**PIN policy** of a key: never, once (the PIN has been verified in this
session), always (the command right before this one was a successful
VERIFY; a chained command counts as one). Without a stored policy: the
defaults of section 3. The PIN is checked before the user is asked.

**Touch policy.** Every private key operation shows a question and waits
up to 30 s (`PIV_TOUCH_TIMEOUT_MS`) for KEY1; KEY2, the timeout and an
abort by the host give 6982.

| Operation | Text |
|-----------|------|
| ECDSA | `SIGN 9A?` |
| ECDH | `ECDH 9D?` |
| RSA in 9A, 9C, 9E | `SIGN 9C?` |
| RSA in 9D | `DECRYPT 9D?` |
| RSA in a retired slot | `RSA 82?` (a raw RSA operation does not tell which it is) |
| management key with touch | `ADMIN 9B?` |

A key can carry a policy of its own, given when it is generated or
imported (section 8): never, always, or cached (one touch counts for 15
s, `PIV_TOUCH_CACHE_MS`, for the same slot in the same session). A key
without one gets `PIV_TOUCH_DEFAULT`, which is "always". Compile-time
options in `src/apps/piv/piv_internal.h`:

| Option | Default | |
|--------|---------|-|
| `PIV_TOUCH_DEFAULT` | `PIV_TOUCH_ALWAYS` | policy of keys that have none; the management tools default to "never" on other devices, here it has to be asked for |
| `PIV_TOUCH_ENFORCE` | 0 | 1: always ask, whatever the key says |

Note that a per-key policy of "never" can only be set by someone with the
management key, who could replace the key anyway, but not read it.

GENERATE ASYMMETRIC KEY PAIR `00 47 00 <slot>`, data
`AC 03 80 01 <algorithm>`; the exponent `81 03 01 00 01` may be named
(no other is made). Answer: `7F 49 82 01 09 81 82 01 00 <n> 82 03 01 00
01` or `7F 49 43 86 41 04 <X> <Y>`. The key in the slot is replaced; the
certificate object is left alone.

## 8. Extensions

**None of these is part of the standard.** They are the proprietary
commands of the YubiKey PIV application that `yubico-piv-tool` and `ykman`
use; they are implemented as understood from those tools, and none has
been tried against them. All have class 00.

| INS | Name | Needs | |
|-----|------|-------|-|
| FD | get version | | answers `05 04 03`: the level of these extensions that is implemented, by which the tools decide what to use (metadata, AES management keys). It is not the version of this firmware. |
| F8 | get serial | | 4 bytes, big-endian |
| F7 | get metadata | | P2: slot. See below. |
| FE | import asymmetric key | management key | P1: algorithm, P2: slot. See below. |
| FF | set management key | management key | P1 FF; P2 FF, or FE to ask for a touch at every authentication. Data: algorithm, `9B`, length, key. |
| FA | set PIN retries | management key and PIN | P1: tries of the PIN, P2: of the PUK (1 to 255). **Sets PIN and PUK back to their defaults.** |
| FB | reset | PIN and PUK both blocked | removes all keys and objects of the applet and makes the defaults again (new CHUID and CCC, same serial number); otherwise 6985 |

Policies in GENERATE (inside `AC`) and import: `AA 01 <PIN policy>`
(0 default, 1 never, 2 once, 3 always), `AB 01 <touch policy>` (0 default,
1 never, 2 always, 3 cached).

**Import** (`00 FE <algorithm> <slot>`), data:

| Algorithm | Parts |
|-----------|-------|
| RSA 2048 | `01` p, `02` q, `03` dp, `04` dq, `05` qinv, up to 128 bytes each |
| P-256 | `06` the private scalar, up to 32 bytes |

The public key is worked out on the badge. An RSA key is checked as a
whole: the modulus must have 2048 bits, and what the private operation
does to a test value must be undone by the public one with e = 65537. So
a key with another public exponent, or with parts that do not belong
together, is refused (6A80), at the cost of one private key operation.
A scalar must be above zero and below the order of the curve.

**Metadata** (`00 F7 00 <slot>`):

| Slot | Answer |
|------|--------|
| 80, 81 | `01 01 FF`, `05 01 <1 if still the default>`, `06 02 <tries in total> <tries left>` |
| 9B | `01 01 <algorithm>`, `02 02 01 <touch policy>`, `05 01 <1 if still the default>` |
| key slot | `01 01 <algorithm>`, `02 02 <PIN policy> <touch policy>` (as in effect), `03 01 <1 generated, 2 imported>`, `04 <public key as in 7F49>`; 6A88 if empty |

Left out: attestation (F9), move and delete key (F6), and everything
newer. 3DES keys are not checked for weak keys.

The tools look for a reader by name. The badge is not found under the
name they expect by default; it has to be named: `yubico-piv-tool -r
MagicKey ...`, `ykman --reader MagicKey piv info`.

## 9. Storage

Records of `STORE_OWNER_PIV` (0x06):

| Id | Content | Size |
|----|---------|------|
| 0x0600 | configuration: version, flags (defaults in use), tries, management key algorithm, touch flag and key, serial number | 42 |
| 0x0601, 0x0602 | PIN, PUK (`src/core/pin`) | 50 each |
| 0x0603 | directory: the length of each data object | 28 |
| 0x0610 + slot | key: algorithm, PIN policy, touch policy, origin; P-256: private key, public point; RSA: p, q, dp, dq, qinv, n, e | 101 or 904 |
| 0x0640 + 4 x object + chunk | data object content | up to 1000 |

Slot numbers: 9A, 9C, 9D, 9E are 0 to 3, the retired slots follow.
Objects: CHUID, CCC, the certificates of 9A, 9C, 9D, 9E, key history,
printed information, security object, vendor object are 0 to 9, the
certificates of the retired slots follow.

Budget, each record costing 16 bytes of header on top:

| | Worst case |
|---|---|
| 8 keys, all RSA | 8 x 920 = 7.4K |
| data objects | 16.4K of content, about 0.5K of headers |
| configuration, PINs, directory | 0.3K |
| **total** | **about 24.5K of the 93K of the store, at most 42 of its 256 records** |

A typical use (two P-256 keys, two certificates of 600 bytes) takes about
2K. When the store itself is full, PUT DATA, generation and import answer
6A84 and leave things as they were.

## 10. RAM, stack and timing

**Static RAM:** 28 bytes (`piv_session`: what is verified, the pending
challenge, the touch cache). No buffers: objects are read into and
written from the buffers of the transport, keys live on the stack for one
operation.

**Stack.** BearSSL sizes its temporaries for RSA 4096 whatever the key
(`BR_MAX_RSA_SIZE`). The figures are for the target build (rv32imac,
`-Os`): frame sizes from `-fstack-usage`, summed along the call graph of
the linked image (indirect calls added by hand), from `main()` down.

| Operation | Deepest point | Bytes |
|-----------|---------------|-------|
| GET DATA, PUT DATA | store write with garbage collection | 1.0K |
| management key authentication | 3DES | 2.2K |
| VERIFY, CHANGE, RESET RETRY, first SELECT | PIN hash, first use of the random generator | 2.8K |
| GENERAL AUTHENTICATE, ECDH | P-256 multiplication | 2.8K |
| GENERAL AUTHENTICATE, RSA | `br_rsa_i31_private` (2.5K) | 4.0K |
| GENERAL AUTHENTICATE, ECDSA | `br_ecdsa_i31_sign_asn1` (2.8K) | 4.2K |
| any key operation, at its end | wiping 4K of stack below the key | 5.6K |
| import | the same | 5.9K |
| generate, P-256 | the same | 6.4K |
| generate, RSA 2048 | `br_rsa_i31_keygen` (2.4K) calling the random generator while it reseeds (2.0K) | **6.7K** |

Of these, `main()`, the dispatcher and the applet take 0.4K, the key
record up to 0.9K and the buffers of the key generation 0.9K. The two
interrupt handlers add under 0.2K. About 19K are available, so nothing
has to be refused for lack of stack. Not measured on hardware.

**Timing: estimates, not measurements.** Nothing has run on the chip.
The estimate assumes about a millisecond for a 1024-bit Montgomery
multiplication at 60 MHz.

| Operation | Estimate |
|-----------|----------|
| P-256 signature, ECDH, key generation | 0.1 to 0.3 s |
| RSA 2048 private key operation | 1.5 to 3 s |
| RSA 2048 key generation | 2 to 5 minutes on average, three times that with bad luck (on the host: 116 exponentiations on average, up to 350) |
| import of an RSA key | one private key operation |

During key generation the display shows `RSA GEN` with the running mark,
and the host is asked for more time about once per second. It cannot be
interrupted.

**Time extensions.** `ccid_keepalive()` asks the host for more time at
most once per second, and each request is good for one block waiting
time, 11.4 s (`docs/transport.md`). A big number operation cannot call
anything while it runs:

- Right before a private key operation (GENERAL AUTHENTICATE with RSA,
  and the check of a key after import or generation) the applet calls
  `ccid_extend(2)`, which sends one request at once, whenever the last
  one went out, and asks for two waiting times, 22.9 s: more than seven
  times the upper estimate. The applet waits for nothing before it
  computes.
- During key generation `ccid_keepalive()` is called before every draw of
  random numbers. The longest stretch between two calls is one
  exponentiation of a primality test, about half a private key
  operation, so the requests are at most about 2.5 s apart.

**If the chip is much slower than estimated, or a host neither honours
the multiplier nor takes its timeout from the ATR, hosts will time out
on RSA.** RSA 3072 and 4096 stay refused: a private key operation would
take an estimated 5 to 24 s without a sign of life.

## 11. Testing

### On the host

```sh
make test                              # all tests, with ASan and UBSan
PIV_TEST_SKIP_RSA_GEN=1 make test      # without generating an RSA key
```

`tests/host/test_piv.c` plays the host through the real CCID dispatcher,
with short, chained and extended commands and GET RESPONSE: selection;
objects including one in chunks, the limits, the budget, a full store and
a power cut at every flash operation of a replace; PIN and PUK rules;
the management key with 3DES and AES in both forms, wrong and replayed
answers; generation, import, signatures verified with BearSSL against the
public key (and against the test vector of RFC 6979), RSA decryption,
ECDH; PIN and touch policies; every extension; malformed templates. The
RSA generation takes under a second there.

### On a badge

Not done yet. **If another token is connected, name the reader in every
command** (`opensc-tool -l` lists them; `-r <number>` for `opensc-tool`
and `piv-tool`, `--slot-index` or `--slot` for `pkcs11-tool`): the
commands below write keys and certificates.

```sh
# The reader and the applet
opensc-tool -l
opensc-tool -r 0 -a -n
piv-tool -r 0 -n

# The management key for piv-tool: a file with the key in hex
echo 01:02:03:04:05:06:07:08:01:02:03:04:05:06:07:08:01:02:03:04:05:06:07:08 > mgm.key
export PIV_EXT_AUTH_KEY=$PWD/mgm.key

# A P-256 key in 9A (algorithm 11; 07 for RSA 2048, which takes minutes)
piv-tool -r 0 -A M:9B:03 -G 9A:11 -o 9a-pub.pem

# OpenSC shows a key only together with its certificate. Any certificate
# over the public key will do, here one signed by a throw-away key:
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
openssl x509 -new -subj "/CN=badge 9A" -force_pubkey 9a-pub.pem \
	-key ca.key -days 3650 -out 9a-cert.pem
piv-tool -r 0 -A M:9B:03 -C 9A -i 9a-cert.pem

# Through PKCS#11 (the path of the module depends on the distribution)
M=/usr/lib/opensc-pkcs11.so
pkcs11-tool --module $M -L
pkcs11-tool --module $M -O
echo hello > data.txt
pkcs11-tool --module $M --login --pin 123456 --sign --id 01 \
	-m ECDSA-SHA256 --signature-format openssl -i data.txt -o data.sig
# ... confirm "SIGN 9A?" with KEY1 ...
openssl dgst -sha256 -verify 9a-pub.pem -signature data.sig data.txt

# PIN: change, block (three wrong PINs), unblock with the PUK
pkcs11-tool --module $M --login --pin 123456 --change-pin --new-pin 654321
pkcs11-tool --module $M --login --login-type so --so-pin 12345678 \
	--init-pin --new-pin 123456

# ssh
ssh-keygen -D $M                # the public key for authorized_keys
ssh -I $M user@host             # asks for the PIN, then for KEY1
```

Things to try with the result: decline with KEY2 and let the question
time out (both must fail cleanly), a key in 9C (the PIN is asked for
every signature), an RSA key (`-G 9C:07`, signature with `-m
SHA256-RSA-PKCS`), a certificate of 1.5K or more.

The management key, the retries and the reset have no command in OpenSC.
With the management tools (not tried):

```sh
yubico-piv-tool -r MagicKey -a status
yubico-piv-tool -r MagicKey -a set-mgm-key
ykman --reader MagicKey piv info
```

## 12. Known limits and what is not verified

In the order of how likely it is to need work:

1. **The time of RSA on the chip and the time extensions** (section 10).
   If a private key operation takes more than the 22.9 s asked for, or
   one exponentiation of the key generation more than about 10 s, the
   host gives up; sooner if it does not honour the multiplier of the
   request or the waiting time of the ATR. Not measured.
2. **Interoperability.** No middleware has been run against the applet.
   The commands of the standard follow the text of SP 800-73-4 and what
   OpenSC is known to send; the extensions follow the tools from memory.
   Likely spots: the select response and the discovery object as OpenSC
   parses them, the version answered to INS FD and what the tools then
   expect, status words in the error cases.
3. **Object size.** 2039 bytes per object is less than some certificates
   need (section 6).
4. **A power cut while an object is replaced** can leave it absent
   (section 6). Keys, PINs and the configuration are single records and
   are replaced atomically.
5. **Resetting the applet** (INS FB) is not atomic as a whole: keys and
   objects are removed first, the configuration last. After a power cut
   before the configuration is gone, PIN and PUK are still blocked and
   the reset has to be sent again; after it, the next SELECT makes the
   defaults.
6. PIN characters are not restricted to digits; the PUK is compared as 8
   raw bytes.
7. The management key has no retry counter (as in the tools' model): it
   has to be a random key to be worth anything.
8. The touch question does not show what is being signed; the badge
   cannot know.
9. Stack figures come from the compiler, not from a high-water mark on
   the chip.
