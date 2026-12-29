# OpenPGP card

The applet in `src/apps/openpgp` makes the badge an OpenPGP card as
GnuPG uses one: three key slots (signature, decryption, authentication),
PINs, on-card key generation, key import, and a confirmation on the badge
for every use of a key.

It follows version 3.4 of the "Functional Specification of the OpenPGP
application on ISO Smart Card Operating Systems". It was written from the
specification and from the command sequences of GnuPG and is tested on
the host only. **It has never talked to GnuPG and has never run on a
badge.** Section [Not verified](#not-verified) lists what is most likely
to need work.

> **The keys are not protected by hardware.** The CH582M has no secure
> element. Private keys lie in ordinary flash, unencrypted, and the PINs
> are checked by firmware that anyone holding the badge can replace or
> bypass by reading the flash. PINs and touch confirmation protect
> against software on the host, not against someone who has the badge.
> Use it for learning and for keys of low value.

Contents:

1. [What is implemented](#what-is-implemented)
2. [Algorithms](#algorithms)
3. [PINs](#pins)
4. [Touch policy](#touch-policy)
5. [Data objects](#data-objects)
6. [Factory reset](#factory-reset)
7. [Storage](#storage)
8. [RAM and stack](#ram-and-stack)
9. [Time](#time)
10. [Trying it with GnuPG](#trying-it-with-gnupg)
11. [What is not implemented, and limits](#what-is-not-implemented-and-limits)
12. [Tests and tools](#tests-and-tools)
13. [Not verified](#not-verified)
14. [Notes for the platform](#notes-for-the-platform)

## What is implemented

The applet is selected by `D2 76 00 01 24 01` or any longer form of its
AID.

| Command | INS | Notes |
|---------|-----|-------|
| SELECT | A4 | by name; no response data. 6285 while the card is terminated |
| GET DATA | CA | see [Data objects](#data-objects) |
| PUT DATA | DA | with PW3; the private use objects 0101 and 0103 with PW1 (82) |
| PUT DATA (odd) | DB | key import: `3FFF` with an extended header list (4D) |
| SELECT DATA | A5 | chooses one of the three cardholder certificates (7F21) |
| VERIFY | 20 | P2 81, 82, 83; without data: status (9000 or 63Cx); P1 FF: forget the verification |
| CHANGE REFERENCE DATA | 24 | P2 81 and 83: old PIN and new PIN in a row |
| RESET RETRY COUNTER | 2C | P1 00: resetting code and new PW1; P1 02: new PW1, after PW3 |
| GENERATE ASYMMETRIC KEY PAIR | 47 | P1 80: make a key (PW3); P1 81: read the public key |
| PSO: COMPUTE DIGITAL SIGNATURE | 2A 9E 9A | PW1 (81) |
| PSO: DECIPHER | 2A 80 86 | PW1 (82) |
| INTERNAL AUTHENTICATE | 88 | PW1 (82) |
| GET CHALLENGE | 84 | up to 1024 bytes from `rng_bytes()` |
| TERMINATE DF | E6 | with PW3 verified, or with PW3 blocked |
| ACTIVATE FILE | 44 | on a terminated card: back to the state of delivery |

Command chaining, extended length and GET RESPONSE are done by the CCID
dispatcher (`docs/transport.md`), so every command above works with
short, chained and extended APDUs. The largest command data field and the
largest response are 2048 bytes; the applet reports that in the extended
length information (7F66).

**AID.** `D2 76 00 01 24 01 03 04 FF 00 ss ss ss ss 00 00`: version 3.4,
manufacturer `FF00`, serial number `ss`. The specification leaves the
manufacturer ids `FF00` to `FFFE` to cards that give themselves a random
serial number (GnuPG shows them as "unmanaged S/N range"); `0000` and
`FFFF` are test cards and all other values are assigned by the FSFE. The
serial number is four random bytes, made at first use and kept in the
configuration record. It survives the factory reset of the applet, not
the reset of the whole badge (menu, RESET).

**Results of the key operations**

- Signature and authentication with RSA: the input (a DigestInfo, at
  most 102 bytes, 40% of the modulus) is padded as PKCS#1 v1.5 block type
  1 and signed. The signature is checked with the public key before it
  is returned; if the check fails the answer is 6F00 and nothing leaves
  the card (a wrong signature made with CRT gives away the key).
- Signature and authentication with ECDSA: the input is the hash (20,
  28, 32, 48 or 64 bytes), the result `r | s`, 64 bytes. The nonce is
  that of RFC 6979, so signing does not depend on the random number
  generator.
- Decipher with RSA: the input is `00` and the cryptogram (257 bytes).
  The PKCS#1 v1.5 padding (block type 2, at least 8 bytes) is removed in
  a way that looks at every byte whatever the content; any error is
  answered with 6A80 without saying which.
- Decipher with ECDH: the input is `A6 { 7F49 { 86 public key } }`. For
  P-256 the public key is `04 | X | Y` and the result is the X coordinate
  of the shared point, 32 bytes. For X25519 the public key and the
  result are the 32 bytes of RFC 7748. A point that is not on the curve,
  or a result of all zeros, is refused with 6A80.

## Algorithms

| Algorithm | Signature | Decryption | Authentication | Attributes (C1, C2, C3) |
|-----------|-----------|------------|----------------|-------------------------|
| RSA 2048 | yes | yes | yes | `01 08 00 00 20 02` |
| NIST P-256 | ECDSA | ECDH | ECDSA | `13` (`12` for decryption) `2A 86 48 CE 3D 03 01 07` |
| Curve25519 (X25519) | no | ECDH | no | `12 2B 06 01 04 01 97 55 01 05 01` |
| RSA 3072, RSA 4096 | no | no | no | refused with 6A80 |
| Ed25519, other curves | no | no | no | refused with 6A80 |

Every slot starts as RSA 2048 without a key. The attributes are changed
with PUT DATA (GnuPG: `key-attr` in `gpg --card-edit`); a change to
another algorithm removes the key of the slot, its fingerprint and its
date. The data object FA lists the seven combinations above.

All of it is BearSSL: `br_rsa_i31_*`, `br_ec_p256_m31`,
`br_ec_c25519_m31`, `br_ecdsa_i31_sign_raw`.

**RSA key import needs the CRT values.** The attributes say import
format 2: the key comes as e, p, q, 1/q mod p, d mod (p-1), d mod (q-1)
(tags 91 to 96; 97, the modulus, is accepted and ignored). BearSSL has no
function to compute these values from p and q, and writing one here would
be home-made cryptography. GnuPG reads the format from the attributes and
sends the values. A key in the "standard" format (e, p, q only) is refused
with 6A80. When GnuPG switches a slot back to RSA it asks for format 0;
that is accepted, and the attributes read back say 2. The modulus is
computed on the card.

**Why no RSA 3072 or 4096.** They would fit: BearSSL sizes its
temporaries for 4096 bits anyway. But one private key operation cannot be
interrupted, and the host waits at most 2.9 s (the block waiting time of
the ATR) between two signs of life. RSA 2048 is estimated at 1.4 to 2.5 s
on this chip (see [Time](#time)); 3072 bits take about 3.4 times as long
and 4096 bits about 8 times. Generating such keys on the badge would take
tens of minutes.

**Why no Ed25519.** BearSSL does not have it. X25519 is offered for the
decryption slot because a key with an RSA or P-256 primary key and a
Curve25519 encryption subkey is ordinary OpenPGP, and GnuPG sets the
algorithm of each slot separately.

## PINs

| | Default | Length | Tries | Use |
|---|---------|--------|-------|-----|
| PW1 (user) | `123456` | 6 to 64 | 3 | signing (VERIFY 81); decryption and authentication (VERIFY 82) |
| PW3 (admin) | `12345678` | 8 to 64 | 3 | PUT DATA, key generation and import, unblocking PW1 |
| Resetting code | none | 8 to 64 | 3 | unblocking PW1 without PW3; set with PUT DATA D3 |

- The PINs are objects of `core/pin` (records 0x10 to 0x12): salted
  hashes with a counter that is written before the comparison, compared
  in constant time.
- A wrong PIN is answered with 6982, a blocked one with 6983, a PIN that
  is too short or too long with 6A80 (no try used).
- The two modes of PW1 are verified separately. By default PW1 (81) is
  good for one signature and has to be given again for the next
  ("forced signature PIN"); PUT DATA C4 with `01` changes that. The
  mode 82 stays until the applet is deselected or the card reset.
- Verified states are kept in RAM and forgotten when the applet is
  selected again, another applet is selected, or the card is powered off.
- A blocked PW3 cannot be recovered; only the factory reset helps.

CHANGE REFERENCE DATA and RESET RETRY COUNTER carry two PINs in a row
without a separator, and `core/pin` stores no length. The applet keeps
the lengths in its configuration record to know where to cut. The PIN
and the length are two records, so a power loss between the two writes
can leave a stale length; the next successful VERIFY of that PIN puts it
right. This was preferred over a PIN record of the applet's own: the
counting and comparing of `core/pin` are the part worth sharing.

## Touch policy

Every signature, decryption and authentication is confirmed on the
badge: the display asks `SIGN?`, `DECRYPT?` or `AUTH?`, KEY1 allows it,
KEY2 refuses it, and after 30 s without a button it is refused too.
Refused means status 6985. While the badge waits, the host is kept
waiting with time extensions.

This is the user interaction flag of the specification (D6, D7, D8, one
per slot): `00` off, `01` on, `02` on for good. **The default is on for
all three slots**: without it, any program on the host that has seen the
PIN could use the keys unnoticed for as long as the badge is plugged in.
It can be changed with PW3 (GnuPG: `uif 1 off` in `gpg --card-edit`,
slots 1 to 3). A slot set to `02` stays that way until the factory
reset.

The question is asked after the PIN, the presence of the key and the
shape of the input have been checked, so a request that would fail anyway
does not ask. A signature is counted only when it was allowed. Key
generation, import and reading public keys do not ask.

## Data objects

| Tag | Content | Read | Write |
|-----|---------|------|-------|
| 4F | AID | always | no |
| 5E | login data, up to 255 bytes | always | PW3 |
| 5F50 | URL of the public key, up to 255 bytes | always | PW3 |
| 5F52 | historical bytes `00 31 C1 73 C0 01 C0 05 90 00` | always | no |
| 65 | cardholder: 5B name (39), 5F2D language (8), 5F35 sex (1) | always | PW3, each on its own |
| 6E | application data: 4F, 5F52, 7F66, 7F74, 73 | always | no |
| 73 | C0, C1, C2, C3, C4, C5, C6, CD, DE, D6, D7, D8 | always | no |
| 7A | security support template: 93 signature counter (3 bytes) | always | no |
| C0 | extended capabilities `7C 00 04 00 08 00 00 FF 00 00` | always | no |
| C1, C2, C3 | algorithm attributes | always | PW3 |
| C4 | PW status: mode of PW1, maximum lengths (64), tries left | always | PW3, first byte only |
| C5, C6, CD | fingerprints, CA fingerprints, generation dates | always | PW3, as C7 to C9, CA to CC, CE to D0 |
| D3 | resetting code | no | PW3; empty removes it |
| D6, D7, D8 | touch policy, `xx 20` | always | PW3 |
| DE | key information: for each slot 0 none, 1 generated, 2 imported | always | no |
| FA | algorithm information | always | no |
| 0101 to 0104 | private use, up to 255 bytes each | 0103: PW1 (82), 0104: PW3 | 0101, 0103: PW1 (82); 0102, 0104: PW3 |
| 7F21 | cardholder certificate, up to 2048 bytes, three of them | always | PW3 |
| 7F66 | extended length information: 2057 and 2050 | always | no |
| 7F74 | general feature management `81 01 20` (button) | always | no |
| 3FFF / 4D | private key import | no | PW3 |

GET DATA returns constructed objects (65, 6E, 73, 7A, FA, 7F66, 7F74)
with their tag and length, simple ones as the value alone, and the
certificate as it was stored. An object that does not exist is 6A88; one
that exists but is empty has length 0.

The historical bytes repeat what the ATR of the transport says (selection
by full and partial name; command chaining, extended Lc and Le), with
category indicator 00 and the life cycle status 05 (operational,
TERMINATE DF and ACTIVATE FILE supported) in front of 90 00.

The extended capabilities say: GET CHALLENGE, key import, PW status
changeable, private use objects, algorithm attributes changeable; no
secure messaging, no AES, no KDF, no MANAGE SECURITY ENVIRONMENT.

A certificate is kept in two records of up to 1024 bytes, because a
record of 2048 bytes would take a flash block of the store for itself.
It is written so that a power loss leaves no mix of two certificates:
the first part is removed first and written last, and without it the
certificate reads as empty.

## Factory reset

As GnuPG does it (`factory-reset` in `gpg --card-edit`): PW1 and PW3 are
blocked with wrong PINs, TERMINATE DF is sent, then ACTIVATE FILE.

- TERMINATE DF is accepted with PW3 verified or with PW3 blocked. From
  then on every command, SELECT included, is answered with 6285. The
  state is kept in the store and survives a power cycle.
- ACTIVATE FILE on a terminated card removes every record of the applet
  (keys, certificates, PINs, all data objects, the signature counter),
  sets the default PINs and the default touch policy, and keeps the
  serial number. Removed records are overwritten in flash by the store.
  If the power fails on the way the card is still terminated and the
  reset is done again.
- ACTIVATE FILE on a card in use does nothing and answers 9000.

The RESET item of the menu of the badge wipes the whole store; after it
the applet starts as new, with a new serial number.

## Storage

Records of owner `STORE_OWNER_OPENPGP` (0x05):

| Id | Bytes | Content |
|----|-------|---------|
| 0x01 | 19 | configuration: version, serial number, terminated, PIN lengths, mode of PW1, touch policy, algorithms, key information |
| 0x02 | 3 | signature counter; written once per signature |
| 0x03 | 132 | fingerprints, CA fingerprints, generation dates |
| 0x04 to 0x08 | up to 255 | name, language, sex, URL, login data |
| 0x09 to 0x0c | up to 255 | private use objects |
| 0x10 to 0x12 | 50 | PW1, resetting code, PW3 |
| 0x18 to 0x1a | 901 or 98 or 65 | key of slot 1, 2, 3: RSA 2048, P-256, X25519 |
| 0x20 to 0x25 | up to 1024 | certificates 1 to 3, two records each |

At most 24 records. Three RSA keys and three full certificates take about
9K of the 93K of the store.

An RSA key record holds e, n, p, q, dp, dq and 1/q mod p; an EC record
the private key and the public key. Nothing is encrypted (see the
warning at the top).

## RAM and stack

Static RAM: **8 bytes** (which PINs are verified, the chosen certificate,
the time of the last time extension). Everything else is on the stack or
in the response buffer of the dispatcher, which the key functions use as
scratch space (up to 1024 bytes of it) and wipe afterwards.

Stack, for the target, from the frame sizes the compiler reports
(`-fstack-usage`) and the call graph of the object files, added up by
`tools/openpgp/stackdepth.py`. The numbers are upper bounds of the paths
the script can see; calls through pointers are entered by hand in its
table, and the C library and the flash routines of the WCH library count
as 0 because they come without frame sizes.

| Operation | Bytes from `openpgp_process()` down | Deepest part |
|-----------|---------------|--------------|
| sign, authenticate | 6512 | the stack wipe after the operation (5136); the RSA operation itself: 1152 in the applet, 2544 in BearSSL |
| decipher | 6528 | the same |
| generate | 6480 | the stack wipe; RSA generation itself: 1120 + 4976 including the random number generator below BearSSL |
| import | 6464 | the stack wipe; computing the modulus: 1104 + 1184 |
| read public key | 1520 | the key record (901 bytes) |
| GET DATA | about 1000 | three levels of nested objects |
| VERIFY, CHANGE, RESET RETRY | about 2400 | HMAC in `core/pin` |
| touch | about 500 | |

Above the applet are `main()` and `ccid_task()` with 208 bytes, and an
interrupt can add 128 (USB) and 48 (display) at any time. **Worst case:
about 6.9K** of the 19.6K that are free for the stack in this build (32K
minus 13120 bytes of static data). Nothing has to be refused for lack of
stack.

The frames of BearSSL that matter: `br_rsa_i31_private` 2336,
`br_rsa_i31_public` 2240, `br_rsa_i31_keygen_inner` 2128,
`br_rsa_i31_compute_modulus` 1136, `br_ecdsa_i31_sign_raw` 1072; P-256
multiplication 1296 and X25519 880 in total.

After every operation with a private key the applet overwrites 5120
bytes of stack below itself. `wipe_stack()` of the core covers 3072,
which is less than RSA key generation with the random number generator
below it (4976) and ECDSA with SHA-512 (3168) use.

How to repeat the measurement:

```sh
make BUILD_DIR=build-su OPT="-Os -fstack-usage"
PREFIX=/path/to/riscv-none-embed- tools/openpgp/stackdepth.py build-su
```

The binary of that build is identical to the normal one.

Flash and RAM of the firmware with this applet as the only feature:

| Build | Flash | RAM (static) |
|-------|-------|--------------|
| without features | 29652 | 13088 |
| default | 70180 (+40528) | 13120 (+32) |
| `KEY_COUNT=2 LED_T_PB6=1 KEY1_ACTIVE_LOW=1 SWAP_KEYS=1` | 70196 | 13120 |

Most of the flash is BearSSL (RSA, two curves, SHA-1 to SHA-512), which
the other features share. Of the 32 bytes of RAM, 8 are the applet's and
4 the context of `crypto_rng()`, which nothing used before; the rest was
not traced.

## Time

**All of these are estimates. Nothing was measured on the chip.**

The base is one RSA 2048 private key operation. Counted from the code
the compiler produces for the chip: about 2760 Montgomery
multiplications of 34 words, 24 instructions per word step, about 85
million instructions. At 60 MHz that is 1.4 s if every instruction takes
one cycle, and more if loads, multiplications or code fetched from flash
take longer: **1.4 to 2.5 s** is assumed below. If it is much slower
than that, RSA does not work at all, see [Not verified](#not-verified).

The rest follows from ratios measured on a PC with the same BearSSL code
built for 32 bits (`tools/openpgp/bench.c`, 850 key generations):

| Operation | In private key operations | Estimate on the badge |
|-----------|---------------------------|-----------------------|
| RSA 2048 signature, decryption | 1 | 1.4 to 2.5 s, plus up to 1 s of waiting, see below |
| RSA 2048 key generation, average | 60 to 75 | 1.5 to 3 minutes |
| RSA 2048 key generation, 1 in 10 takes longer than | 115 to 145 | 3 to 6 minutes |
| RSA 2048 key generation, longest of 850 | 352 | 8 to 15 minutes |
| ECDSA P-256 signature | 0.09 | 0.1 to 0.25 s |
| ECDH P-256 | 0.11 | 0.15 to 0.3 s |
| X25519 | 0.04 | 0.05 to 0.1 s |
| P-256 or X25519 key generation | about 0.1 | well under a second |

Key generation is a search for two primes; how long it takes is luck,
and no upper limit can be given.

**Keeping the host waiting.** The transport sends a time extension at
most once a second, and the host gives up 2.9 s after the last one.

- While the badge waits for the button, `ccid_keepalive()` runs as the
  idle callback.
- During RSA key generation BearSSL asks for random numbers before every
  candidate and every primality test, about 800 times per key. The
  applet hands it a generator that calls `ccid_keepalive()` first, which
  also moves the "working" mark on the display (`ui_busy()`), under the
  text `KEYGEN`. The longest stretch without such a call is one
  primality test, about half a private key operation.
- A private key operation cannot be interrupted. So that it has the
  whole 2.9 s, the applet first waits until the next time extension may
  be sent (up to 1 s, on average half of that after a touch) and sends
  it right before the computation. This costs time on every RSA
  signature and decryption and is the price for not depending on when
  the button was pressed.

## Trying it with GnuPG

> **Use a separate GnuPG home directory for experiments.** GnuPG
> remembers every card it has seen as key stubs in the keyring of its
> home directory, and commands like `factory-reset`, `generate` and
> `keytocard` change keys for good. A throw-away `GNUPGHOME` keeps your
> real keyring, your real card and its stubs out of it. If you own a
> real security key, unplug it while you experiment: GnuPG talks to the
> first reader it finds unless told otherwise.

None of the following has been run against the badge.

```sh
export GNUPGHOME=$(mktemp -d)        # a new, empty home; note the path
chmod 700 "$GNUPGHOME"

gpg --card-status                    # should show version 3.4,
                                     # manufacturer "unmanaged S/N range",
                                     # three empty RSA 2048 slots,
                                     # UIF setting: Sign=on Decrypt=on Auth=on
```

GnuPG reaches the badge either through its own CCID driver (it needs
access rights to the USB device `1209:0001`, for example by a udev rule)
or through `pcscd`, whose driver only knows readers listed in its
`Info.plist`; the badge would have to be added there. If nothing is
found, `echo "debug-level guru" >> $GNUPGHOME/scdaemon.conf`, add
`log-file /tmp/scd.log`, run `gpgconf --kill scdaemon` and look at the
log.

Keys on the card. P-256 is quick; RSA 2048 takes minutes to generate,
see [Time](#time).

```sh
gpg --card-edit
  gpg/card> admin
  gpg/card> key-attr                 # per slot: ECC, NIST P-256
                                     # (or Curve 25519 for the encryption
                                     # slot only); admin PIN 12345678
  gpg/card> generate                 # answer "n" to the off-card backup to
                                     # make the keys on the badge; PIN 123456
  gpg/card> list
  gpg/card> quit
```

Every use of a key asks on the display; press KEY1.

```sh
echo hello | gpg --clearsign                         # SIGN?
echo hello | gpg -e -r <key id> | gpg -d             # DECRYPT?
gpg --export-ssh-key <key id>                        # public key for SSH
# with "enable-ssh-support" in $GNUPGHOME/gpg-agent.conf and
# SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket):
ssh -T git@example.org                               # AUTH?
```

Importing a key made on the host (RSA 2048 goes with its CRT values):

```sh
gpg --quick-generate-key "Test <test@example.org>" rsa2048 sign 1y
gpg --edit-key <key id>
  gpg> keytocard                     # slot 1; the key is then gone from
                                     # this (throw-away) keyring
```

PINs, touch policy, reset:

```sh
gpg --card-edit
  gpg/card> admin
  gpg/card> passwd                   # change PIN, admin PIN, resetting code
  gpg/card> forcesig                 # PIN for every signature, or not
  gpg/card> uif 1 off                # touch for signatures off (2, 3: the
                                     # other slots; "on", "permanent")
  gpg/card> factory-reset            # everything back to delivery
```

When done:

```sh
gpgconf --kill all                   # stops what GnuPG started for this home
rm -rf "$GNUPGHOME"; unset GNUPGHOME
```

## What is not implemented, and limits

- RSA 3072 and 4096, Ed25519, curves other than P-256 and Curve25519.
- RSA key import in the standard format (without CRT values).
- Secure messaging, the AES key for PSO:DECIPHER and PSO:ENCIPHER (D5),
  the KDF object (F9), MANAGE SECURITY ENVIRONMENT (using the decryption
  key for authentication and the other way round), GET NEXT DATA (the
  certificates are chosen with SELECT DATA), key attestation, PIN pad
  formats.
- An imported RSA key is not tested when it arrives: a signature would
  take seconds and the import command has no time to spare. Size and
  parity of p, q and e are checked and the modulus is computed. Wrong CRT
  values show up at the first signature (6F00, nothing returned) or as
  decryption that never works.
- PSO:DECIPHER with RSA tells a padding error from success, as every
  OpenPGP card does. That is a padding oracle for whoever may use the
  decryption key; PIN and touch are what stand in the way.
- The signature counter stops at 16777215.
- The configuration record has a version byte. A record of another
  version or length is answered with 6581 for every command; only the
  reset of the whole badge helps then. There is no migration yet because
  there is only one version.
- A response of more than 256 bytes to a short command is fetched with
  GET RESPONSE (public RSA keys, certificates).

## Tests and tools

`tests/host/test_openpgp.c`, 26 tests, run by `make test`. The test plays
the host over the CCID mock, so the applet is reached through the real
dispatcher with short, chained and extended APDUs:

- what `gpg --card-status` reads, object by object;
- VERIFY, CHANGE REFERENCE DATA, RESET RETRY COUNTER with resetting
  code and with PW3, lockout, the recovery of a stale PIN length;
- data objects there and back, access conditions, limits, the
  certificates (2048 bytes, extended and chained, three occurrences);
- algorithm attributes, accepted and refused;
- P-256: generation, ECDSA with all hash lengths checked with BearSSL
  against the public key from the card, import of the key of RFC 6979
  A.2.5 with its known signature, ECDH against BearSSL;
- X25519: the vector of RFC 7748, generation, a point of small order;
- RSA 2048: import of a key made by OpenSSL, the modulus the card
  computes, a signature compared with the one OpenSSL made, decryption,
  wrong paddings, keys that must be refused, a key with a wrong CRT
  value whose signature must not leave the card;
- RSA 2048 generation on the card (about 0.3 s on a PC; set
  `OPENPGP_TEST_SKIP_RSA_KEYGEN=1` to leave it out);
- touch: allowed, refused, timed out, switched off, permanent;
- the signature counter and the one-signature mode of PW1;
- the factory reset sequence of GnuPG, and that the private key is gone
  from the flash afterwards;
- malformed commands and templates, a BER-TLV parser test, and 4000
  random commands under the address sanitizer.

The tests were checked by breaking the applet in 47 places, one at a
time; 45 of the changes make a test fail. The other two are checks whose
removal changes nothing a test can see: a length that BearSSL checks
again, and a bound that keeps a read inside the command buffer.

`tools/openpgp/`:

| File | |
|------|-|
| `stackdepth.py` | the stack table above |
| `bench.c` | the time ratios above |
| `mktestkey.py` | makes the RSA test vectors of the test with OpenSSL |

## Not verified

In the order of how likely it is to need work on a real badge:

1. **The speed of RSA.** If a private key operation takes longer than
   the 2.9 s the host waits, every RSA signature and decryption fails
   with a timeout on the host, and nothing in this directory can fix
   that. P-256 and X25519 have a wide margin. See
   [Notes for the platform](#notes-for-the-platform) for the remedy.
2. **GnuPG itself.** The command sequences in the tests are written
   from the specification and from knowledge of GnuPG's source, not
   recorded from a real session. Points where GnuPG may expect something
   else: the form of constructed objects in GET DATA (here: with tag and
   length, as common cards do), the import format 2 for RSA (GnuPG has
   code for it, but most cards use format 0, so it is the less travelled
   path), the reading of 7F66 and 7F74, and the result of ECDH for P-256
   (here the X coordinate alone; some cards return `04 | X | Y`, GnuPG
   is written to take both).
3. **Time extensions during RSA key generation**: that the gaps between
   the requests for random numbers stay below the waiting time of the
   host, and that hosts accept minutes of time extensions.
4. **X25519 byte order at import.** The private key is taken as a
   big-endian number, which is how GnuPG stores and sends it and how
   BearSSL takes it. The test uses the vector of RFC 7748 turned around
   accordingly; a real import from GnuPG has not been seen.
5. **The reader side**: whether `pcscd` or the CCID driver of GnuPG
   accepts the device, which is a matter of the transport.
6. **Stack**: computed, not measured. The margin is a factor of almost 3.

## Notes for the platform

Found while writing the applet; nothing outside `src/apps/openpgp` was
changed.

1. **Waiting time for computations that cannot be interrupted**
   (`src/transport/ccid.c`). The ATR announces BWI 5 (2.9 s) and
   `ccid_keepalive()` always asks for one waiting time, at most once a
   second, first after one second. An RSA 2048 operation is estimated at
   half to nearly all of 2.9 s. Proposals, either or both: announce a
   larger BWI in the ATR (byte `0x55` of `ccid_atr`: `0x75` gives 11.6 s;
   the check byte changes with it), or give the applets
   `void ccid_extend(uint8_t multiplier)` that sends a time extension at
   once with `bWTXM = multiplier` (byte 8 of the message, now always 1).
   With either, `openpgp_keepalive_now()` and its wait of up to a second
   can go, and RSA 3072 becomes possible.
2. **`wipe_stack()`** (`src/core/wipe.c`) overwrites 3072 bytes. The
   paths below BearSSL that go through HMAC with SHA-384 or SHA-512, or
   through `rng_bytes()` (4976 bytes below RSA key generation), are
   deeper. The applet has a wipe of 5120 bytes of its own. Proposal:
   `void wipe_stack_bytes(size_t n)`, or raise the constant.
3. **A PIN object does not know the length of its PIN**
   (`src/core/pin.c`). Protocols that send two PINs in a row without a
   separator (OpenPGP, and PIV pads instead) need it. Proposal: keep the
   length in the record (one byte after the tries) and add
   `int pin_length(const struct pin_cfg *cfg)`; then the applet needs no
   copy of the lengths and the window described under [PINs](#pins)
   closes.
4. **BearSSL cannot derive the CRT values of an RSA key** from p, q and
   e through its public interface. If import in the standard format is
   wanted (cards announce it most often), the place for such a function
   is the core, next to the BearSSL adapter, with access to
   `third_party/bearssl/src/inner.h`.
5. **The command buffer keeps secrets** (`src/transport/ccid.c`). After
   VERIFY, CHANGE REFERENCE DATA or a key import, the PIN or the private
   key is still in the message buffer of the transport until the next
   command overwrites it. The applet gets the data as `const` and does
   not write there. Proposal: the dispatcher wipes the buffer after
   `process()` has returned.
6. `docs/ARCHITECTURE.md`, section 5, plans "at least 8K of stack" for
   BearSSL. That holds: this applet needs about 7K.
