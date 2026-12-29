# FIDO U2F (CTAP1)

The U2F feature, `src/apps/u2f`: the raw messages of FIDO U2F v1.2 behind
`u2f_handle_apdu()`, the hook of the CTAPHID transport for `MSG`. It makes
the badge a second factor for sites and programs that speak U2F, and for
OpenSSH keys of the type `ecdsa-sk`.

Nothing described here has run on a badge yet. The last section lists
what is most likely to be wrong.

Contents:

1. [What is implemented](#1-what-is-implemented)
2. [What is not](#2-what-is-not)
3. [Asking the user: polling, not blocking](#3-asking-the-user-polling-not-blocking)
4. [Attestation and privacy](#4-attestation-and-privacy)
5. [Build options](#5-build-options)
6. [Cost](#6-cost)
7. [Tests](#7-tests)
8. [Trying it on a badge](#8-trying-it-on-a-badge)
9. [Known limits](#9-known-limits)
10. [Not verified on hardware](#10-not-verified-on-hardware)

## 1. What is implemented

| Command | INS | Does |
|---------|-----|------|
| REGISTER | 0x01 | asks the user, makes a credential for the application, answers with its public key, its key handle, the attestation certificate and the attestation signature |
| AUTHENTICATE | 0x02 | checks the key handle; depending on P1 asks the user; signs with the next counter value |
| VERSION | 0x03 | answers `U2F_V2` |

AUTHENTICATE by its control byte (P1):

| P1 | Name | Behaviour |
|----|------|-----------|
| 0x07 | check-only | Never asks and never signs. `6985` if the handle belongs to this badge and this application, `6A80` if not. |
| 0x03 | enforce-user-presence-and-sign | Asks "LOGIN?". Signs with the flags byte 0x01. `6985` while the user has not said yes. |
| 0x08 | dont-enforce-user-presence-and-sign | Signs without asking, flags byte 0x00. |
| other | | `6A86` |

The handle is checked before anything else happens, so a handle of another
token or another site is answered with `6A80` at once and never puts a
question on the display. A counter value is only taken when a signature
is going to be made.

Status words:

| SW | When |
|----|------|
| `9000` | done |
| `6985` | the user has not confirmed (yet), or declined; for check-only: the handle is ours |
| `6A80` | the key handle is not one of this badge for this application (wrong length, changed, other badge, other site) |
| `6A86` | AUTHENTICATE with an unknown control byte |
| `6700` | the APDU is not well formed, or its data has the wrong length: REGISTER needs 64 bytes, AUTHENTICATE 65 plus the handle length it states, VERSION none |
| `6D00` | unknown instruction |
| `6E00` | class byte other than 0x00 |
| `6F00` | the store or the crypto failed (no counter value, key not made), or the response buffer is too small |

The checks come in this order: form of the APDU (`6700`), class, then
instruction; within a command P1, then the length of the data, then the
handle, then the user.

**APDU encodings.** All forms of ISO 7816-4 are taken, as hosts differ:
extended length (`00 INS P1 P2 00 LcH LcL data [LeH LeL]`, what browsers
and libfido2 send), short (`00 INS P1 P2 Lc data [Le]`), and without data
the four, five and seven byte forms. Le is checked for its form and
otherwise ignored: the whole response is always returned, as there is no
GET RESPONSE over HID. P1 and P2 of REGISTER and VERSION are ignored
(browsers set P1 of REGISTER to 0x03 or 0x83).

**Credentials** come from `core/fidokey`: nothing is stored per
credential, the 65-byte key handle carries a nonce and a MAC that binds it
to this badge and to the application parameter (see `docs/core.md`,
section 5). The number of registrations is unlimited. FIDO2 uses the same
keys, so a credential registered over U2F is the same credential there.

**Counter.** `counter_next()`, one counter for all credentials and shared
with FIDO2. It grows by one per signature and jumps by up to 32 after a
reset of the badge.

**Messages:**

```
REGISTER request    challenge (32) | application (32)
REGISTER response   05 | public key (65) | 41 | key handle (65) |
                    certificate (DER) | signature (DER, 70 to 72 bytes)
  signature over    00 | application | challenge | key handle | public key

AUTHENTICATE req.   challenge (32) | application (32) | L | key handle (L)
AUTHENTICATE resp.  flags (1) | counter (4, big-endian) | signature (DER)
  signature over    application | flags | counter | challenge
```

A registration response is 551 bytes at most with the shared certificate
(345 bytes) and the status word, well inside the 1200 bytes of the
transport.

## 2. What is not

- U2F over NFC or Bluetooth; only USB HID.
- Vendor commands (INS 0x40 to 0xBF): `6D00`.
- A real attestation: see section 4.
- Individual attestation (bit 0x80 of P1 in REGISTER) is ignored.
- A way to list or remove single credentials. There is nothing to list;
  the factory reset of the menu (or `fidokey_reset()`) makes all of them
  invalid at once.
- A PIN or any other protection of the credentials besides the button.

## 3. Asking the user: polling, not blocking

U2F has no way to say "wait, the user is thinking". A token answers
`6985` at once and the host sends the same request again, a few times a
second, until it gets a signature or gives up. The alternative for this
firmware would be to keep the request open in `ui_confirm()` until the
button and send CTAPHID `KEEPALIVE` messages meanwhile, as CTAP2 does.

What the hosts do, read from their sources:

| Host | Polls on `6985` | A request that stays open |
|------|-----------------|---------------------------|
| Chromium (`device/fido/hid/fido_hid_device.cc`) | yes | Gives up a transaction after 3 s. `KEEPALIVE` restarts that timer only if the device announced CTAP2; from a U2F-only device it is an unknown command and the device is dropped. The comment there: "U2F devices are not expected to block on requests". CANCEL is only sent to CTAP2 devices. |
| libfido2, used by OpenSSH (`src/u2f.c`, `src/io.c`) | yes, 100 ms | Skips `KEEPALIVE` whatever the command; waits as long as its caller allows. |
| Firefox (authenticator-rs, `src/transport/hid.rs`) | yes | Skips `KEEPALIVE` also while waiting for a `MSG`. |
| older U2F-only libraries | yes | unknown; `KEEPALIVE` did not exist in U2F HID |

So: polling works with every host, because every U2F token works that
way. Holding the request open with `KEEPALIVE` works with libfido2 and
Firefox, and with Chromium only when the device also offers CTAP2; without
`KEEPALIVE` nothing may take longer than 3 s.

The catch is on the badge's side. `ui_confirm()` is the only way for a
feature to read a button, and it blocks. The classic behaviour therefore
cannot be had exactly ("show the question, return, look at the button on
the next poll"); what can be had is a question that lasts one short slice
per poll.

**What the feature does.** It is the classic behaviour, stretched as far
as each host allows:

- **Device without CTAP2** (no FIDO2 feature linked, `CTAPHID_CAP_CBOR`
  not announced): every request that needs the user shows the question for
  at most `U2F_UP_SLICE_MS` (1.5 s) and sends nothing meanwhile. Button in
  time: the request is carried out. Otherwise `6985`, and the next poll
  shows the question again. 1.5 s leaves half of Chromium's 3 s for the
  signature. The price: between two polls the display shows the idle
  screen (with the hourglass) for the 100 ms or more the host takes, and a
  press that starts in that gap or in the last 120 ms of a slice (the
  debouncing) is lost and has to be repeated; by these numbers that is
  about one press in six. The text is `REG?` instead of `REGISTER?`, because a text that
  scrolls would start over with every slice.
- **Device with CTAP2**: a host that was told the device speaks CTAP2
  knows `KEEPALIVE`. The question (`REGISTER?`, `LOGIN?`) stays for
  `U2F_UP_BLOCK_MS` (10 s) with `ctaphid_keepalive_upneeded` as idle
  callback, so other channels are told "busy" and a CANCEL of the host
  ends the question at once. After 10 s without a button the answer is
  still `6985`, and a host that still wants the signature polls and gets
  the question again. This is the mode of the complete firmware.
  `U2F_KEEPALIVE=0` switches it off, should a host turn up that minds.

In both modes the answer to the host is the same three status words; the
modes differ only in how long a request may stay open.

**Declining.** U2F has no status for "the user said no" either: `6985`
makes the host ask again, and the question would be back a moment after
KEY2 was pressed. So the feature remembers the request the user declined
(8 bytes of the SHA-256 of its data) and answers repetitions of it with
`6985` without asking, for as long as they keep coming less than
`U2F_DECLINE_HOLD_MS` (3 s) apart. Another request, or the same one after
a pause, is asked about again. The host gives up by its own timeout, or
when the user cancels there.

**Cancel.** A cancelled request is answered with `6985` (there is nothing
else), and `ctaphid_cancelled()` is honoured: no signature after a cancel
even if a button came in the same moment. Without `KEEPALIVE` the
transport does not read reports while the hook runs, so a CANCEL is only
seen after the slice, where it has nothing left to cancel.

**Check-only never asks**, and neither does anything that fails before
the user's turn: malformed requests, foreign handles.

## 4. Attestation and privacy

A U2F registration carries an attestation certificate and a signature made
with its key. On a commercial token the key is shared by a production
batch of at least 100000 devices: the site learns the model, not the
device.

`core/fidokey` offers an attestation key that the badge makes for itself,
with a self-signed certificate. That proves nothing (anyone can make
such a certificate), and it has a price: the certificate is unique to the
badge and is shown to **every site at every registration**. Two sites, or
two accounts at one site, can tell that the same badge was registered,
which is exactly what the per-site keys of U2F are meant to prevent.

The build option `U2F_SHARED_ATTESTATION` (default 1) uses a fixed key
and certificate instead, compiled into the firmware:

- `src/apps/u2f/u2f_attest.c`: the private key and the certificate
  (`CN=MagicKey U2F shared attestation`, self-signed, P-256, serial 1,
  valid 2025 to 9999, 345 bytes).
- `tools/u2f/shared_attestation_key.pem`, `shared_attestation_cert.pem`:
  the same as PEM; `tools/u2f/gen_attestation.sh` writes the C file from
  them (`gen_attestation.sh new` makes a new pair).

**This private key is public.** It is in the repository on purpose. It
attests nothing: whoever has the source can sign with it. What it gives
is that all badges with this firmware show the same certificate, like a
batch.

| | `U2F_SHARED_ATTESTATION=1` (default) | `=0` |
|---|---|---|
| Sites can link registrations of one badge | no | yes, by the certificate |
| What the attestation proves | nothing | nothing |
| A site sees | "some MagicKey firmware", or anything pretending to be one | "this very badge" |
| A site that wants to refuse this firmware | can, by the one certificate | cannot tell it from any other self-signed token |
| Flash | 379 bytes for key and certificate | about 650 bytes more code (`make_cert()` and the store records) |
| Store | nothing | records 0x0004 and 0x0005 of the core |

The default is the shared key: for a hobby token an attestation has no
value either way, and of the two worthless ones the shared one does not
track its owner. The one thing lost is that a site could pin "this exact
badge" by its certificate, which no site does; the credential key does
that job. Sites that accept only tokens from the FIDO metadata service
refuse the badge with either setting.

If the FIDO2 feature offers "packed" attestation with the badge's own key
from `core/fidokey`, the same question comes up there, and a badge that
shows the shared certificate over U2F and its own over FIDO2 is linkable
again through the latter. Self attestation or "none" avoids it.

## 5. Build options

All have defaults in `src/apps/u2f/u2f.h`. The Makefile has no variable
for extra defines; `OPT` carries them and makes the sources rebuild:

```sh
make OPT="-Os -DU2F_SHARED_ATTESTATION=0"
make test HOSTCC="cc -DU2F_SHARED_ATTESTATION=0 -DU2F_KEEPALIVE=0" BUILD_DIR=build-alt
```

| Option | Default | |
|--------|---------|-|
| `U2F_SHARED_ATTESTATION` | 1 | section 4 |
| `U2F_KEEPALIVE` | 1 | 0: the 1.5 s slices also on a device with CTAP2 |
| `U2F_UP_SLICE_MS` | 1500 | longest wait per request without `KEEPALIVE`; keep it well under 3000 |
| `U2F_UP_BLOCK_MS` | 10000 | longest wait per request with `KEEPALIVE` |
| `U2F_DECLINE_HOLD_MS` | 3000 | how long a declined request stays refused between two polls |

## 6. Cost

- **Store:** no records of its own (`STORE_OWNER_U2F` is unused). Through
  the core: the master secret (0x0003), the counter (0x0001), and with
  `U2F_SHARED_ATTESTATION=0` the attestation key and certificate.
- **Static RAM:** 16 bytes (the declined request). No `.data`.
- **Stack:** the hook and what it calls directly take about 420 bytes;
  responses are built in the buffer of the transport. Below that, a
  signature takes about 2.3K (`br_ecdsa_i31_sign_asn1` 160,
  `br_ecdsa_i31_sign_raw` 1072, `p256_mulgen` 624 and the field
  arithmetic), and `wipe_stack()` of the core always clears 4096 bytes.
  Worst case from the entry of the hook: about 4.5K, and 4.9K for the
  first registration with `U2F_SHARED_ATTESTATION=0` (making the
  certificate). Frame sizes are from `-fstack-usage` of the cross
  compiler; the sum is an estimate.
- **Flash:** the feature itself is 1.3K of code and 379 bytes of key and
  certificate. Linking it pulls in `fidokey`, the counter and the P-256,
  SHA-256, HMAC and DRBG code of BearSSL for the first time: the image
  grows from 29652 to 45572 bytes. FIDO2 needs the same code.
- **Time:** not measured. A login is one P-256 signature, a registration
  two scalar multiplications (public key, attestation signature).

## 7. Tests

`tests/host/test_u2f.c`, run by `make test`. They call the hook with
exact request bytes, and go through the CTAPHID transport as a host for
the timing behaviour. Signatures are verified with BearSSL: the
attestation signature against the public key found in the returned
certificate (whose own signature is checked too), the login signature
against the public key of the registration.

Covered: all encodings; every status word; the registration response byte
by byte; counter increasing, across a reset and across credentials;
handles of another application, another badge, changed and of other
lengths; check-only and dont-enforce without a question; timeout, decline
(with the repetitions, the pause, the wrap of the clock), cancel; no
`KEEPALIVE` without CTAP2 and `KEEPALIVE` with it; store failures; small
response buffers with guard bytes.

The tests were run against about fifty deliberately wrong versions of the
implementation (hash inputs, flags, order of the checks, lengths, the
decline logic, the keep-alive condition); all are caught but two that
change nothing observable.

## 8. Trying it on a badge

Linux, with libfido2 (`fido2-tools`) and OpenSSH 8.2 or later. The device
node must be accessible: recent versions of systemd grant it to the
logged-in user for any HID device with the FIDO usage page; otherwise add
a udev rule for `1209:0001` with `TAG+="uaccess"`.

```sh
# Is it there? Look for the line with vendor=0x1209, product=0x0001
fido2-token -L
# Capabilities; a build without FIDO2 reports a U2F-only device
fido2-token -I /dev/hidrawN
```

Register and log in with the libfido2 tools, forcing U2F with `-u` (the
display asks `REG?` or `REGISTER?`, then `LOGIN?`; press KEY1):

```sh
echo credential challenge | openssl sha256 -binary | base64 > cred_param
echo example.org >> cred_param
echo user >> cred_param
dd if=/dev/urandom bs=1 count=32 2>/dev/null | base64 >> cred_param
fido2-cred -M -u -i cred_param /dev/hidrawN | fido2-cred -V -o cred

echo assertion challenge | openssl sha256 -binary | base64 > assert_param
echo example.org >> assert_param
head -1 cred >> assert_param
tail -n +2 cred > pubkey
fido2-assert -G -u -i assert_param /dev/hidrawN | fido2-assert -V pubkey es256
```

`fido2-cred -V` checking the attestation and `fido2-assert -V` checking
the signature are the proof that both responses are right. Things to try
around it: press KEY2 (the tool keeps waiting, the display stays quiet),
press nothing (the question comes back until the tool gives up), run the
assertion with `example.com` in place of `example.org` (the tool must
report that the credential is not on the device; it then asks for a touch
with a dummy registration, see section 9).

OpenSSH:

```sh
ssh-keygen -t ecdsa-sk -f ~/.ssh/id_badge      # REGISTER
ssh-copy-id -i ~/.ssh/id_badge.pub host
ssh -i ~/.ssh/id_badge host                    # AUTHENTICATE, press KEY1
# without a server:
echo test > msg
ssh-keygen -Y sign -f ~/.ssh/id_badge -n file msg
```

`ed25519-sk` needs FIDO2 and does not work over U2F.

Browsers: <https://demo.yubico.com/webauthn-technical/registration> or
<https://webauthn.io> (both register and then log in; a U2F-only device is
used through the browser's CTAP1 path). Try Chromium and Firefox both:
they are the two hosts whose polling was studied in section 3. The
attestation certificate that the demo page shows must be
`CN=MagicKey U2F shared attestation`.

The counter: log in twice and compare (`fido2-assert -G -d` prints the
exchange; the four bytes after the flags byte must grow).

## 9. Known limits

- **Dummy registrations.** When no key handle of a login belongs to the
  badge, hosts send a made-up REGISTER (libfido2: challenge and
  application all 0xFF; Chromium: fixed bogus values) just to see a
  touch, and then tell the user that this is the wrong key. The badge
  cannot tell that from a real registration and asks `REGISTER?`. Saying
  yes is harmless; the credential made is thrown away by the host.
- **Lost presses** in the mode without `KEEPALIVE`, see section 3.
- **dont-enforce signs without the button**, as the specification says.
  Software on the host can therefore get signatures (with the user
  presence flag clear, which a site should refuse) for any key handle it
  knows, and move the counter. Check-only likewise tells any software
  whether a handle belongs to the badge.
- **No pause between attempts.** Nothing limits how often the host may
  ask; every enforce request with a valid handle puts a question on the
  display.
- **One counter for everything**: sites see the total number of
  signatures made in between, not only their own.
- **`6985` after a timeout of the question and `6985` after a decline
  look the same** to the host.
- The key handle format and its limits are those of `core/fidokey`; the
  keys are only as safe as the flash of the chip (README).

## 10. Not verified on hardware

Nothing here has run on a badge. In the order of how likely it is to need
work:

1. **The slices on the display.** How the question looks when it is shown
   for 1.5 s again and again with the hourglass in between, and how many
   presses are really lost. If it is unpleasant, the cure is in the UI,
   not a longer slice: a question that a feature can start, leave on the
   display and ask about on the next poll without blocking, which
   `core/ui.h` does not offer.
2. **Time of the crypto.** If a signature takes more than about 1.5 s on
   the chip, Chromium's 3 s are exceeded in the mode without
   `KEEPALIVE`; lower `U2F_UP_SLICE_MS` then. In the mode with
   `KEEPALIVE` nothing is sent while the signature is computed either.
3. **Hosts not studied:** Windows (webauthn.dll), macOS, Safari, Android.
   Whether they accept `KEEPALIVE` in answer to `MSG` from a CTAP2 device
   is not known; `U2F_KEEPALIVE=0` is the fallback.
4. **Stack:** the estimate of section 6.
5. The exact commands of section 8 were written from the manual pages, not
   run against a badge.
