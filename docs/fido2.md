# FIDO2 (CTAP 2.1)

The feature in `src/apps/fido2`: the CTAP2 commands that arrive as
CTAPHID_CBOR messages, through the hook `ctap2_handle_cbor()`. It follows
the CTAP 2.1 specification (FIDO Alliance, proposed standard of
2021-06-15).

Nothing described here has run on a badge yet; it has been tested on the
host only (`make test`). The last section lists what is most likely to need
work on hardware.

Contents:

1. [What is implemented](#1-what-is-implemented)
2. [What is not](#2-what-is-not)
3. [Credentials](#3-credentials)
4. [Attestation](#4-attestation)
5. [PIN and pinUvAuthToken](#5-pin-and-pinuvauthtoken)
6. [Extensions](#6-extensions)
7. [What the display shows](#7-what-the-display-shows)
8. [CBOR](#8-cbor)
9. [Store records, RAM, stack, size](#9-store-records-ram-stack-size)
10. [Tests](#10-tests)
11. [Trying it on a badge](#11-trying-it-on-a-badge)
12. [Known limits](#12-known-limits)
13. [Remarks on the shared code](#13-remarks-on-the-shared-code)

## 1. What is implemented

| Command | | |
|---------|---|---|
| authenticatorMakeCredential | 0x01 | ES256; discoverable or not; excludeList; options `rk`, `up`, `uv`; pinUvAuthParam; extensions credProtect and hmac-secret; attestationFormatsPreference |
| authenticatorGetAssertion | 0x02 | allowList or discoverable credentials; options `up`, `uv`; pinUvAuthParam; extension hmac-secret |
| authenticatorGetInfo | 0x04 | see below |
| authenticatorClientPIN | 0x06 | getPINRetries, getKeyAgreement, setPIN, changePIN, getPinToken, getPinUvAuthTokenUsingPinWithPermissions; PIN protocols 1 and 2 |
| authenticatorReset | 0x07 | within 10 s of power-up, after a confirmation |
| authenticatorGetNextAssertion | 0x08 | within 30 s of the command before |
| authenticatorCredentialManagement | 0x0A | getCredsMetadata, enumerateRPsBegin/GetNextRP, enumerateCredentialsBegin/GetNextCredential, deleteCredential, updateUserInformation |
| authenticatorSelection | 0x0B | a confirmation |

Every other command is answered with `CTAP1_ERR_INVALID_COMMAND`.

authenticatorGetInfo returns:

| Member | Value |
|--------|-------|
| versions (0x01) | `FIDO_2_0`, `FIDO_2_1`, and `U2F_V2` in front of them when the firmware contains the U2F feature (seen from `CTAPHID_CAP_NMSG` being clear) |
| extensions (0x02) | `credProtect`, `hmac-secret` |
| aaguid (0x03) | `585d2d03-18ea-0e90-f161-9e61428214cd` |
| options (0x04) | `rk` true, `up` true, `credMgmt` true, `clientPin` true once a PIN is set and false before, `pinUvAuthToken` true, `makeCredUvNotRqd` true |
| maxMsgSize (0x05) | 1200, the buffer of the transport |
| pinUvAuthProtocols (0x06) | 2, 1 |
| maxCredentialCountInList (0x07) | 8 |
| maxCredentialIdLength (0x08) | 65 |
| transports (0x09) | `usb` |
| algorithms (0x0A) | ES256 (`{"alg": -7, "type": "public-key"}`) only |
| minPINLength (0x0D) | 4 |
| remainingDiscoverableCredentials (0x14) | free slots, 24 at most |

The AAGUID is a random number made once for this project. It names the
firmware, not the badge: it is the same on all badges and says nothing a
site could rely on.

ES256 (ECDSA on P-256 with SHA-256) is the only algorithm because BearSSL
has no Ed25519. A request that offers only other algorithms is answered
with `CTAP2_ERR_UNSUPPORTED_ALGORITHM`.

`maxCredentialCountInList` is not a limit of the code, which goes through
the lists in the request buffer without storing them. It tells platforms
how many credential ids of 65 bytes fit a request of 1200 bytes with room
to spare.

User presence is `ui_confirm()` with a timeout of 30 s and
`ctaphid_keepalive_upneeded` as idle callback:

| Answer | Status |
|--------|--------|
| KEY1 | the command goes on |
| KEY2 | `CTAP2_ERR_OPERATION_DENIED` |
| nothing for 30 s | `CTAP2_ERR_USER_ACTION_TIMEOUT` |
| CTAPHID_CANCEL | `CTAP2_ERR_KEEPALIVE_CANCEL`, at once |

A getAssertion with the option `up` false is answered without a question
and with the UP flag clear, as the specification wants (platforms use it
to look through a list of credentials before they ask the user).

## 2. What is not

| | Why |
|---|---|
| Ed25519, RS256 and other algorithms | not in BearSSL, or too slow and too big to be worth it |
| Built-in user verification (`uv` option, getPinUvAuthTokenUsingUvWithPermissions, getUVRetries) | the badge has no fingerprint reader; a PIN typed on two buttons would be a different project |
| authenticatorConfig (alwaysUv, setMinPINLength, enterprise attestation) | size; the minimum PIN length is fixed at 4 |
| Enterprise attestation | there is nothing to attest; a request that asks for it gets `CTAP1_ERR_INVALID_PARAMETER`, as the specification says for authenticators without it |
| authenticatorLargeBlobs, largeBlobKey, credBlob, minPinLength extension | size |
| authenticatorBioEnrollment | no sensor |
| credProtect level 3 on credentials that are not discoverable | see section 6 |
| The prototype commands of CTAP 2.1 PRE (0x40, 0x41) | superseded |
| NFC, BLE | the firmware has USB only |

## 3. Credentials

Signatures and keys come from `src/core/fidokey`, which FIDO2 shares with
U2F. The signature counter is `counter_next()`, one counter for the whole
badge, one value for every makeCredential and every assertion.

### Not discoverable

The credential id is the key handle of `fidokey_create()` for the rpIdHash,
65 bytes, and nothing else. Nothing is stored on the badge. Because the
application parameter of U2F for an AppID equal to the RP ID is the same
hash, such a credential works over U2F as well, and a U2F registration
works in a getAssertion with an allowList: the interoperability the CTAP
specification asks for.

### Discoverable (`rk`)

A record in the store, one of 24 (`FIDO2_RK_MAX`):

```
version (1, 0x01) | credProtect (1) | creation order (4, little-endian) |
rpIdHash (32) | credential id (32) | key handle (65) |
lengths (4): rp id, user id, user name, display name | the four texts
```

- The credential id is 32 random bytes. The key handle of `fidokey` is
  kept inside the record and never leaves the badge. So a discoverable
  credential cannot be used over U2F, and it is dead once its record is
  deleted: if its id were the key handle, a deleted credential would keep
  working for anyone who still had the id.
- RP id, user name and display name are stored up to 64 bytes and cut at a
  character boundary beyond that, as the specification allows. A user id of
  more than 64 bytes is refused (`CTAP1_ERR_INVALID_LENGTH`). The RP icon,
  the RP name and the user icon are not stored.
- A makeCredential for an RP and user id that already have a credential
  replaces it. With all 24 slots in use and nothing to replace:
  `CTAP2_ERR_KEY_STORE_FULL`.
- The creation order is the counter value of the makeCredential.

Why 24: a record takes up to 394 bytes and 16 of header, so all of them
together use at most 10K of the 93K of the store, which OATH, OpenPGP and
PIV fill with larger things; and the 24 are a tenth of the 256 records the
store can hold for all features. The slots fit one 32-bit mask, which is
how the sequences below are remembered.

### getAssertion

- With an allowList: the first entry that is a credential of this badge
  for this RP is used. There is one answer and no getNextAssertion.
- Without: all discoverable credentials of the RP, newest first. The first
  answer has `numberOfCredentials` when there is more than one, and the
  others are fetched with authenticatorGetNextAssertion, each within 30 s
  of the command before. Any other command ends the sequence. The user is
  asked once.
- No credential: `CTAP2_ERR_NO_CREDENTIALS`, without a question.
- For a discoverable credential the answer has `user`: the id always, name
  and display name only when the user was verified by PIN.

### excludeList

If one of its entries is a credential of this badge for this RP, the user
is asked ("EXISTS rp?") and the answer is `CTAP2_ERR_CREDENTIAL_EXCLUDED`
whatever the user does, as the specification has it. (A cancel by the host
still gives `CTAP2_ERR_KEEPALIVE_CANCEL`.)

### authenticatorReset

Accepted in the first 10 s after power-up only (`CTAP2_ERR_NOT_ALLOWED`
later; `fido2_tick()` closes the window for good, so that the wrap of
`millis()` after 49 days does not open it again). After the confirmation
"RESET FIDO?" it calls `fidokey_reset()`, which makes every credential
ever made useless, **including the U2F ones**, and removes all records of
this feature: discoverable credentials, the PIN, the secret of
hmac-secret. Records of other features stay.

## 4. Attestation

The format is `packed` with **self attestation**: `attStmt` is
`{"alg": -7, "sig": signature}`, the signature made with the private key
of the new credential over authenticator data and clientDataHash. There is
no `x5c`.

Why: `src/core/fidokey` has an attestation key and certificate for U2F,
which cannot do without. They are made on the badge, so they prove nothing
about it, and they are the same for every site, so sites could recognise
the badge across accounts by them (docs/core.md, section 5). Self
attestation gives the relying party the same assurance (none beyond "the
holder of the credential key made this") and no way to link accounts. No
certificate of the badge ever leaves it through FIDO2.

- `attestationFormatsPreference` (0x0B, from CTAP 2.2): if `none` comes in
  the list before `packed`, the answer has the format `none` and an empty
  `attStmt`. Otherwise `packed`.
- `enterpriseAttestation` (0x0A) present: `CTAP1_ERR_INVALID_PARAMETER`.
- Browsers replace a self attestation by "none" themselves unless the site
  asked for direct attestation.

## 5. PIN and pinUvAuthToken

- **Protocols** 1 and 2, with BearSSL: ECDH on P-256 (`br_ec_p256_m31`),
  AES-256-CBC (`br_aes_ct_cbcenc`/`cbcdec`), HMAC-SHA-256, and for protocol
  2 HKDF-SHA-256 (`br_hkdf`) and a random IV.
- **Key agreement key**: one for both protocols, made at the first use
  after power-up and again after every wrong PIN. The public key is
  computed for every getKeyAgreement.
- **What is stored**: the specification has the authenticator keep the
  first 16 bytes of the SHA-256 of the PIN. Here these 16 bytes are the
  "PIN" of a PIN object of `src/core/pin` (record 0x0201): what is in
  flash is a salted HMAC of them and the retry counter. `core/pin` was
  used instead of a record format of its own because it already has the
  one property that matters, tested there with power cuts: the counter is
  written to the store with one try less **before** the comparison, and
  put back to 8 only after a match.
- **Retries**: 8. A wrong PIN gives `CTAP2_ERR_PIN_INVALID`; the third in a
  row since power-up `CTAP2_ERR_PIN_AUTH_BLOCKED`, and from then on that is
  the answer to every PIN, right or wrong, until the badge has been powered
  off and on (`powerCycleState` of getPINRetries tells). With no retries
  left: `CTAP2_ERR_PIN_BLOCKED`, and only authenticatorReset helps.
- **Policy**: at least 4 Unicode code points, at most 63 bytes;
  `CTAP2_ERR_PIN_POLICY_VIOLATION` otherwise.
- **pinUvAuthToken**: 32 random bytes for either protocol, one at a time: a
  new one replaces the old one, and it is valid only under the protocol it
  was fetched with. It ends when it has not been used for 30 s after it
  was issued, 10 minutes after it was issued, with a change of PIN, a reset
  and a power cycle.
  - getPinToken (0x05) gives the permissions `mc` and `ga`.
    getPinUvAuthTokenUsingPinWithPermissions (0x09) gives the ones asked
    for out of `mc`, `ga` and `cm`; asking for `be`, `lbw` or `acfg` gives
    `CTAP2_ERR_UNAUTHORIZED_PERMISSION`.
  - The token is bound to the RP given with 0x09, or else to the RP of the
    first makeCredential or getAssertion it is used for.
  - After the user has been asked in a makeCredential or getAssertion, the
    token has no permissions left (the specification's
    clearPinUvAuthTokenPermissionsExceptLbw): one token, one touch.
- **With a PIN set**: credentials that are not discoverable can still be
  made and used without it (`makeCredUvNotRqd`), with the UV flag clear. A
  discoverable credential needs a token (`CTAP2_ERR_PUAT_REQUIRED`), and so
  does credential management, always.
- A pinUvAuthParam of length zero in a makeCredential or getAssertion asks
  for a touch ("SELECT?") and then answers `CTAP2_ERR_PIN_NOT_SET` or
  `CTAP2_ERR_PIN_INVALID`: the way platforms of CTAP 2.0 pick one of
  several authenticators.

## 6. Extensions

### hmac-secret

Supported for all credentials, discoverable or not, with one or two salts
and with both PIN protocols; this is what `systemd-cryptenroll` and
KeePassXC use.

The badge keeps one secret of 32 random bytes (record 0x0202, made at
first use). For a credential,

```
CredRandom = HMAC-SHA256(secret, uv (1 byte, 0 or 1) | credential id)
output     = HMAC-SHA256(CredRandom, salt)
```

so there are two CredRandom values per credential, with and without user
verification, as the specification requires, and nothing has to be stored
per credential. Consequences: a credential gives an output whether or not
it was made with `"hmac-secret": true`; and the outputs are gone after an
authenticatorReset (so is the credential).

Errors: `up` false gives `CTAP2_ERR_UNSUPPORTED_OPTION`; a saltAuth that
does not verify `CTAP2_ERR_PIN_AUTH_INVALID`; salts that are not 32 or 64
bytes `CTAP1_ERR_INVALID_PARAMETER`.

During a sequence of getNextAssertion the salts and the shared secret of
the key agreement stay in RAM (at most 30 s) so that each assertion gets
its output.

### credProtect

| Level | Discoverable credential | Key handle |
|-------|-------------------------|------------|
| 1 userVerificationOptional | stored, confirmed | confirmed |
| 2 userVerificationOptionalWithCredentialIDList | stored, confirmed: without PIN it is only found when the request names it | confirmed: a key handle can only be used when named |
| 3 userVerificationRequired | stored, confirmed: without PIN it does not exist, in allowList and excludeList too | **not confirmed** |

A key handle has no room for a flag, and it has to stay a plain `fidokey`
handle to work over U2F, where there is no user verification at all. So
for a credential that is not discoverable, level 3 cannot be enforced, and
the extension output is left out. A platform that insists on the level
(`enforceCredentialProtectionPolicy`) then discards the credential, which
is the honest outcome. Use a discoverable credential for level 3.

## 7. What the display shows

| When | Text |
|------|------|
| makeCredential | `REGISTER <rp id>?` |
| getAssertion | `LOGIN <rp id>?` |
| excludeList match | `EXISTS <rp id>?` |
| authenticatorSelection, empty pinUvAuthParam | `SELECT?` |
| authenticatorReset | `RESET FIDO?` |

The text scrolls. It is limited to 63 characters; of an RP id that does
not fit, the end is shown behind `..`, because the end of a host name is
the part that says whose it is. Characters the font does not have are
shown as `?`.

**The RP id is whatever the host claims.** The badge has no way to know
which site the browser is really talking to; a compromised host can show
`github.com` and be believed. What the name on the display does give: the
badge will only ever sign for the RP it showed, since the keys are bound
to the rpIdHash. And an RP id with characters that are not ASCII shows
question marks, so look-alike letters do not pass as the real name.

No user name is shown and there is no choice of account on the badge:
accounts are offered through getNextAssertion and the platform lets the
user choose.

## 8. CBOR

`fido2_cbor.c` is a reader and a writer for the part of CBOR that CTAP2
uses, about 300 lines, without allocation and without recursion.

Reader, on the request buffer in place:

- unsigned and negative integers up to 32 bits, byte strings, text strings,
  arrays, maps, `false`, `true`, `null`;
- definite lengths only, and only in the shortest encoding;
- refused: tags, floats, other simple values, 64-bit arguments, indefinite
  lengths, lengths and counts that do not fit what is left of the buffer;
- nesting of more than 5 containers is refused (CTAP2 needs 4);
  `fido2_cbor_skip()` keeps the open containers in an array of 6 counters.

Every request is first checked as a whole: its parameters must be exactly
one well-formed map with nothing behind it (`CTAP2_ERR_INVALID_CBOR`
otherwise). The keys of that map must be unsigned integers in ascending
order, each once (`CTAP2_ERR_INVALID_CBOR`); unknown keys are skipped. A
member of the wrong type gives `CTAP2_ERR_CBOR_UNEXPECTED_TYPE`, a missing
one `CTAP2_ERR_MISSING_PARAMETER`.

Less strict than canonical CBOR, on purpose: inside the maps with text
keys (rp, user, options, credential descriptors, extensions, COSE keys)
the order of the keys is not checked and a key that comes twice is not
noticed (the last one counts), because platforms differ in the order they
send. Text strings are not checked to be valid UTF-8.

The writer appends to the response buffer and sets a mark instead of
writing past its end (the command then fails with `CTAP1_ERR_OTHER`; no
response of this feature comes near 1200 bytes, the largest is about 500).
All responses are written in the canonical CTAP2 form: shortest encoding,
map keys sorted.

## 9. Store records, RAM, stack, size

Records, owner `STORE_OWNER_FIDO2` (0x02):

| Id | Content |
|----|---------|
| 0x0201 | PIN object of `core/pin`, 50 bytes |
| 0x0202 | secret of hmac-secret, 32 bytes |
| 0x0220 to 0x0237 | discoverable credentials, 139 to 395 bytes each |

Static RAM: **321** bytes.

| | Bytes |
|---|---|
| key agreement key, pinUvAuthToken with its RP, permissions and age, PIN mismatch count (`fido2_pin.c`) | 108 |
| the sequence in progress: getNextAssertion or an enumeration, with clientDataHash, rpIdHash and the hmac-secret input (`fido2_cred.c`) | 208 |
| time of power-up, reset window (`fido2.c`) | 5 |

Stack: the deepest path is makeCredential or getAssertion down into a
signature. The frames of this feature add up to about **1.1K**
there (`ctap2_handle_cbor` 64, `fido2_make_credential` 768,
`put_signature` 256; from `-fstack-usage` of the target compiler; the
biggest single item is the record of a discoverable credential, 395
bytes), on top of what `ctaphid_task()` uses, and below it come `fidokey`
and the P-256 code of BearSSL, for which docs/core.md reckons with up to
3K. The getAssertion paths are about as deep: 1.2K down to the ECDH of
hmac-secret, 1.4K down to its HMAC, which needs little below. No buffer of this
feature depends on the size of the request: requests are read in place and
responses are written straight into the buffer of the transport.

Size of the firmware:

| | Flash | RAM (static) |
|---|---|---|
| before | 29652 | 13088 |
| with FIDO2, default board | 63712 | 13448 |
| with FIDO2, `KEY_COUNT=2 LED_T_PB6=1 KEY1_ACTIVE_LOW=1 SWAP_KEYS=1` | 63728 | 13448 |

Of the 34K more in flash, 16.0K are the code of this feature (`fido2.c`
2.2K, `fido2_cbor.c` 1.4K, `fido2_cred.c` 9.0K, `fido2_pin.c` 3.4K).
The rest is what it is the first to pull in from BearSSL and `src/core`: P-256, ECDSA, SHA-256, HMAC, HKDF,
AES, `fidokey`, `pin`. U2F and the other features share most of that.

## 10. Tests

`make test` runs four programs for this feature, 72 tests:

| File | |
|------|---|
| `tests/host/test_fido2_cbor.c` | the coder: every size of integer, refused encodings, truncated items, nesting, the writer and its overflow; then the command handler with requests that are no sound map, with 30000 random requests, and with 11000 damaged copies of sound makeCredential, getAssertion (with hmac-secret) and clientPIN requests, under ASan and UBSan |
| `tests/host/test_fido2.c` | getInfo, makeCredential and getAssertion byte for byte; self attestation and assertion signatures verified with BearSSL; key handles in both directions between FIDO2 and `fidokey` (which is what U2F uses); allowList, excludeList; refused parameters and options one by one; decline, timeout, cancel through the real transport; selection; the rules of reset; a failing store |
| `tests/host/test_fido2_pin.c` | PIN protocols 1 and 2 with the test as the platform: key agreement, setPIN, changePIN, getPinToken, tokens with permissions and RP, pinUvAuthParam on makeCredential and getAssertion, wrong PINs (3 in a row, 8 in all, power cycles), a power cut during the PIN check, token lifetime, PIN policy, what is in flash |
| `tests/host/test_fido2_rk.c` | discoverable credentials from creation to deletion, their limit, getNextAssertion and its timeout, credProtect, hmac-secret (both protocols, with and without PIN, one and two salts), credential management, reset |

`tests/host/fido2_util.h` is the platform side used by all four. Its PIN
protocol code shares nothing with the code under test but BearSSL, and
uses other parts of that (the table-based AES, HKDF written out with
HMAC), so that the two have to agree through the specification.

The tests were checked against the code: 45 deliberate faults were put
into the implementation one at a time (a permission check removed, the
wrong flag, a limit off by one, a skipped wipe at reset and the like);
each made at least one test fail.

## 11. Trying it on a badge

With the badge flashed and plugged in. `fido2-token` and `fido2-cred` are
part of libfido2 (package `fido2-tools` or `libfido2`). On Linux the user
needs access to the hidraw device: a udev rule for `1209:0001`, or run as
root for a first look.

```sh
# Is it there? (prints a path like /dev/hidraw5)
fido2-token -L

# authenticatorGetInfo: versions, extensions, aaguid, options, limits
fido2-token -I /dev/hidraw5

# Set a PIN, change it
fido2-token -S /dev/hidraw5
fido2-token -C /dev/hidraw5

# Discoverable credentials: the RPs, then the credentials of one
fido2-token -L -r /dev/hidraw5
fido2-token -L -k example.com /dev/hidraw5
# Delete one (the id as printed by -L -k, base64)
fido2-token -D -i <credential id> /dev/hidraw5

# Reset: unplug, plug in, and run within 10 seconds; confirm with KEY1
fido2-token -R /dev/hidraw5
```

A registration and a login without a browser:

```sh
echo credential challenge | openssl sha256 -binary | base64 > cred_param
echo example.com >> cred_param
echo alice >> cred_param
dd if=/dev/urandom bs=1 count=32 2>/dev/null | base64 >> cred_param
fido2-cred -M -i cred_param /dev/hidraw5 | fido2-cred -V -o cred
# add -r for a discoverable credential, -h for hmac-secret

echo assertion challenge | openssl sha256 -binary | base64 > assert_param
echo example.com >> assert_param
head -1 cred >> assert_param
tail -n +2 cred > pubkey
fido2-assert -G -i assert_param /dev/hidraw5 | fido2-assert -V pubkey es256
```

Other things to try:

- A WebAuthn demo page in a browser: <https://webauthn.io> (its advanced
  settings let you choose discoverable credentials, user verification and
  the attestation conveyance) or <https://webauthn.me/debugger>, which
  shows what came back. The display must show `REGISTER webauthn.io?` and
  `LOGIN webauthn.io?`.
- OpenSSH (8.2 or later), ECDSA only, since the badge has no Ed25519:

  ```sh
  ssh-keygen -t ecdsa-sk                        # key handle in the key file
  ssh-keygen -t ecdsa-sk -O resident            # discoverable; needs a PIN
  ssh-keygen -t ecdsa-sk -O resident -O verify-required
  ssh-keygen -K                                 # fetch resident keys back
  ```

  `ssh-keygen -t ed25519-sk` must fail with an unsupported algorithm.
- hmac-secret: `systemd-cryptenroll --fido2-device=auto /dev/sdXn`, or a
  KeePassXC database with a hardware key, or `fido2-cred -M -h` and
  `fido2-assert -G -h` with a salt file.
- The FIDO conformance tools
  (<https://fidoalliance.org/certification/functional-certification/conformance/>)
  run the CTAP 2.1 test plans against a HID device. They need a
  registration with the FIDO Alliance. Expect them to want a metadata
  statement; one for this firmware would name the AAGUID above, ES256,
  `packed` self attestation ("basic_surrogate") and no certificate.

## 12. Known limits

Not verified on hardware, most likely to need work first:

1. **Time.** A makeCredential is two operations on P-256 (public key and
   signature), a getAssertion with hmac-secret an ECDH, an AES and a
   signature, a clientPIN an ECDH and two or more writes to the store.
   None of these has been timed on the chip. The handler sends one
   KEEPALIVE (processing) when a command starts and one after the user
   has answered, not during the computations; if one of them takes
   several seconds, a host may give up. `ui_busy()` is not called.
2. **Stack.** The estimate of section 9 rests on the 3K that docs/core.md
   assumes for BearSSL, which has not been measured.
3. **The 10 seconds for a reset** are counted from `fido2_init()`. The
   random number generator is seeded before that and takes a few hundred
   milliseconds, and the time during which flash is written is not
   counted by `millis()`, so the window is a little longer than 10 s seen
   from outside.
4. **Hosts.** Only the test code has spoken to this implementation. What
   libfido2, Chrome, Firefox and Windows really send (order of map keys,
   optional members, when they fetch a new token) is taken from the
   specification and from memory of their behaviour, not from traces.
   Windows in particular has opinions about authenticators (it wants a PIN
   to be set through its own dialog and may refuse 4-character PINs).

By design:

- One pinUvAuthToken at a time, shared by the two protocols; and one key
  agreement key for both. The specification describes them per protocol.
  A platform that fetches a token under protocol 1 and another under
  protocol 2 and uses both will find the first one dead.
- The pinUvAuthToken is not tied to the CTAPHID channel that fetched it.
- 24 discoverable credentials. There is no display of which account is
  being used.
- credProtect level 3 only for discoverable credentials (section 6).
- An RP id of more than 64 bytes is cut in the record of a discoverable
  credential, so credential management shows it shortened. Its hash, which
  is what matters, is that of the full id.
- A text member that is not valid UTF-8 is stored and returned as it came.
- Nothing protects the records against someone who reads the flash:
  see the warning in the README. The PIN keeps a finder who has only the
  USB port from using discoverable credentials and from seeing them; it
  does not protect key handles used without PIN, and it does not protect
  against a flash dump.
- The signature counter is shared by all credentials, so two sites can
  see that they are talking to the same badge if they compare counters
  closely in time. It moves ahead by up to 32 at a power cycle.

## 13. Remarks on the shared code

Nothing outside `src/apps/fido2`, `tests/host` and this file was changed.
Things noticed on the way, for whoever maintains the platform:

1. `tests/host/mock_board.c`, `mock_reset()`: it does not put the CTAPHID
   transport back into its initial state, so `ctaphid_cancelled()` stays
   true from one test into the next once a test has cancelled a request,
   and `ctaphid_capabilities` keeps what a test wrote. The tests here call
   `ctaphid_init()` at their start. Proposed: `mock_reset()` calls
   `ctaphid_init()`, `ccid_init()` and `kbd_init()`.
2. `src/transport/ctaphid.c`: `ctaphid_keepalive()` consumes a CANCEL that
   arrives while the hook is still computing (before it asks the user) and
   calls `ui_cancel()`, which does nothing then. A hook that calls
   `ui_confirm()` afterwards waits the full timeout unless it looks at
   `ctaphid_cancelled()` first. This feature does (`fido2_ask()`); the
   U2F hook is not affected as U2F has no cancel. Proposed: say so in the
   description of `ctaphid_keepalive()` in `ctaphid.h`, or let
   `ui_confirm()` return `UI_TIMEOUT` at once through a "cancel pending"
   mark that `ui_cancel()` sets when no confirmation is running and the
   next request clears.
3. `src/core/app.h` has no hook that tells a feature about a power cycle
   in host tests other than calling `<name>_init()` again; that works and
   is what the tests here do. Nothing to change, only to know: features
   must be written so that `<name>_init()` can be called twice.
4. `docs/core.md` section 6 says FIDO2 "would pass the 16 bytes it keeps
   of the SHA-256 of the PIN" to `core/pin`: that is what happens.
5. A helper for the tests of two features that both need CBOR or the PIN
   protocols does not exist; `tests/host/fido2_util.h` is written for this
   feature only, after the rule of ARCHITECTURE.md section 9.
