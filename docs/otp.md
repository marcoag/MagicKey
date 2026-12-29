# Typed one-time passwords and static passwords

Two slots. A long press (0.5 s) of KEY1 on the idle screen fires slot 1,
of KEY2 slot 2: the badge shows `OTP 1` or `OTP 2` and types the content
of the slot through its USB keyboard interface. The slots are programmed
from the computer through a small applet on the smart card (CCID)
interface, with `tools/otp/magickey-otp.py`.

Code: `src/apps/otp/`. Tests: `tests/host/test_otp.c`,
`tests/host/test_otp_applet.c`, `tools/otp/test_magickey_otp.py`.

Nothing described here has run on a badge yet, see
[Not verified on hardware](#not-verified-on-hardware).

## What a slot can hold

| Type | Typed on a press |
|------|------------------|
| 1 static password | 1 to 64 characters: printable ASCII and Tab, as given |
| 2 OATH-HOTP (RFC 4226) | an optional token identifier (up to 16 characters, typed as given), then 6 or 8 digits |
| 3 modhex one-time password | the public id (0 to 16 bytes, usually 6) and one AES-128 encrypted block, in modhex: 44 characters with a 6-byte public id |
| 4 HMAC-SHA1 challenge-response | nothing (`CR ONLY`): answers the computer through the applet |

Flags per slot:

| Flag | Types | Meaning |
|------|-------|---------|
| `0x01` enter | 1, 2, 3 | press Enter after the code |
| `0x02` keypad | 2 | type the digits with the keys of the numeric keypad |
| `0x04` button | 4 | ask on the badge before every response |

### Static password

Typed with `kbd_type()`: key codes of a **US keyboard**, left shift for
capitals and symbols. On a computer set to another layout other characters
come out (`y` and `z` exchanged on a German one, most symbols elsewhere),
and Caps Lock inverts the letters. Choose a password from characters that
your layouts agree on, or check with `otp-check.py static`. The password
is stored in flash in the clear, like every secret of this firmware (see
the warning in the top-level README).

### HOTP

HMAC-SHA1 with a secret of 1 to 64 bytes, dynamic truncation, 6 or 8
digits, 64-bit counter starting at a programmed value.

- **The counter is stored before anything is typed.** A press reads the
  record, writes it back with the counter plus one, and only after that
  write has succeeded computes and types the code of the old counter
  value. Whatever happens afterwards (power loss, host not listening), the
  code of that counter value is never produced again. If the write fails
  the badge shows `ERROR` and types nothing.
- Consequently a press whose code never reaches the server still uses up
  a counter value; the server needs the usual look-ahead window.
- Digits on the top row need Shift on some layouts (French). The keypad
  flag avoids that, but needs Num Lock to be on.
- The token identifier is typed as text with the US layout; the letters
  of the modhex alphabet (below) are the safe choice.

### Modhex one-time password

The format of the Yubico OTP, implemented to its public description so
that codes validate with a self-hosted validation server (`yubikey-ksm`
and `yubikey-val`) or a library (`ykparse` of libyubikey, python
`yubiotp`, and others):

```
typed  = modhex(public id) | modhex(AES-128-ECB(key, block))
block  = private id (6) | usage counter (2) | timestamp (3) |
         session counter (1) | random (2) | CRC (2)       little-endian
CRC    = complement of CRC-16 (ISO 13239, start 0xffff) of the 14 bytes
         before it; over all 16 bytes the CRC comes out as 0xf0b8
modhex = hex with the digits  c b d e f g h i j k l n r t u v
```

- **Usage counter:** 1 to 32767. Incremented and **stored before the
  first code after a reset** of the badge, and when the session counter
  would pass 255. A slot programmed with counter `n` produces `n + 1` in
  its first code. At 32767 the slot is used up: `USED UP`, nothing typed;
  program it again (with a new key, or the server will reject the
  counters).
- **Session counter:** 0 for the first code after a reset, then plus one
  per code; in RAM.
- **Timestamp:** 24 bits, 8 counts per second, from `millis()`, starting
  at a random value with the first code after a reset.
- **Random:** from `rng_bytes()`.
- The modhex letters sit on the same keys in most Latin layouts, so the
  code does not depend on the layout the way a password does. Caps Lock
  turns it into capitals; validation servers usually accept that.

**These codes will not validate against the vendor's cloud service
(YubiCloud)**, and services that only talk to it will reject them: the
key of the slot is generated on your computer and is not registered
there. This is for services that run their own validation server, or
that let you enter the public id, private id and AES key. The tool makes
public ids that start with `vv`, the range kept for keys programmed by
users.

### HMAC-SHA1 challenge-response

Falls out of the management applet: `CALCULATE` returns
`HMAC-SHA1(secret, challenge)` for a challenge of 1 to 64 bytes, exactly
as sent (no padding, no stripping), optionally after a button press.
**It is not wire-compatible with existing desktop tools**: those speak a
vendor protocol over HID feature reports or the vendor's own applet,
neither of which exists here. It is of use to your own scripts
(`magickey-otp.py calculate`). The response needs no access code; set
the button flag if the computer should not be able to get responses on
its own.

## On the badge

| Display | When |
|---------|------|
| `OTP 1`, `OTP 2` | while typing, and 0.8 s longer |
| `EMPTY` | the slot is empty |
| `NO USB` | the keyboard is not ready (`kbd_ready()` false: not configured, or the host does not fetch reports): nothing is typed and no counter moves. Or the host stopped fetching reports while the code was typed (`kbd_type()` or `kbd_send_keys()` returned false): it has a part of the code, and the counter has moved on |
| `CR ONLY` | the slot holds a challenge-response key |
| `USED UP` | the counter of the slot is at its end |
| `ERROR` | the store failed, or the record is unreadable |

Error texts stay 1.5 s. While a text of this feature is up, further long
presses are ignored (the main loop only reports them on the idle screen):
one code per press, and at most one about every second.

Questions asked on behalf of the computer (KEY1 yes, KEY2 no, 30 s):
`PROGRAM OTP 1?`, `DELETE OTP 1?`, `SWAP OTP 1 AND 2?`, `SET OTP CODE?`,
`REMOVE OTP CODE?`, `OTP 1 RESPONSE?`.

## Management protocol

An applet on the CCID interface.

**AID:** `F0 4D 4B 45 59 4F 54 50` (`F0`, then ASCII `MKEYOTP`). The
first nibble `F` marks a proprietary, unregistered identifier; nobody
assigned it and it may clash with other private applications. SELECT
with this AID or a leading part of it.

All commands have CLA `00` and fit short APDUs. No secure messaging: the
access code and the secrets travel in the clear over USB.

| INS | Command | P1 | P2 | Data | Response |
|-----|---------|----|----|------|----------|
| `A4` | SELECT | `04` | any | AID | status, as for `10` |
| `10` | STATUS | `00` | `00` | none | status |
| `01` | PROGRAM | slot (1, 2) | `00` | slot description | none |
| `02` | DELETE | slot | `00` | none | none |
| `03` | SWAP | `00` | `00` | none | none |
| `04` | SET ACCESS CODE | `00` | `00` | new code, 4 to 32 bytes; empty: remove it | none |
| `20` | VERIFY | `00` | `00` | access code; empty: only ask for the state | none |
| `30` | CALCULATE | slot | `00` | challenge, 1 to 64 bytes | 20 bytes |

**Status:**

```
protocol version (1)   0x01
access code      (1)   0 not set, 1 set, 2 set and presented
tries left       (1)   0 when not set or blocked
number of slots  (1)   2
per slot:
  type           (1)   0 empty, 1 to 4 as above, 0xff unreadable record
  flags          (1)
  digits         (1)   HOTP: 6 or 8, otherwise 0
  prefix length  (1)
  prefix               HOTP: token identifier; modhex: public id
```

The prefix is what the slot types in the clear in front of every code.
Secrets and counters are never returned by any command.

**Slot description** (data of PROGRAM, 14 to 93 bytes):

```
type           (1)
flags          (1)
digits         (1)   HOTP: 6 or 8, otherwise 0
prefix length  (1)   0 to 16; 0 for static and challenge-response
secret length  (1)   1 to 64; modhex: 22
counter        (8)   big-endian. HOTP: first counter value (below
                     2^64 - 1). modhex: usage counter already used up,
                     0 to 32767. Otherwise 0
prefix
secret               static: the password. HOTP, challenge-response:
                     the key. modhex: private id (6), AES key (16)
```

A description that does not fit its type in every field is refused with
`6A80`, before anybody is asked.

**Rules:**

- STATUS, VERIFY and CALCULATE do not change anything and need neither
  the access code nor (CALCULATE without the button flag) a confirmation.
- PROGRAM, DELETE, SWAP and SET ACCESS CODE are writes. Each one is
  checked first (parameters, data, access code) and then **confirmed on
  the badge**; only after KEY1 is anything written.
- With an access code set, writes need a successful VERIFY since the
  applet was selected. The state is lost on deselect, card power off and
  reset, after a wrong code, and after SET ACCESS CODE.
- The access code is a PIN object of `src/core/pin` (salted hash in the
  store): 8 tries; a wrong code costs one (unless its length is outside
  4 to 32 bytes), a right one gives all back.
  With no tries left it is blocked for good: the slots keep working but
  cannot be changed. The way out is the factory reset of the badge (menu,
  RESET), which removes everything.
- SWAP exchanges the two slots with what they hold, counters included.
- DELETE and a replacing PROGRAM overwrite the old record in flash (a
  property of the store).

**Status words:**

| SW | Meaning |
|----|---------|
| `9000` | done |
| `63Cx` | VERIFY: wrong access code, x tries left; with empty data: a code is needed, x tries left |
| `6581` | the store failed |
| `6600` | nobody answered on the badge within 30 s, or the host aborted |
| `6700` | wrong length (access code, challenge, data where none belongs) |
| `6982` | the access code has to be presented first |
| `6983` | the access code is blocked |
| `6985` | declined on the badge (KEY2); CALCULATE on a slot of another type; VERIFY with a code when none is set |
| `6A80` | PROGRAM: invalid slot description |
| `6A84` | the store is full |
| `6A86` | wrong P1 or P2 |
| `6A88` | DELETE, CALCULATE: the slot is empty |
| `6D00`, `6E00` | unknown instruction, unknown class |

## Storage

Records of `STORE_OWNER_OTP` (0x03):

| Id | Content |
|----|---------|
| `0x0300` | 1 byte: 1 if the slots are swapped. A swap is this one write, so it is atomic |
| `0x0301`, `0x0302` | the two slots: a version byte (`01`), then the slot description as above with the current counter. 15 to 94 bytes |
| `0x0310` | the access code (`core/pin` object, 50 bytes) |

A HOTP press rewrites the slot record (up to 110 bytes in flash with the
header of the store); a modhex slot is rewritten once per reset and every
256 codes. Each rewrite is atomic in the store.

Static RAM: 29 bytes (sessions and timestamp of the modhex format, the
display timer, the "access code presented" flag). Stack: about 0.3K of
its own in the deepest path, plus BearSSL (HMAC-SHA1 contexts, about
0.5K, or the AES key schedule, 0.25K); roughly 1.2K below the main loop
in total, estimated from the compiler's figures, not measured.

Secrets are read from the store for each use; the copies on the stack
(slot, text to type, cipher contexts) are overwritten before the
functions return. What the transports keep is outside this feature: the
CCID message buffer still holds the last PROGRAM command until the next
message arrives.

## Programming and testing a badge

On the computer: Python 3, [pyscard](https://pyscard.sourceforge.io/)
(`python3 -m pip install pyscard`; it needs the PC/SC library, on Linux
the packages `pcsclite` and `ccid` with `pcscd` running). The badge
appears as a smart card reader with a card in it. If `pcscd` does not
pick it up, its CCID driver does not know the USB ID `1209:0001` yet:
add it to the driver's `Info.plist`, or see whether `pcsc_scan` lists the
reader.

`otp-check.py` and the unit tests need nothing but Python.

```sh
cd tools/otp

# What is in the slots
./magickey-otp.py status

# Slot 1: the RFC 4226 test secret, codes followed by Enter
./magickey-otp.py hotp 1 --key 3132333435363738393031323334353637383930 --enter
#   -> the badge asks PROGRAM OTP 1?  press KEY1
# Put the cursor into the terminal and hold KEY1 for half a second, a few
# times; the first codes must be 755224, 287082, 359152, 969429, 338314
./otp-check.py hotp --key 3132333435363738393031323334353637383930

# Slot 2: a modhex one-time password with fresh random ids and key
./magickey-otp.py otp 2 --enter
#   -> prints public id, private id and AES key: note them
# Hold KEY2 a few times; every line must say ok, with the usage counter
# at 1 and the session counter going 0, 1, 2 ...
./otp-check.py otp --key <AES key from above> --private-id <private id>
# Unplug the badge, plug it in again: the usage counter must now be 2
# With libyubikey installed, the same check by other code:
ykparse <AES key> <the last 32 characters of a code>

# A static password (asked for twice, not echoed), and how it arrives
./magickey-otp.py static 1 --enter
./otp-check.py static

# Challenge-response
./magickey-otp.py chalresp 2 --key 3132333435363738393031323334353637383930
./magickey-otp.py calculate 2 0000000000000000
#   -> cc93cf18508d94934c64b65d8ba7667fb7cde4b0

# Housekeeping
./magickey-otp.py swap
./magickey-otp.py delete 2
./magickey-otp.py set-code          # asks for the new code
./magickey-otp.py remove-code       # asks for the current one
```

With an access code set the tool asks for it when needed, or takes it
from `--access-code` or the environment variable `MAGICKEY_OTP_CODE`.
Secrets given as options end up in the shell history and the process
list; leave `--key` and `--password` out to be asked instead (`otp`
generates its secrets).

For a self-hosted validation server, enter the three values printed by
`magickey-otp.py otp` into its key database (for `yubikey-ksm`: public
id as `publicname`, private id as `internalname`, the key as `aeskey`)
with the counters at 0.

Other tests worth doing on the badge: pull the plug right after a HOTP
press and check that the next code is the next one, never the same;
press with the keyboard interface not yet enumerated (`NO USB`); decline
and ignore the questions.

Tests without a badge:

```sh
make test                              # C: formats, counters, applet
python3 tools/otp/test_magickey_otp.py # the tool's APDUs and formats
```

`tools/otp/magickey_otp.py` holds the APDU construction and a pure-Python
reference of all formats (including AES-128); the C tests and the Python
tests check the same published vectors (RFC 4226 appendix D, the self-test
vectors of libyubikey), so the two implementations are tied together
without a badge.

## Not implemented

- Wire compatibility with vendor tools (`ykman`, the personalization
  tool, `ykchalresp`): the slots are only reachable through the applet
  described here.
- TOTP (the badge has no clock that survives a reset; the OATH feature
  covers it with the time from the host).
- Static passwords longer than 64 characters, or generated on the badge.
- Layouts other than US for typing; pacing or delays between keys.
- Flags of the original token format beyond the ones listed (Tab before
  or after, Caps Lock trigger, the fixed-string options).
- Unblocking a blocked access code other than by factory reset.
- Encryption of the management channel.

## Known limits

- All secrets are in plain flash; see the warning in the README. The
  access code protects against a program on the computer reprogramming
  the slots, not against someone holding the badge.
- A long press types into whatever window has the focus.
- If the host stops fetching reports in the middle (each report waits
  half a second for it), the rest of the code is lost, the counter has
  moved on, and the badge shows `NO USB` for 1.5 s in place of `OTP n`.
  What the host got of the code cannot be taken back; a static password
  may be half typed.
- The 0.8 s the slot text stays after typing end with `ui_idle()`; a
  text another feature put up in that moment would be removed with it.
- The timestamp of the modhex format stands still while the flash is
  written (as `millis()` does) and starts with the first code, not with
  power-up. Validation servers use it only as a plausibility hint.
- The random field and the timestamp start depend on `rng_bytes()`; see
  `docs/RNG.md` for what that is worth on this chip.
- An AID under `F0` is not registered and may be changed later.

## Not verified on hardware

In the order of how likely it is to need work:

1. **The applet under a real PC/SC stack**: whether `pcscd` binds the
   badge at all (USB ID unknown to the CCID driver), and whether the 30 s
   wait for the button survives its timeouts through the time extension
   requests of `ccid_keepalive()`.
2. **Typing speed**: reports follow each other as fast as the host polls
   (10 ms); some hosts or remote desktops drop keys at that rate, and
   there is no pacing option.
3. **Long press handling**: one event per press is assumed from the main
   loop; the feature only adds the lock while its text is shown.
4. **Store write time on a press**: the counter write happens before the
   first key and blocks for some milliseconds, more when a block is
   erased; whether that is noticeable has not been seen.
5. Interoperation with an actual validation server: the format is
   checked against the vectors of the reference library, not against a
   running `yubikey-val`.
