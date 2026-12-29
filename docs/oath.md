# OATH: TOTP and HOTP credentials, with the codes on the display

`src/apps/oath/`: the applet `applet_oath` for the CCID dispatcher. It
speaks the smart card protocol that the common open-source OATH
authenticator applications and command line tools use (the "YKOATH"
protocol, AID `A0 00 00 05 27 21 01`), keeps up to 32 credentials in the
store and calculates their codes. What a token without a display cannot
do: the badge shows the code it has just calculated, and it can show codes
on its own once a host has set its clock.

Nothing described here has run on a badge yet, see
[Not verified on hardware](#not-verified-on-hardware).

## What is implemented

- TOTP and HOTP credentials with HMAC-SHA1, HMAC-SHA256 and HMAC-SHA512
  (BearSSL), 6 to 8 digits, truncated and full responses.
- Up to **32 credentials** (`OATH_MAX_CREDS`), names of 1 to 64 bytes, keys
  of up to 64 bytes (SHA-1, SHA-256) or 128 bytes (SHA-512), the block
  size of the hash; hosts hash longer keys before they send them.
- Credentials that require touch: the badge asks with the issuer of the
  credential (`Example?`) and waits 15 s for KEY1. KEY2, no answer and an
  abort by the host give 6982.
- HOTP: the counter is kept in the record of the credential; the next
  value is stored before the code leaves the badge. If it cannot be
  stored, there is no code. An initial counter (IMF) is taken at PUT.
- The access code of the protocol: the host derives a key from the
  password (PBKDF2 with the device name as salt, done by the host), the
  badge stores that key, and both sides prove to each other that they have
  it (VALIDATE). While an access code is set and has not been validated
  since the last SELECT, everything except SELECT, VALIDATE and RESET is
  answered with 6982.
- Long LIST and CALCULATE ALL responses in parts, fetched with SEND
  REMAINING.
- RENAME.
- The code on the display after CALCULATE, and the stand-alone mode, see
  below.

The version in the SELECT response is **5.3.1**. Host libraries decide by
this number which commands they send: touch from 4.2.0, SHA-512 from
4.3.1, RENAME from 5.3.1. All of these are implemented; nothing else is
claimed by the number. It is the version of the applet protocol, not of
this firmware.

## What is not implemented

- The property "only increasing" (0x01): PUT with it is refused with 6A80,
  so that no host believes it is enforced.
- A limit on wrong VALIDATE attempts. The protocol has none. The access
  code is a key of 16 random-looking bytes derived from the password; what
  protects it is the strength of the password.
- Codes that are not decimal (the five letters of one game platform):
  hosts make those from the response themselves; the display would show
  the decimal digits.
- HOTP codes on the display, and HOTP in the stand-alone mode.
- Secure messaging (SCP) and the newer derived-key variants of some hosts.

## Protocol

Class 00. Data fields are sequences of the objects below, tag, length,
value; the length is one byte, or `81 xx`, or `82 xx xx`. The property
object alone has no length byte. The applet accepts the objects of a
command in any order and refuses unknown ones, repeated ones and ones the
command does not take with 6A80.

| Tag | Object |
|-----|--------|
| 71 | name |
| 72 | entry of a list: type and algorithm, name |
| 73 | key: type and algorithm, digits, key bytes |
| 74 | challenge |
| 75 | response, full: digits, HMAC |
| 76 | response, truncated: digits, 4 bytes (31 bits, big-endian) |
| 77 | no response: HOTP credential (digits) |
| 78 | property byte: 02 requires touch, 80 show on badge (extension) |
| 79 | version |
| 7A | initial counter of a HOTP credential, 4 bytes |
| 7B | algorithm of the access code |
| 7C | no response: credential requires touch (digits) |

Type and algorithm: high nibble 1 HOTP, 2 TOTP; low nibble 1 SHA-1,
2 SHA-256, 3 SHA-512.

| INS | Command | Data | Response |
|-----|---------|------|----------|
| A4 (P1 04) | SELECT | AID | `79 03 05 03 01`, `71 08` device name; with an access code also `74 08` challenge and `7B 01` algorithm |
| 01 | PUT | 71 name, 73 key, optional 78 property, optional 7A counter | |
| 02 | DELETE | 71 name | |
| 03 | SET CODE | 73 algorithm and key, 74 challenge, 75 HMAC(key, challenge); or an empty 73 to remove the code | |
| 04 | RESET (P1 DE, P2 AD) | | |
| 05 | RENAME | 71 old name, 71 new name | |
| A1 | LIST | | one 72 per credential |
| A2 | CALCULATE (P2 00 full, 01 truncated) | 71 name, 74 challenge | 75 or 76 |
| A3 | VALIDATE | 75 HMAC(key, challenge of SELECT), 74 challenge of the host | 75 HMAC(key, challenge of the host) |
| A4 (P1 00) | CALCULATE ALL (P2 as above) | 74 challenge | per credential 71 and one of 75, 76, 77, 7C |
| A5 | SEND REMAINING | | the next part |

| Status | Meaning |
|--------|---------|
| 9000 | done |
| 61xx | more of the response is left, fetch it with SEND REMAINING; xx is how much, FF for 255 and more |
| 6581 | the store failed |
| 6700 | wrong length (clock command) |
| 6982 | access code not validated; touch declined or timed out |
| 6984 | no such credential; VALIDATE without an access code |
| 6985 | SEND REMAINING with nothing left; RESET declined on the badge; HOTP counter used up; show flag on a HOTP credential |
| 6A80 | malformed data, a value out of range, a wrong response in VALIDATE or SET CODE, the new name of RENAME taken |
| 6A84 | all 32 places taken |
| 6A86 | wrong P1 or P2 |
| 6D00, 6E00 | unknown instruction, unknown class |

Details that a host can rely on:

- **PUT** with the name of an existing credential replaces it. The
  period of a TOTP credential is not part of the protocol; hosts put it
  in front of the name when it is not 30 s (`60/Example:me`), and the
  display code of this firmware reads it from there.
- **CALCULATE**: for TOTP the challenge (1 to 64 bytes, in practice the
  number of the time step as 8 bytes) is required. For HOTP it is ignored
  and may be left out.
- **CALCULATE ALL** uses the one challenge for every TOTP credential,
  gives 77 for HOTP and 7C for credentials that require touch, asks
  nobody and moves no counter.
- **RESET** needs no access code, as the protocol has it, because it is the
  way out for someone who forgot the password. In return the badge asks
  `RESET OATH?` and deletes only after KEY1. It removes all credentials
  and the access code and makes a new device name.
- **SET CODE** needs the old code to be validated. The session that set a
  code stays open.
- **The challenge of VALIDATE** is made at every SELECT and stays the same
  until the next one, also after a wrong answer, so a host can let the user
  try again without selecting anew.
- **Parts.** LIST and CALCULATE ALL return at most Le bytes per answer
  (256 without Le or with Le 0 in a short APDU; with extended length up to
  the 2048 bytes of the response buffer) and 61xx while more is left.
  SEND REMAINING returns the next part, again at most its Le. The response
  is not kept in RAM: each part is calculated when it is fetched, from the
  same challenge, so the parts fit together whatever sizes are asked for.
  Any other command, a new SELECT and a power off drop the rest; SEND
  REMAINING then gives 6985. The GET RESPONSE of the dispatcher (INS C0)
  does not fetch these parts. It only comes into play if a host asks for
  one of the short responses (SELECT, CALCULATE, VALIDATE) with an Le
  smaller than the response.

## Extensions

Class 80, only while the applet is selected. With an access code set,
SET CLOCK and SET SHOW need it validated.

| CLA INS | Command | Data | Response |
|---------|---------|------|----------|
| 80 10 | SET CLOCK | 4 bytes: seconds since 1970-01-01 UTC, big-endian; 0 unsets the clock | |
| 80 11 | GET CLOCK | | 4 bytes, 0 if not set |
| 80 12 | SET SHOW (P1 01 set, 00 clear) | 71 name | |

SET CLOCK calls `clock_set()`. The badge has no clock that survives a
reset or power off, and `millis()` loses the time of every flash write
(`docs/core.md`), so a host sets it whenever it connects.

"Show on badge" is a property of a TOTP credential: bit 80 of the property
byte at PUT, or SET SHOW for a credential that a standard tool has stored.
PUT replaces the properties with the rest of the credential. RENAME keeps
them.

## Codes on the display

### After CALCULATE

When CALCULATE succeeds for a TOTP credential with an 8-byte challenge,
the code is shown with `ui_show_code()` for 8 s. A credential that
requires touch has been confirmed by then. CALCULATE ALL shows nothing:
hosts send it in the background.

The challenge is the number of the time step; it does not tell how far
into the step the host is. So the bar for the validity is drawn only when
the clock of the badge is set and is in the same step
(`clock / period == challenge`). Then the bar moves once a second and the
code disappears when its step ends, if that is before the 8 s. Without the
clock, or when the host asks for another step, the code is shown without
a bar. A period of more than 255 s has no bar either.

### Stand-alone

While the clock is set, `oath_show_next()` shows the credentials flagged
"show on badge", one per call, in the order of their places and around
again:

1. the label of the credential: the issuer (the part of the name before
   the colon, without a period in front), or the name if there is no
   issuer, cut to 16 characters, for 1.2 s or as long as it scrolls;
2. its code for the current time with the bar, drawn once a second, and
   the next code when the period ends;
3. after 30 s the idle screen.

A call while a name or a code is up goes on to the next credential. With
nothing flagged the call does nothing (and ends what is shown). With the
clock not set it shows `SET CLOCK` for 2 s.

The call comes from the main loop: **a short press of KEY2** (shorter
than the half second of a long press) while the idle screen is shown, or
while a name or code of this feature is up, shows the next credential.

A flagged credential that requires touch is never shown without a
question: the badge asks with its label, and only KEY1 brings the code,
at once and for the rest of its period only. The next code needs a new
press and a new answer.

The access code does not protect flagged credentials: whoever holds the
badge while its clock is set can page through them. That is what the flag
is for; it has to be set per credential, and with an access code only
after it was validated.

### The button

`buttons_task()` in `src/main.c` does

```c
	if (btn_take_press(KEY2) && (ui_is_idle() || app_show_active()))
		app_show_next();
```

`app_show_active()` and `app_show_next()` (`core/app.h`) call
`oath_show_active()` and `oath_show_next()` through weak references, so
the main loop includes no header of the feature and a firmware without
OATH still links; the press then does nothing. KEY2 is also "next" in the
menu. The long press of KEY2 stays the OTP slot, on the idle screen only.

### Sharing the display

`oath_tick()` draws the bar once a second and calls `ui_idle()` when the
time of a code is over. Before either it asks `ui_code_shown()`
(`core/ui_ext.h`): if the code screen is no longer the one on display,
because another feature shows a text, the menu is open or a question came
and went, it stops without drawing and without `ui_idle()`, and whatever
is there stays. `oath_show_active()` is false from then on.

Two gaps remain. While the name of a credential or `SET CLOCK` is up (a
text, 1.2 s or as long as it scrolls, and 2 s), a text that another
feature shows in that time is replaced by the code, or by the idle
screen, when the time of the name is over: texts cannot be told apart.
And a code screen that another feature put up with `ui_show_code()` would
be taken for this one; no other feature shows codes so far.

## Store and RAM

Records of `STORE_OWNER_OATH`:

| Id | Content |
|----|---------|
| 0x0400 | settings: device name (8), algorithm of the access code (1), its length (1), the key (0 to 64) |
| 0x0401 to 0x0420 | one credential each: properties (1), type and algorithm (1), digits (1), length of the name (1), length of the key (1), HOTP counter (4, big-endian), name, key |

A credential takes 9 bytes and its name and key, at most 201, plus the
16 bytes of the store. 32 of the largest are 7K of the 93K, and 33 of the
256 records that all features share. 32 is also what hosts of this
protocol are used to. A command looks a name up by reading the records in
turn, at most 32.

Deleted and replaced records are overwritten by the store. Keys are read
into the stack for one command and wiped before it returns, as are the
HMAC contexts and the stack below them (`wipe_stack()`).

Static RAM: 118 bytes (`.bss`): 69 for the place in a response in parts,
including its challenge, 9 for the session, 40 for the display. No
`.data`.

Stack: about 2.6K below `ccid_task()` at the deepest point, a SHA-512
round inside CALCULATE ALL (figures of `-fstack-usage`), and 5.4K while
`wipe_stack()` clears its 4K afterwards.

## Testing

`make test` runs `tests/host/test_oath.c` (the protocol through the CCID
dispatcher: the vectors of RFC 6238 and RFC 4226, responses in parts,
access code, touch, counter over a restart, limits and malformed data)
and `tests/host/test_oath_show.c` (the display with a mocked clock).

### On a badge

The badge appears as a CCID reader with the name of the product in it.
`pcsc_scan` should show the ATR of `docs/transport.md`. If pcscd does not
list the reader at all, its CCID driver may only accept the USB IDs it
knows; then add `0x1209` / `0x0001` to the `Info.plist` of the driver.

`tools/oath/oath_demo.py` (needs pyscard) stores a credential with the key
of RFC 6238, flags it for the display, sets the clock and calculates the
code, which the badge shows at the same time:

```sh
tools/oath/oath_demo.py
tools/oath/oath_demo.py --name Example:me --secret JBSWY3DPEHPK3PXP --touch
tools/oath/oath_demo.py --list
```

Compare the code with any TOTP application given the same secret.

Other host software, none of it tried:

| Tool | Expectation |
|------|-------------|
| A Python script on the `yubikit` library: `OathSession` on a PC/SC connection to the reader | Should work for everything listed above; the library speaks the protocol and only looks at the SELECT response. |
| `ykman oath ...` | By default it only looks at readers of its own vendor and will not find the badge. With `--reader MagicKey` it opens the reader named, but first asks for device information through another applet, which the badge does not have; whether it goes on from there is open. |
| The graphical authenticator of the same vendor | Looks for USB devices with the vendor's ID; will not find the badge. |
| Tools for other tokens that keep OATH secrets behind a vendor protocol on the HID interface | Another protocol; not expected to work. |

None of these know the clock command and the show flag; use the script
for those.

## Not verified on hardware

In the order of how likely it is to need work:

1. **Host tools.** Only the tests in this repository have spoken to the
   applet. Differences to what real hosts send (order and form of
   objects, Le, extended length) would show here first.
2. **Time extension during touch.** The 15 s question relies on
   `ccid_keepalive()` and on the host honouring it.
3. **The clock.** It runs on `millis()`, which stands still during flash
   writes; a HOTP calculation or a PUT costs a few tens of milliseconds
   each. How far the bar and the stand-alone codes drift over a day on
   battery has not been measured.
4. **The look**: 8 s and 30 s, the time for a scrolling label
   (0.9 s + 0.24 s per character is an estimate of the scroll speed in
   `src/board/ui.c`), and whether the label is readable in the 5x7 font.
5. **Timing** of 32 store reads per command on real flash.
