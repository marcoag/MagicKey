# Transports

How the three transports in `src/transport` behave, beyond what
`ARCHITECTURE.md` section 7 says. Where the two differ, the differences are
listed at the end.

## CTAPHID (`ctaphid.c`)

Framing as in the USB HID chapter of the CTAP specification: 64-byte
reports, an initialization packet with 57 bytes of data and continuation
packets with 59, messages of up to `CTAPHID_MAX_MESSAGE` (1200) bytes in
either direction.

| Command | Handling |
|---------|----------|
| INIT (0x86) | On the broadcast channel: allocates a channel. On an allocated channel: gives up the request of that channel and answers with the same channel. The answer has protocol version 2, the device version `CTAPHID_DEVICE_VERSION_*` and `ctaphid_capabilities`. |
| PING (0x81) | Echo. |
| MSG (0x83) | `u2f_handle_apdu()`. Refused with `INVALID_COMMAND` while `CTAPHID_CAP_NMSG` is set. |
| CBOR (0x90) | `ctap2_handle_cbor()`. Refused with `INVALID_COMMAND` while `CTAPHID_CAP_CBOR` is not set, with `INVALID_LENGTH` when empty. |
| CANCEL (0x91) | See below. Never answered. |
| WINK (0x88) | Shows "WINK" for `CTAPHID_WINK_MS` (1.5 s) if the idle screen is up, and answers. |
| LOCK (0x84), others | `INVALID_COMMAND`. |

Channels are numbered from 1 in the order of allocation and stay valid
until the device restarts (`ctaphid_init()`); there is no table and no
limit. Channel 0, the broadcast channel for anything but INIT, and numbers
not given out yet are answered with `INVALID_CHANNEL`.

Errors (`CTAPHID_ERROR`, one byte):

| Code | When |
|------|------|
| `CTAP1_ERR_INVALID_COMMAND` 0x01 | unknown command, checked at the first packet; MSG or CBOR without the feature |
| `CTAP1_ERR_INVALID_LENGTH` 0x03 | length over 1200, checked at the first packet; INIT without 8 bytes; empty CBOR |
| `CTAP1_ERR_INVALID_SEQ` 0x04 | continuation packet with the wrong number; a new initialization packet (other than INIT) on the channel whose request is still being received. The request is given up. |
| `CTAP1_ERR_TIMEOUT` 0x05 | `CTAPHID_TRANSACTION_TIMEOUT_MS` (500 ms) without the next packet of a request, counted from its last packet |
| `CTAP1_ERR_CHANNEL_BUSY` 0x06 | initialization packet on a channel while a request of another channel is being received or handled; anything but CANCEL and INIT on the channel whose request is being handled |
| `CTAP1_ERR_INVALID_CHANNEL` 0x0b | see above |
| `CTAP1_ERR_OTHER` 0x7f | the hook returned 0 or more than fits |

Continuation packets that belong to no request in progress are ignored
without an answer (the rest of a refused request, other channels).

One request at a time. `ctaphid_task()` collects packets; once a request
is complete it runs the hook and sends the answer before it returns.
While the hook runs, the FIDO reports are only read when the hook calls
`ctaphid_keepalive()` (directly or as idle callback of `ui_confirm()`).
That call

- answers what arrived meanwhile: `CHANNEL_BUSY` to other requests, an
  INIT on another channel in full;
- on a CANCEL on the channel of the request: sets `ctaphid_cancelled()`
  and calls `ui_cancel()`. The hook returns its own answer
  (`CTAP2_ERR_KEEPALIVE_CANCEL`), which is sent as usual;
- on an INIT on the channel of the request: the same as a cancel, and the
  answer to the INIT is sent in place of the answer of the hook;
- sends a KEEPALIVE: at once on the first call of a request and whenever
  the status differs from the last one sent, otherwise every
  `CTAPHID_KEEPALIVE_MS` (100 ms). If the host has not fetched the
  previous report the KEEPALIVE is left out, not queued.

A hook that never calls `ctaphid_keepalive()` cannot be cancelled and
makes the host wait without a sign of life; its channel partners get
their `CHANNEL_BUSY` only afterwards.

**KEEPALIVE and U2F.** `ctaphid_keepalive()` sends a KEEPALIVE whatever
the command of the request is. For a MSG (U2F) that is only safe while
`CTAPHID_CAP_CBOR` is announced: KEEPALIVE is a CTAP2 message, and a host
that was told the device speaks U2F only may take it for an unknown answer
and drop the device (Chromium does; `docs/u2f.md`, section 3, has the
hosts that were looked at). The transport does not check this. A hook
that handles MSG looks at `ctaphid_capabilities` before it calls
`ctaphid_keepalive()` or passes it to `ui_confirm()`, as the U2F feature
does, and without the flag answers within the 3 s such a host waits.

The request buffer is overwritten with zeros when the hook of a MSG or
CBOR has returned, before the answer is sent: `req` is only valid during
the call. (A PIN never crosses this interface in the clear, but its
ciphertext and the handles of credentials do.)

Sending waits for the host to fetch each report, up to
`CTAPHID_SEND_TIMEOUT_MS` (500 ms) per report; then the rest of the
message is dropped. Nothing is sent while the device is not configured.

## CCID (`ccid.c`)

### Messages

| Message | Answer |
|---------|--------|
| IccPowerOn (0x62) | DataBlock with the ATR. Also when already on: a reset. |
| IccPowerOff (0x63) | SlotStatus |
| GetSlotStatus (0x65) | SlotStatus: card present; active after IccPowerOn, inactive before it and after IccPowerOff |
| XfrBlock (0x6F) | DataBlock with the response APDU. `wLevelParameter` must be 0 (the whole APDU in one message), otherwise error 8. Fails with `ICC_MUTE` (0xFE) while the card is off. |
| GetParameters (0x6C), ResetParameters (0x6D) | Parameters, T=1: `11 10 00 75 00 FE 00` |
| SetParameters (0x61) | For T=1 with 7 bytes: accepted, answered with the parameters above (they are not changed). T=0: error 7. |
| Abort (0x72) | SlotStatus, see below |
| anything else | the matching answer type (Escape 0x83, DataRateAndClockFrequency 0x84, DataBlock for Secure, else SlotStatus) with command status "failed" and error 0, command not supported |

A slot other than 0: failed, card status "absent", error 5. A length that
does not fit the buffer or a message that ends before its length: failed,
error 1.

Power on, power off, a bus reset and a new configuration deselect the
applet and drop command chains and pending responses. After the device
has been configured, one `RDR_to_PC_NotifySlotChange` (`50 03`) is sent on
the interrupt endpoint.

**Packets.** From the host, a message is complete when the length of its
header is reached; an empty packet after a message whose last packet was
full is accepted and ignored, as hosts differ in whether they send it. To
the host, a message whose length is a multiple of 64 is always followed
by an empty packet. The largest message is `USB_CCID_MAX_MESSAGE` (2067)
bytes from the host and 2060 to it.

**ATR.** `3B 87 81 31 FE 75 80 31 C1 73 C0 01 C0 BE`

| Bytes | Meaning |
|-------|---------|
| `3B` | direct convention |
| `87` | TD1 follows, 7 historical bytes |
| `81` `31` | TD1, TD2: protocol T=1, TA3 and TB3 follow |
| `FE` `75` | IFSC 254, BWI 7, CWI 5 |
| `80` | historical bytes in compact TLV |
| `31 C1` | card service data: selection by full and partial DF name, no MF |
| `73 C0 01 C0` | card capabilities: selection by full and partial DF name; command chaining, extended Lc and Le, no logical channels |
| `BE` | check byte: the XOR of all bytes after the first is 0 |

IFSC and CWI follow what Gnuk and Pico Keys announce for T=1; the
historical bytes describe the dispatcher. The ATR stands for no
particular card; hosts find the applets by SELECT.

BWI sets the block waiting time, the longest a host waits for an answer
or the next sign of life: 11 etu + 2^BWI x 960 x 372 / f, which with the
4 MHz clock of the descriptor is 11.4 s for BWI 7. (Gnuk and Pico Keys
announce BWI 5, 2.9 s. That is less than twice the estimate for one RSA
2048 private key operation on this chip, 1.4 to 3 s, during which nothing
can be sent.) Whether a host takes its timeout from the ATR at all is its
business; the CCID driver of pcsc-lite does.

**Time extension.** A DataBlock with command status "time extension" and
a multiplier in `bError` asks the host to wait that many block waiting
times from now. While `process()` of an applet runs there are two ways to
send one:

```c
void ccid_keepalive(void);
void ccid_extend(uint8_t multiplier);
```

- `ccid_keepalive()` sends multiplier 1 at most every `CCID_WTX_MS`
  (1 s), first 1 s after the command arrived, and leaves the request out
  if the host has not fetched the packet before it. To be called as often
  as is convenient; it also looks for an abort and calls `ui_busy()`.
- `ccid_extend(multiplier)` sends one request at once, whenever the last
  one went out, and starts the second of `ccid_keepalive()` anew. 0 counts
  as 1. It waits up to `CCID_SEND_TIMEOUT_MS` for the host to fetch the
  packet before it, calls `ui_busy()` and does not look for an abort. It
  is for the moment right before a computation that cannot call anything
  for a long time: the RSA private key operations of the OpenPGP and PIV
  applets call `ccid_extend(2)`, which gives them 22.9 s.

Both do nothing outside `process()`.

**Abort.** After the control request ABORT every message fails with
`CMD_ABORTED` (0xFF) until the message Abort with the same sequence
number arrives, which is answered with SlotStatus. A message that is half
received is dropped. If the request comes while an applet waits in
`ui_confirm(..., ccid_keepalive)`, `ui_cancel()` is called: the applet
sees `UI_TIMEOUT`, and its answer is replaced by the failure
`CMD_ABORTED`. An Abort message without the control request is answered
with SlotStatus and does nothing.

Sending waits up to `CCID_SEND_TIMEOUT_MS` (1 s) per packet, then drops
the rest of the message.

### APDU dispatcher

Command APDUs of all four cases, short and extended, are accepted. A
malformed one gets 6700.

In this order:

1. **Class.** `FF`: 6E00. Interindustry classes (bit 8 clear) with a
   logical channel other than 0 (`CLA & 0x03`, or the classes `40` to
   `7F`), and MANAGE CHANNEL (INS 70): 6881. The secure messaging bits
   (`0C`) are passed on to the applet. Proprietary classes (`80` to `FE`)
   are passed on unchanged: bit `10` is not taken as chaining there, and
   INS A4, C0 and 70 have no special meaning.
2. **GET RESPONSE** (INS C0): hands out the next part of a pending
   response, at most Le bytes (256 when Le is 0 or absent), with 61xx
   while more is left (xx = 00 for 256 or more) and the status word of the
   applet with the last part. 6985 when nothing is pending. Any other
   command that reaches step 3 drops what is pending.
3. **Chaining** (`CLA & 0x10`): the data fields are joined, up to
   `CCID_DATA_MAX` (2048) bytes in total; each part is answered with 9000
   and no data. All parts must have the same INS, P1 and P2, otherwise
   6883 and the chain is dropped. More than 2048 bytes: 6700, chain
   dropped. The applet sees one command with the CLA (without bit `10`)
   and the Le of the last part.
4. **SELECT by name** (INS A4, P1 04): see below.
5. **Applet.** Without a selected applet: 6A82 for a SELECT, 6D00 for
   everything else. Otherwise `process()` is called.
6. **Response.** If the response data is longer than Le, Le bytes are
   returned with 61xx and the rest waits for GET RESPONSE. An absent Le
   counts as 256 for a short and 65536 for an extended APDU: hosts leave
   Le out and still expect the data. The status word of the applet is
   passed on as it is, 61xx included. A response length over `resp_max`
   is answered with 6F00.

**Selection.** The requested name (1 to 16 bytes) selects

1. the applet whose registered AID is equal to it or a leading part of it
   (`ccid_applet_find()`), otherwise
2. the first applet, in the order oath, openpgp, piv, otp, whose
   registered AID begins with it (selection by partial name).

With P2 bits 1-0 = `10` (next occurrence) the search of rule 2 continues
behind the applet that is selected. The other bits of P2 are left to the
applet. No match: 6A82, and the selection stays as it was. On a match
`deselect()` of the selected applet is called, also when it is the same
applet again, then `select()` of the new one, then `process()` with the
SELECT command.

An applet whose protocol has its own instruction for fetching the rest of
a response (OATH: INS A5) cannot use the GET RESPONSE of the dispatcher
for it. It returns at most Le bytes and 61xx itself and keeps the rest.

### Buffers

The message buffer (2067 bytes) also holds the data of a command chain:
the parts collected so far lie at its start and the next message is
received behind them. `cmd->data` points into this buffer. The response
buffer (2048 bytes) is only written by the applet; header and status word
are added while sending.

Both are overwritten with zeros as soon as their content is no longer
needed, because commands carry PINs and imported private keys and
responses carry what was decrypted:

- the message buffer after every command APDU, whatever became of it
  (handled by an applet, refused, malformed), before the answer is sent.
  While a chain is being collected its data so far stays and only the
  rest goes; with the last command of the chain, or when the chain is
  given up, all of it goes;
- the response buffer after the answer has been sent, unless a part of
  the response still waits for GET RESPONSE; then after its last part, or
  when another command gives it up;
- both at power on, power off, a bus reset and a new configuration; and a
  message that is half received when the transfer ends early or the host
  aborts.

So `cmd->data` and `resp` are valid during `process()` only. Messages
other than XfrBlock are not overwritten; they hold no data of interest. A
message that is refused for being too long is never stored.

## Keyboard (`kbd.c`)

`kbd_type()` maps printable ASCII, `'\n'` and `'\t'` to the keys of a US
keyboard; left shift is the only modifier used. Other characters are
skipped. The Caps Lock state of the host is not taken into account.

Reports are 8 bytes with at most one key. Between two keys no release is
sent, except where it is needed: before the same key again, and when the
modifiers change (so that no key is seen with the shift state of its
neighbour). After the last key everything is released, and the call
returns when the host has fetched that report.

```c
bool kbd_type(const char *ascii);
bool kbd_send_keys(const uint8_t *usage, const uint8_t *mods, size_t n);
```

The same for raw key codes (usage page 0x07) with modifier bits
(`KBD_MOD_*`), independent of a layout; `mods` may be NULL. An entry with
key code 0 and modifiers presses the modifiers alone; an entry of two
zeros is skipped.

Each report waits up to `KBD_REPORT_TIMEOUT_MS` (500 ms) for the host;
then the rest is not typed. If that happens while a key is down,
`kbd_task()` sends the release as soon as the host takes a report again.
Nothing is typed while the device is not configured.

Both functions return true only if the host has fetched every report,
the final release included. False means that typing was given up and the
host has some leading part of the keys, possibly none or all of them; the
caller cannot tell how many. Nothing to type (an empty string, only
characters that are skipped) is true while the device is configured.

## RAM

| | Bytes |
|---|---|
| CTAPHID request and response | 2 x 1200 |
| CTAPHID state | 54 |
| CCID message | 2067 |
| CCID response | 2048 |
| CCID state | 44 |
| Keyboard state | 3 |
| Total | 6616 |

On the stack the transports need one or two 64-byte packets and small
structures.

## Changes to the contract

Additions and differences to `ARCHITECTURE.md`:

1. `ctaphid_capabilities` always has `CTAPHID_CAP_WINK`.
2. MSG is refused while `CTAPHID_CAP_NMSG` is set and CBOR while
   `CTAPHID_CAP_CBOR` is not, so the default hooks are not reached through
   the transport unless a feature changes the flags.
3. `ctaphid_keepalive()` sends at once on the first call and on a change
   of status; "at most once every 100 ms" holds for repetitions.
4. `ctaphid.h` defines the command and error codes and the timing
   constants; `ccid.h` adds `SW_BYTES_REMAINING`, `SW_LOGICAL_CHANNEL`,
   `SW_LAST_COMMAND_EXPECTED`, `SW_UNKNOWN`, the timing constants and
   `ccid_atr`; `kbd.h` adds `kbd_send_keys()`, `KBD_MOD_*`,
   `KBD_KEY_ENTER` and `KBD_KEY_TAB`.
5. The CCID response buffer is `CCID_RESP_MAX` bytes, not
   `CCID_RESP_MAX + 2` (section 5).
6. Selection by partial name and "next occurrence"; `deselect()` is also
   called when the same applet is selected again.
7. A response is not held back when Le is absent.
8. Chaining, SELECT and GET RESPONSE are interindustry: commands of a
   proprietary class reach the applet as they are.
9. `ccid_keepalive()` calls `ui_cancel()` when the host aborts.
10. More CCID messages than listed: the parameter messages and Abort.
11. A CCID message from the host ends at the length of its header; the
    empty packet described in `usb/usb.h` is optional in that direction.
12. `kbd_task()` has a job: releasing keys after a timeout.
13. Sections 1, 5 and 11 and the comments about stubs: the transports are
    no longer stubs. (`ARCHITECTURE.md` has been brought up to date in
    this point.)
14. Host tests: `mock_usb_set_tx_busy_after(n)` lets n more packets
    through and then behaves like `mock_usb_set_tx_busy(true)`.
    `test_hooks_default.c` and `test_hooks_strong.c` expect the WINK
    flag; the test of the draining stubs in the former now expects the
    answer to an unknown CCID message.
15. A fourth applet, `applet_otp`, last in the order of selection.
16. `ccid_extend()`, and a block waiting time of 11.4 s instead of the
    2.9 s that "every 100 ms or more often" in section 3 was written for.
17. The buffers of CCID and the request buffer of CTAPHID are overwritten
    after use: what a hook or an applet is handed is valid during the
    call only.
18. `kbd_type()` and `kbd_send_keys()` return whether everything was
    sent.
