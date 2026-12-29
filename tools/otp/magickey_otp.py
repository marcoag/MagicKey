"""MagicKey OTP slots: management protocol and reference code formats.

Pure Python, no dependencies. Three parts:

- the APDUs of the management applet (docs/otp.md) and the parsing of
  its answers,
- reference implementations of the three typed formats (static password,
  RFC 4226 HOTP, 44-character modhex one-time password) and of the
  HMAC-SHA1 challenge-response,
- AES-128 for the modhex format, so that nothing has to be installed to
  check a code.

magickey-otp.py (needs pyscard) and otp-check.py are the command-line
tools on top of this module.
"""

import hashlib
import hmac
import struct

AID = bytes.fromhex("f04d4b45594f5450")  # F0 "MKEY" "OTP"

PROTOCOL_VERSION = 1
SLOTS = (1, 2)

INS_SELECT = 0xA4
INS_PROGRAM = 0x01
INS_DELETE = 0x02
INS_SWAP = 0x03
INS_SET_CODE = 0x04
INS_STATUS = 0x10
INS_VERIFY = 0x20
INS_CALCULATE = 0x30

TYPE_EMPTY = 0x00
TYPE_STATIC = 0x01
TYPE_HOTP = 0x02
TYPE_AES = 0x03
TYPE_HMAC = 0x04
TYPE_DAMAGED = 0xFF

TYPE_NAMES = {
    TYPE_EMPTY: "empty",
    TYPE_STATIC: "static password",
    TYPE_HOTP: "HOTP",
    TYPE_AES: "modhex OTP",
    TYPE_HMAC: "HMAC-SHA1 challenge-response",
    TYPE_DAMAGED: "unreadable",
}

FLAG_ENTER = 0x01
FLAG_KEYPAD = 0x02
FLAG_BUTTON = 0x04

FLAG_NAMES = {
    FLAG_ENTER: "enter",
    FLAG_KEYPAD: "keypad",
    FLAG_BUTTON: "button",
}

SECRET_MAX = 64
PREFIX_MAX = 16
CHALLENGE_MAX = 64
ACCESS_CODE_MIN = 4
ACCESS_CODE_MAX = 32
AES_USE_MAX = 0x7FFF

ACCESS_NONE = 0
ACCESS_LOCKED = 1
ACCESS_VERIFIED = 2

SW_OK = 0x9000

SW_TEXT = {
    0x9000: "ok",
    0x6581: "the badge could not write its storage",
    0x6600: "nobody answered on the badge (timeout)",
    0x6700: "wrong length",
    0x6982: "the access code is required",
    0x6983: "the access code is blocked (factory reset is the only way out)",
    0x6985: "declined on the badge, or not possible for this slot",
    0x6A80: "the badge rejects this slot description",
    0x6A82: "no MagicKey OTP applet on this card",
    0x6A84: "the storage of the badge is full",
    0x6A86: "wrong parameters",
    0x6A88: "the slot is empty",
    0x6D00: "unknown command",
    0x6E00: "unknown class",
}


def sw_text(sw):
    """A sentence for a status word."""
    if sw & 0xFFF0 == 0x63C0:
        return "wrong access code, %d tries left" % (sw & 0x0F)
    return SW_TEXT.get(sw, "status %04X" % sw)


# --- APDUs -----------------------------------------------------------------


def apdu(ins, p1=0, p2=0, data=b"", le=False):
    """A short command APDU of the applet; le adds Le = 0 (up to 256)."""
    data = bytes(data)
    if len(data) > 255:
        raise ValueError("data too long for a short APDU")
    out = bytes([0x00, ins, p1, p2])
    if data:
        out += bytes([len(data)]) + data
    if le:
        out += b"\x00"
    return out


def apdu_select():
    return apdu(INS_SELECT, 0x04, 0x00, AID, le=True)


def apdu_status():
    return apdu(INS_STATUS, le=True)


def _slot(slot):
    if slot not in SLOTS:
        raise ValueError("slot must be 1 or 2")
    return slot


def slot_data(slot_type, secret, flags=0, digits=0, counter=0, prefix=b""):
    """The data field of PROGRAM: 13 bytes, the prefix, the secret."""
    secret = bytes(secret)
    prefix = bytes(prefix)
    if not 1 <= len(secret) <= SECRET_MAX:
        raise ValueError("the secret must have 1 to %d bytes" % SECRET_MAX)
    if len(prefix) > PREFIX_MAX:
        raise ValueError("the prefix must have at most %d bytes" % PREFIX_MAX)
    if not 0 <= counter < 1 << 64:
        raise ValueError("counter out of range")
    return (
        bytes([slot_type, flags, digits, len(prefix), len(secret)])
        + struct.pack(">Q", counter)
        + prefix
        + secret
    )


def apdu_program_static(slot, password, enter=False):
    """A static password: printable ASCII and tabs, 1 to 64 characters."""
    if isinstance(password, str):
        password = password.encode("ascii")
    if any(not (0x20 <= c <= 0x7E or c == 0x09) for c in password):
        raise ValueError("only printable ASCII and tab can be typed")
    flags = FLAG_ENTER if enter else 0
    return apdu(INS_PROGRAM, _slot(slot), 0, slot_data(TYPE_STATIC, password, flags))


def apdu_program_hotp(
    slot, key, digits=6, counter=0, token_id="", enter=False, keypad=False
):
    """RFC 4226. token_id is typed as is in front of every code."""
    if digits not in (6, 8):
        raise ValueError("digits must be 6 or 8")
    if isinstance(token_id, str):
        token_id = token_id.encode("ascii")
    if any(not 0x20 <= c <= 0x7E for c in token_id):
        raise ValueError("the token identifier must be printable ASCII")
    if counter >= (1 << 64) - 1:
        raise ValueError("counter out of range")
    flags = (FLAG_ENTER if enter else 0) | (FLAG_KEYPAD if keypad else 0)
    return apdu(
        INS_PROGRAM,
        _slot(slot),
        0,
        slot_data(TYPE_HOTP, key, flags, digits, counter, token_id),
    )


def apdu_program_aes(slot, public_id, private_id, key, counter=0, enter=False):
    """The modhex format. counter is the usage counter already used up."""
    if len(private_id) != 6:
        raise ValueError("the private id must have 6 bytes")
    if len(key) != 16:
        raise ValueError("the AES key must have 16 bytes")
    if not 0 <= counter <= AES_USE_MAX:
        raise ValueError("the usage counter must be 0 to 32767")
    flags = FLAG_ENTER if enter else 0
    return apdu(
        INS_PROGRAM,
        _slot(slot),
        0,
        slot_data(
            TYPE_AES, bytes(private_id) + bytes(key), flags, 0, counter, public_id
        ),
    )


def apdu_program_hmac(slot, key, button=False):
    """HMAC-SHA1 challenge-response, used with apdu_calculate()."""
    flags = FLAG_BUTTON if button else 0
    return apdu(INS_PROGRAM, _slot(slot), 0, slot_data(TYPE_HMAC, key, flags))


def apdu_delete(slot):
    return apdu(INS_DELETE, _slot(slot))


def apdu_swap():
    return apdu(INS_SWAP)


def apdu_set_code(code):
    """Sets the access code; an empty one removes it."""
    code = bytes(code)
    if code and not ACCESS_CODE_MIN <= len(code) <= ACCESS_CODE_MAX:
        raise ValueError(
            "the access code must have %d to %d bytes"
            % (ACCESS_CODE_MIN, ACCESS_CODE_MAX)
        )
    return apdu(INS_SET_CODE, data=code)


def apdu_verify(code=b""):
    """Presents the access code; without one, asks whether it is needed."""
    return apdu(INS_VERIFY, data=code)


def apdu_calculate(slot, challenge):
    challenge = bytes(challenge)
    if not 1 <= len(challenge) <= CHALLENGE_MAX:
        raise ValueError("the challenge must have 1 to %d bytes" % CHALLENGE_MAX)
    return apdu(INS_CALCULATE, _slot(slot), 0, challenge, le=True)


def parse_status(data):
    """The answer to STATUS or SELECT as a dictionary."""
    data = bytes(data)
    if len(data) < 4:
        raise ValueError("status too short")
    status = {
        "version": data[0],
        "access": data[1],
        "tries": data[2],
        "slots": [],
    }
    pos = 4
    for _ in range(data[3]):
        if pos + 4 > len(data):
            raise ValueError("status cut short")
        slot_type, flags, digits, prefix_len = data[pos : pos + 4]
        pos += 4
        if pos + prefix_len > len(data):
            raise ValueError("status cut short")
        status["slots"].append(
            {
                "type": slot_type,
                "flags": flags,
                "digits": digits,
                "prefix": data[pos : pos + prefix_len],
            }
        )
        pos += prefix_len
    if pos != len(data):
        raise ValueError("status has trailing bytes")
    return status


def describe_slot(slot):
    """One line of text for a slot of parse_status()."""
    text = TYPE_NAMES.get(slot["type"], "type %02X" % slot["type"])
    if slot["type"] == TYPE_HOTP:
        text += ", %d digits" % slot["digits"]
        if slot["prefix"]:
            text += ", token id %s" % slot["prefix"].decode("ascii", "replace")
    if slot["type"] == TYPE_AES:
        text += ", public id %s" % (modhex_encode(slot["prefix"]) or "none")
    names = [n for bit, n in sorted(FLAG_NAMES.items()) if slot["flags"] & bit]
    if names:
        text += " [" + ", ".join(names) + "]"
    return text


# --- HOTP and HMAC ---------------------------------------------------------


def hmac_sha1(key, message):
    return hmac.new(bytes(key), bytes(message), hashlib.sha1).digest()


def hotp(key, counter, digits=6):
    """RFC 4226: the code for a counter value, as a string."""
    mac = hmac_sha1(key, struct.pack(">Q", counter))
    off = mac[19] & 0x0F
    value = struct.unpack(">I", mac[off : off + 4])[0] & 0x7FFFFFFF
    return "%0*d" % (digits, value % 10**digits)


def hotp_find(key, code, counter, window=20, digits=None):
    """The counter in [counter, counter + window) that gives code, or None."""
    if digits is None:
        digits = len(code)
    for c in range(counter, counter + window):
        if hmac.compare_digest(hotp(key, c, digits), code):
            return c
    return None


# --- modhex ----------------------------------------------------------------

MODHEX = "cbdefghijklnrtuv"


def modhex_encode(data):
    return "".join(MODHEX[b >> 4] + MODHEX[b & 15] for b in bytes(data))


def modhex_decode(text):
    if len(text) % 2:
        raise ValueError("odd number of modhex characters")
    try:
        nibbles = [MODHEX.index(c) for c in text]
    except ValueError:
        raise ValueError("not modhex: %r" % text) from None
    return bytes((nibbles[i] << 4) | nibbles[i + 1] for i in range(0, len(nibbles), 2))


def crc16(data):
    """CRC-16 of ISO 13239 without the final inversion."""
    crc = 0xFFFF
    for b in bytes(data):
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc


CRC_RESIDUE = 0xF0B8

# --- AES-128, one block ------------------------------------------------------


def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _make_sbox():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ _xtime(p)  # times 3
        q ^= q << 1  # divided by 3
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q
        for shift in (1, 2, 3, 4):
            x ^= ((q << shift) | (q >> (8 - shift))) & 0xFF
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


_SBOX = _make_sbox()
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i


def _expand_key(key):
    if len(key) != 16:
        raise ValueError("AES-128 needs a key of 16 bytes")
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(words[i - 1])
        if i % 4 == 0:
            t = [_SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], t)])
    return [sum(words[r * 4 : r * 4 + 4], []) for r in range(11)]


def _shift_rows(s, inverse=False):
    out = [0] * 16
    for col in range(4):
        for row in range(4):
            src = (col - row if inverse else col + row) % 4
            out[4 * col + row] = s[4 * src + row]
    return out


def _mix_columns(s, m):
    out = []
    for col in range(4):
        c = s[4 * col : 4 * col + 4]
        for row in range(4):
            out.append(
                _gmul(c[0], m[(0 - row) % 4])
                ^ _gmul(c[1], m[(1 - row) % 4])
                ^ _gmul(c[2], m[(2 - row) % 4])
                ^ _gmul(c[3], m[(3 - row) % 4])
            )
    return out


def aes128_encrypt_block(key, block):
    keys = _expand_key(bytes(key))
    s = [a ^ b for a, b in zip(bytes(block), keys[0])]
    for rnd in range(1, 11):
        s = _shift_rows([_SBOX[b] for b in s])
        if rnd < 10:
            s = _mix_columns(s, (2, 3, 1, 1))
        s = [a ^ b for a, b in zip(s, keys[rnd])]
    return bytes(s)


def aes128_decrypt_block(key, block):
    keys = _expand_key(bytes(key))
    s = [a ^ b for a, b in zip(bytes(block), keys[10])]
    for rnd in range(9, -1, -1):
        s = [_INV_SBOX[b] for b in _shift_rows(s, inverse=True)]
        s = [a ^ b for a, b in zip(s, keys[rnd])]
        if rnd > 0:
            s = _mix_columns(s, (14, 11, 13, 9))
    return bytes(s)


# --- the modhex one-time password -------------------------------------------


def aes_token(key, private_id, use, timestamp, session, rnd):
    """The 32 modhex characters of the encrypted block."""
    if len(private_id) != 6:
        raise ValueError("the private id must have 6 bytes")
    block = bytes(private_id) + struct.pack(
        "<HHBBH", use, timestamp & 0xFFFF, (timestamp >> 16) & 0xFF, session, rnd
    )
    block += struct.pack("<H", ~crc16(block) & 0xFFFF)
    return modhex_encode(aes128_encrypt_block(key, block))


def aes_token_parse(otp, key):
    """Decodes a typed code: the last 32 characters are the block.

    Returns a dictionary with public_id, private_id, use, timestamp,
    session, rnd and crc_ok. A wrong key shows as crc_ok False.
    """
    otp = otp.strip()
    if len(otp) < 32:
        raise ValueError("a code has at least 32 characters")
    block = aes128_decrypt_block(key, modhex_decode(otp[-32:]))
    use, ts_low, ts_high, session, rnd = struct.unpack("<HHBBH", block[6:14])
    return {
        "public_id": otp[:-32],
        "private_id": block[:6],
        "use": use,
        "timestamp": ts_low | (ts_high << 16),
        "session": session,
        "rnd": rnd,
        "crc_ok": crc16(block) == CRC_RESIDUE,
    }
