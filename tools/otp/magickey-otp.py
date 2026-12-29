#!/usr/bin/env python3
"""Programs the OTP slots of a MagicKey badge over its smart card interface.

Needs pyscard (python3 -m pip install pyscard) and a running PC/SC
service (pcscd on Linux). See docs/otp.md.

Every change has to be confirmed with KEY1 on the badge within 30 s.
"""

import argparse
import base64
import getpass
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import magickey_otp as m  # noqa: E402


class Failure(Exception):
    pass


class Card:
    """The selected applet on the first reader that has it."""

    def __init__(self, reader_name=None):
        try:
            from smartcard.System import readers
        except ImportError:
            raise Failure(
                "pyscard is missing: python3 -m pip install pyscard"
            ) from None
        self.conn = None
        self.status = None
        found = []
        for reader in readers():
            if reader_name and reader_name.lower() not in str(reader).lower():
                continue
            found.append(str(reader))
            try:
                conn = reader.createConnection()
                conn.connect()
                data, sw1, sw2 = conn.transmit(list(m.apdu_select()))
            except Exception:
                continue
            if (sw1 << 8 | sw2) == m.SW_OK:
                self.conn = conn
                self.status = m.parse_status(bytes(data))
                return
            conn.disconnect()
        if not found:
            raise Failure("no smart card reader found (is pcscd running?)")
        raise Failure("no MagicKey OTP applet on: " + ", ".join(found))

    def send(self, apdu):
        data, sw1, sw2 = self.conn.transmit(list(apdu))
        return bytes(data), sw1 << 8 | sw2

    def call(self, apdu):
        data, sw = self.send(apdu)
        if sw != m.SW_OK:
            raise Failure(m.sw_text(sw))
        return data

    def unlock(self, code):
        """Presents the access code if the badge has one."""
        _, sw = self.send(m.apdu_verify())
        if sw == m.SW_OK:
            return
        if sw & 0xFFF0 != 0x63C0:
            raise Failure(m.sw_text(sw))
        if code is None:
            code = getpass.getpass("Access code (%d tries left): " % (sw & 15))
        self.call(m.apdu_verify(code.encode()))

    def write(self, apdu, code):
        self.unlock(code)
        print("Confirm with KEY1 on the badge ...", file=sys.stderr)
        self.call(apdu)


def parse_key(args, what="key"):
    """A secret from --key (hex), --key-base32 or a prompt."""
    if getattr(args, "key_base32", None):
        text = args.key_base32.replace(" ", "").upper()
        return base64.b32decode(text + "=" * (-len(text) % 8))
    text = args.key
    if text is None:
        text = getpass.getpass("%s (hex): " % what.capitalize())
    try:
        return bytes.fromhex(text.replace(" ", ""))
    except ValueError:
        raise Failure("the %s must be given in hex" % what) from None


def parse_id(text):
    """A public id in modhex, or in hex with the prefix 'h:'."""
    if text.startswith("h:"):
        return bytes.fromhex(text[2:])
    return m.modhex_decode(text)


def cmd_status(card, args):
    s = card.call(m.apdu_status())
    s = m.parse_status(s)
    print("protocol version %d" % s["version"])
    if s["access"] == m.ACCESS_NONE:
        print("access code: not set")
    elif s["tries"] == 0:
        print("access code: blocked")
    else:
        print("access code: set, %d tries left" % s["tries"])
    for i, slot in enumerate(s["slots"], 1):
        print("slot %d: %s" % (i, m.describe_slot(slot)))


def cmd_static(card, args):
    password = args.password
    if password is None:
        password = getpass.getpass("Password to type: ")
        if getpass.getpass("Again: ") != password:
            raise Failure("the two do not match")
    card.write(m.apdu_program_static(args.slot, password, args.enter), args.access_code)


def cmd_hotp(card, args):
    key = parse_key(args)
    card.write(
        m.apdu_program_hotp(
            args.slot, key, args.digits, args.counter, args.token_id,
            args.enter, args.keypad,
        ),
        args.access_code,
    )


def cmd_otp(card, args):
    public_id = parse_id(args.public_id) if args.public_id is not None else None
    if public_id is None:
        # "vv" in front, the range meant for keys that no vendor issued
        public_id = b"\xff" + secrets.token_bytes(5)
    private_id = (
        bytes.fromhex(args.private_id) if args.private_id else secrets.token_bytes(6)
    )
    key = bytes.fromhex(args.key) if args.key else secrets.token_bytes(16)
    apdu = m.apdu_program_aes(
        args.slot, public_id, private_id, key, args.counter, args.enter
    )
    card.write(apdu, args.access_code)
    print("Register these with your validation server; they are not stored")
    print("anywhere else and cannot be read back from the badge:")
    print("public id:  %s" % m.modhex_encode(public_id))
    print("private id: %s" % private_id.hex())
    print("AES key:    %s" % key.hex())


def cmd_chalresp(card, args):
    key = parse_key(args)
    card.write(m.apdu_program_hmac(args.slot, key, args.button), args.access_code)


def cmd_calculate(card, args):
    challenge = bytes.fromhex(args.challenge)
    print(card.call(m.apdu_calculate(args.slot, challenge)).hex())


def cmd_delete(card, args):
    card.write(m.apdu_delete(args.slot), args.access_code)


def cmd_swap(card, args):
    card.write(m.apdu_swap(), args.access_code)


def cmd_set_code(card, args):
    new = args.new
    if new is None:
        new = getpass.getpass("New access code (4 to 32 characters): ")
        if getpass.getpass("Again: ") != new:
            raise Failure("the two do not match")
    if not new:
        raise Failure("empty access code; use remove-code to remove it")
    card.write(m.apdu_set_code(new.encode()), args.access_code)


def cmd_remove_code(card, args):
    card.write(m.apdu_set_code(b""), args.access_code)


def build_parser():
    p = argparse.ArgumentParser(
        description="Program the OTP slots of a MagicKey badge.",
        epilog="Secrets given as options are visible to other users of the "
        "computer (process list, shell history); leave them out to be asked.",
    )
    p.add_argument("--reader", help="part of the name of the reader to use")
    p.add_argument(
        "--access-code",
        default=os.environ.get("MAGICKEY_OTP_CODE"),
        help="access code, if one is set (default: $MAGICKEY_OTP_CODE, or ask)",
    )
    sub = p.add_subparsers(dest="command", required=True)

    def add(name, fn, help_text, slot=True):
        sp = sub.add_parser(name, help=help_text)
        sp.set_defaults(fn=fn)
        if slot:
            sp.add_argument("slot", type=int, choices=m.SLOTS)
        return sp

    add("status", cmd_status, "show what is in the slots", slot=False)

    sp = add("static", cmd_static, "program a static password")
    sp.add_argument("--password", help="the password (default: ask)")
    sp.add_argument("--enter", action="store_true", help="press Enter after it")

    sp = add("hotp", cmd_hotp, "program an OATH-HOTP secret (RFC 4226)")
    sp.add_argument("--key", help="secret in hex (default: ask)")
    sp.add_argument("--key-base32", help="secret in base32, as in otpauth URIs")
    sp.add_argument("--digits", type=int, choices=(6, 8), default=6)
    sp.add_argument("--counter", type=int, default=0, help="first counter value")
    sp.add_argument("--token-id", default="", help="text typed before each code")
    sp.add_argument("--keypad", action="store_true",
                    help="type the digits on the numeric keypad")
    sp.add_argument("--enter", action="store_true", help="press Enter after it")

    sp = add("otp", cmd_otp, "program a 44-character modhex one-time password")
    sp.add_argument("--public-id",
                    help="modhex, or hex after 'h:', up to 16 bytes (default: random)")
    sp.add_argument("--private-id", help="6 bytes in hex (default: random)")
    sp.add_argument("--key", help="AES-128 key in hex (default: random)")
    sp.add_argument("--counter", type=int, default=0,
                    help="usage counter already used up (default 0)")
    sp.add_argument("--enter", action="store_true", help="press Enter after it")

    sp = add("chalresp", cmd_chalresp, "program an HMAC-SHA1 challenge-response key")
    sp.add_argument("--key", help="key in hex (default: ask)")
    sp.add_argument("--button", action="store_true",
                    help="ask on the badge for every response")

    sp = add("calculate", cmd_calculate, "HMAC-SHA1 response to a challenge")
    sp.add_argument("challenge", help="1 to 64 bytes in hex")

    add("delete", cmd_delete, "empty a slot")
    add("swap", cmd_swap, "exchange slot 1 and slot 2", slot=False)

    sp = add("set-code", cmd_set_code, "set or change the access code", slot=False)
    sp.add_argument("--new", help="the new code (default: ask)")
    add("remove-code", cmd_remove_code, "remove the access code", slot=False)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        args.fn(Card(args.reader), args)
    except (Failure, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
