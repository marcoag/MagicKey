#!/usr/bin/env python3
"""Minimal test of the OATH applet of a MagicKey badge over PC/SC.

Adds a TOTP credential, flags it for the display, sets the clock of the
badge and calculates the current code. Needs pyscard (pip install pyscard)
and a running pcscd.

    oath_demo.py                       # demo credential, RFC 6238 key
    oath_demo.py --name Example:me --secret JBSWY3DPEHPK3PXP
    oath_demo.py --list
    oath_demo.py --reader "MagicKey"   # part of the reader name
"""

import argparse
import base64
import hashlib
import struct
import sys
import time

AID = [0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01]

TAG_NAME = 0x71
TAG_NAME_LIST = 0x72
TAG_KEY = 0x73
TAG_CHALLENGE = 0x74
TAG_TRUNCATED = 0x76
TAG_PROPERTY = 0x78
TAG_VERSION = 0x79

TYPE_TOTP = 0x20
ALGO = {"sha1": 0x01, "sha256": 0x02, "sha512": 0x03}
PROP_TOUCH = 0x02
PROP_SHOW = 0x80  # extension: show on badge


def tlv(tag, value=b""):
    assert len(value) < 0x100
    head = [tag, len(value)] if len(value) < 0x80 else [tag, 0x81, len(value)]
    return bytes(head) + bytes(value)


def parse_tlvs(data):
    """Yields (tag, value) for a response of this applet."""
    data = bytes(data)
    while data:
        tag, length = data[0], data[1]
        yield tag, data[2:2 + length]
        data = data[2 + length:]


def host_key(secret, algo):
    """What hosts do with a key: hash if longer than a block, pad to 14."""
    h = hashlib.new(algo)
    if len(secret) > h.block_size:
        secret = hashlib.new(algo, secret).digest()
    return secret.ljust(14, b"\0")


class Card:
    def __init__(self, connection):
        self.c = connection

    def apdu(self, cla, ins, p1=0, p2=0, data=b""):
        """Sends a short APDU, fetches a long answer, returns the data."""
        cmd = [cla, ins, p1, p2]
        if data:
            cmd += [len(data)] + list(data)
        resp, sw1, sw2 = self.c.transmit(cmd)
        while sw1 == 0x61:
            more, sw1, sw2 = self.c.transmit([0x00, 0xA5, 0x00, 0x00])
            resp += more
        if (sw1, sw2) != (0x90, 0x00):
            raise RuntimeError("INS %02X failed: %02X%02X" % (ins, sw1, sw2))
        return bytes(resp)


def connect(part):
    from smartcard.System import readers

    found = readers()
    for r in found:
        if part.lower() in str(r).lower():
            connection = r.createConnection()
            connection.connect()
            return Card(connection)
    sys.exit("no reader with %r in its name; readers: %s"
             % (part, ", ".join(str(r) for r in found) or "none"))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--reader", default="MagicKey")
    ap.add_argument("--name", default="Demo:rfc6238")
    ap.add_argument("--secret", help="base32; default: the key of RFC 6238")
    ap.add_argument("--algo", choices=sorted(ALGO), default="sha1")
    ap.add_argument("--digits", type=int, choices=(6, 7, 8), default=6)
    ap.add_argument("--touch", action="store_true")
    ap.add_argument("--no-show", action="store_true",
                    help="do not flag the credential for the display")
    ap.add_argument("--list", action="store_true",
                    help="only list the credentials")
    args = ap.parse_args()

    card = connect(args.reader)
    info = dict(parse_tlvs(card.apdu(0x00, 0xA4, 0x04, 0x00, bytes(AID))))
    print("applet version %s, device name %s" % (
        ".".join(str(b) for b in info[TAG_VERSION]), info[TAG_NAME].hex()))
    if TAG_CHALLENGE in info:
        sys.exit("an access code is set; this script does not validate")

    if args.list:
        for tag, value in parse_tlvs(card.apdu(0x00, 0xA1)):
            if tag == TAG_NAME_LIST:
                print("%02x  %s" % (value[0], value[1:].decode(errors="replace")))
        return

    if args.secret:
        pad = "=" * (-len(args.secret) % 8)
        secret = base64.b32decode(args.secret.upper() + pad)
    else:
        secret = b"12345678901234567890"
    name = args.name.encode()
    props = (PROP_TOUCH if args.touch else 0) | (0 if args.no_show else PROP_SHOW)

    # PUT
    key = bytes([TYPE_TOTP | ALGO[args.algo], args.digits])
    key += host_key(secret, args.algo)
    data = tlv(TAG_NAME, name) + tlv(TAG_KEY, key)
    if props:
        data += bytes([TAG_PROPERTY, props])
    card.apdu(0x00, 0x01, data=data)
    print("stored %r" % args.name)

    # Extension: set the clock (class 80, INS 10, unix time, big-endian)
    now = int(time.time())
    card.apdu(0x80, 0x10, data=struct.pack(">I", now))
    badge = struct.unpack(">I", card.apdu(0x80, 0x11))[0]
    print("clock set to %d, badge says %d" % (now, badge))

    # CALCULATE, truncated; the badge shows the code as well
    if args.touch:
        print("confirm on the badge (KEY1) ...")
    challenge = struct.pack(">Q", now // 30)
    resp = card.apdu(0x00, 0xA2, 0x00, 0x01,
                     tlv(TAG_NAME, name) + tlv(TAG_CHALLENGE, challenge))
    (tag, value), = parse_tlvs(resp)
    assert tag == TAG_TRUNCATED
    code = struct.unpack(">I", value[1:])[0] % 10 ** value[0]
    print("code: %0*d (valid for %d s)" % (value[0], code, 30 - now % 30))


if __name__ == "__main__":
    main()
