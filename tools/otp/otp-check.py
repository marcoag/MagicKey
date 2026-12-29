#!/usr/bin/env python3
"""Checks codes typed by a MagicKey badge against the secrets, offline.

Needs nothing but Python. Put the cursor into the terminal, press the
button of the slot on the badge (program the slot with --enter), and the
code is read from standard input; or give codes as arguments.

  otp-check.py hotp --key 3132333435363738393031323334353637383930
  otp-check.py otp --key 000102030405060708090a0b0c0d0e0f
  otp-check.py static

See docs/otp.md.
"""

import argparse
import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import magickey_otp as m  # noqa: E402


def codes(args):
    """The codes to check: the arguments, or lines typed until an empty one."""
    if args.code:
        yield from args.code
        return
    print("Press the button on the badge (empty line to end):", file=sys.stderr)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            return
        yield line


def check_hotp(args):
    key = bytes.fromhex(args.key)
    counter = args.counter
    ok = True
    for code in codes(args):
        if args.token_id:
            if not code.startswith(args.token_id):
                print("%s: token identifier missing" % code)
                ok = False
                continue
            code = code[len(args.token_id):]
        if len(code) not in (6, 8) or not code.isdigit():
            print("%s: not a code of 6 or 8 digits (keyboard layout?)" % code)
            ok = False
            continue
        found = m.hotp_find(key, code, counter, args.window)
        if found is None:
            print("%s: WRONG (no counter from %d to %d gives it)"
                  % (code, counter, counter + args.window - 1))
            ok = False
            continue
        print("%s: ok, counter %d" % (code, found))
        counter = found + 1
    print("next counter: %d" % counter)
    return ok


def check_otp(args):
    key = bytes.fromhex(args.key)
    last = None
    ok = True
    for code in codes(args):
        try:
            t = m.aes_token_parse(code, key)
        except ValueError as e:
            print("%s: %s (keyboard layout?)" % (code, e))
            ok = False
            continue
        if not t["crc_ok"]:
            print("%s: WRONG (checksum; other key?)" % code)
            ok = False
            continue
        problems = []
        if args.private_id and t["private_id"].hex() != args.private_id.lower():
            problems.append("private id differs")
        if args.public_id is not None and t["public_id"] != args.public_id:
            problems.append("public id differs")
        order = (t["use"], t["session"])
        if last is not None and order <= last:
            problems.append("REPLAYED or out of order")
        last = max(order, last) if last is not None else order
        print(
            "%s: %s\n  public id %s, private id %s, usage counter %d, "
            "session counter %d, timestamp %d (%.1f s), random %04x"
            % (
                code, "; ".join(problems) if problems else "ok",
                t["public_id"] or "(none)", t["private_id"].hex(), t["use"],
                t["session"], t["timestamp"], t["timestamp"] / 8.0, t["rnd"],
            )
        )
        ok = ok and not problems
    return ok


def check_static(args):
    expect = args.password
    if expect is None:
        expect = getpass.getpass("Password as programmed: ")
    ok = True
    for typed in codes(args):
        if typed == expect:
            print("ok")
            continue
        ok = False
        diff = [i for i, (a, b) in enumerate(zip(typed, expect)) if a != b]
        print("DIFFERENT: %d of %d characters, first at position %d; a "
              "keyboard layout other than US changes what is typed"
              % (len(diff) + abs(len(typed) - len(expect)), len(expect),
                 (diff[0] if diff else min(len(typed), len(expect))) + 1))
    return ok


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("hotp", help="RFC 4226 codes")
    sp.set_defaults(fn=check_hotp)
    sp.add_argument("--key", required=True, help="secret in hex")
    sp.add_argument("--counter", type=int, default=0, help="next expected counter")
    sp.add_argument("--window", type=int, default=20, help="how far to look ahead")
    sp.add_argument("--token-id", default="", help="text in front of each code")
    sp.add_argument("code", nargs="*")

    sp = sub.add_parser("otp", help="44-character modhex one-time passwords")
    sp.set_defaults(fn=check_otp)
    sp.add_argument("--key", required=True, help="AES-128 key in hex")
    sp.add_argument("--private-id", help="expected private id in hex")
    sp.add_argument("--public-id", help="expected public id in modhex")
    sp.add_argument("code", nargs="*")

    sp = sub.add_parser("static", help="a static password")
    sp.set_defaults(fn=check_static)
    sp.add_argument("--password", help="the password as programmed (default: ask)")
    sp.add_argument("code", nargs="*")

    args = p.parse_args(argv)
    try:
        return 0 if args.fn(args) else 1
    except ValueError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
