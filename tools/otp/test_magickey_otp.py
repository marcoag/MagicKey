#!/usr/bin/env python3
"""Unit tests of magickey_otp.py; run with: python3 tools/otp/test_magickey_otp.py"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import magickey_otp as m  # noqa: E402

RFC_KEY = b"12345678901234567890"


class Apdus(unittest.TestCase):
    def test_select_and_status(self):
        self.assertEqual(m.apdu_select().hex(), "00a4040008f04d4b45594f545000")
        self.assertEqual(m.apdu_status().hex(), "0010000000")

    def test_program_static(self):
        self.assertEqual(
            m.apdu_program_static(1, "aA1!", enter=True).hex(),
            "00010100" "11" "0101000004" "0000000000000000" "61413121",
        )
        with self.assertRaises(ValueError):
            m.apdu_program_static(1, "line\nbreak")
        with self.assertRaises(ValueError):
            m.apdu_program_static(1, "")
        with self.assertRaises(ValueError):
            m.apdu_program_static(1, "x" * 65)
        with self.assertRaises(ValueError):
            m.apdu_program_static(3, "x")
        m.apdu_program_static(2, "x" * 64)
        m.apdu_program_static(2, "user\tpass")

    def test_program_hotp(self):
        self.assertEqual(
            m.apdu_program_hotp(
                2, RFC_KEY, digits=8, counter=0x0102030405060708,
                token_id="abc", enter=True, keypad=True,
            ).hex(),
            "00010200" "24" "0203080314" "0102030405060708" "616263"
            + RFC_KEY.hex(),
        )
        with self.assertRaises(ValueError):
            m.apdu_program_hotp(1, RFC_KEY, digits=7)
        with self.assertRaises(ValueError):
            m.apdu_program_hotp(1, RFC_KEY, token_id="x" * 17)

    def test_program_aes(self):
        self.assertEqual(
            m.apdu_program_aes(
                1, bytes.fromhex("deadbeef0001"), bytes(range(0x11, 0x17)),
                bytes(range(0x21, 0x31)), counter=0x1234, enter=True,
            ).hex(),
            "00010100" "29" "0301000616" "0000000000001234" "deadbeef0001"
            "111213141516" "2122232425262728292a2b2c2d2e2f30",
        )
        with self.assertRaises(ValueError):
            m.apdu_program_aes(1, b"", bytes(5), bytes(16))
        with self.assertRaises(ValueError):
            m.apdu_program_aes(1, b"", bytes(6), bytes(15))
        with self.assertRaises(ValueError):
            m.apdu_program_aes(1, b"", bytes(6), bytes(16), counter=0x8000)

    def test_program_hmac(self):
        self.assertEqual(
            m.apdu_program_hmac(2, RFC_KEY, button=True).hex(),
            "00010200" "21" "0404000014" "0000000000000000" + RFC_KEY.hex(),
        )

    def test_other_commands(self):
        self.assertEqual(m.apdu_delete(2).hex(), "00020200")
        self.assertEqual(m.apdu_swap().hex(), "00030000")
        self.assertEqual(m.apdu_set_code(b"sesame").hex(), "0004000006736573616d65")
        self.assertEqual(m.apdu_set_code(b"").hex(), "00040000")
        self.assertEqual(m.apdu_verify(b"sesame").hex(), "0020000006736573616d65")
        self.assertEqual(m.apdu_verify().hex(), "00200000")
        self.assertEqual(
            m.apdu_calculate(1, bytes(8)).hex(), "0030010008000000000000000000"
        )
        with self.assertRaises(ValueError):
            m.apdu_set_code(b"abc")
        with self.assertRaises(ValueError):
            m.apdu_calculate(1, b"")
        with self.assertRaises(ValueError):
            m.apdu_delete(0)

    def test_parse_status(self):
        s = m.parse_status(
            bytes.fromhex("01010802" "02030803616263" "03010006deadbeef0001")
        )
        self.assertEqual(s["version"], 1)
        self.assertEqual(s["access"], m.ACCESS_LOCKED)
        self.assertEqual(s["tries"], 8)
        self.assertEqual(len(s["slots"]), 2)
        self.assertEqual(s["slots"][0]["type"], m.TYPE_HOTP)
        self.assertEqual(s["slots"][0]["prefix"], b"abc")
        self.assertEqual(s["slots"][1]["prefix"].hex(), "deadbeef0001")
        self.assertEqual(
            m.describe_slot(s["slots"][0]),
            "HOTP, 8 digits, token id abc [enter, keypad]",
        )
        self.assertEqual(
            m.describe_slot(s["slots"][1]),
            "modhex OTP, public id tultnuuvcccb [enter]",
        )
        empty = m.parse_status(bytes.fromhex("010000020000000000000000"))
        self.assertEqual([x["type"] for x in empty["slots"]], [0, 0])
        with self.assertRaises(ValueError):
            m.parse_status(bytes.fromhex("0100000200000000000000"))
        with self.assertRaises(ValueError):
            m.parse_status(bytes.fromhex("01000002000000000000000000"))

    def test_sw_text(self):
        self.assertIn("5 tries", m.sw_text(0x63C5))
        self.assertIn("declined", m.sw_text(0x6985))
        self.assertIn("1234", m.sw_text(0x1234))


class Formats(unittest.TestCase):
    def test_hotp_rfc4226(self):
        expect6 = "755224 287082 359152 969429 338314 254676 287922 162583 399871 520489"
        expect8 = "84755224 94287082 37359152 26969429 40338314 68254676 18287922 82162583 73399871 45520489"
        self.assertEqual([m.hotp(RFC_KEY, i) for i in range(10)], expect6.split())
        self.assertEqual([m.hotp(RFC_KEY, i, 8) for i in range(10)], expect8.split())

    def test_hotp_find(self):
        self.assertEqual(m.hotp_find(RFC_KEY, "520489", 0), 9)
        self.assertEqual(m.hotp_find(RFC_KEY, "520489", 0, window=9), None)
        self.assertEqual(m.hotp_find(RFC_KEY, "755224", 1), None)

    def test_hmac_sha1(self):
        self.assertEqual(
            m.hmac_sha1(RFC_KEY, bytes(8)).hex(),
            "cc93cf18508d94934c64b65d8ba7667fb7cde4b0",
        )

    def test_modhex(self):
        self.assertEqual(
            m.modhex_encode(bytes.fromhex("0123456789abcdef")), "cbdefghijklnrtuv"
        )
        self.assertEqual(m.modhex_decode("cbdefghijklnrtuv").hex(), "0123456789abcdef")
        self.assertEqual(m.modhex_encode(b"test"), "ifhgieif")
        with self.assertRaises(ValueError):
            m.modhex_decode("abc")
        with self.assertRaises(ValueError):
            m.modhex_decode("ax")

    def test_crc16(self):
        # From the self-test of the reference library of the format
        self.assertEqual(m.crc16(bytes([0, 1, 2, 3, 4])), 62919)
        self.assertEqual(m.crc16(bytes([0xFE])), 4470)
        self.assertEqual(m.crc16(bytes([0x55, 0xAA, 0, 0xFF])), 52149)
        self.assertEqual(
            m.crc16(bytes.fromhex("0102030405063075" "00093dfa60ea")), 35339
        )

    def test_aes_fips197(self):
        key = bytes(range(16))
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        cipher = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(m.aes128_encrypt_block(key, plain), cipher)
        self.assertEqual(m.aes128_decrypt_block(key, cipher), plain)
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        plain = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
        cipher = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
        self.assertEqual(m.aes128_encrypt_block(key, plain), cipher)
        self.assertEqual(m.aes128_decrypt_block(key, cipher), plain)

    # uid, use, timestamp, session, rnd, key, otp: the vectors of the
    # self-test of the reference library, also used by tests/host/test_otp.c
    VECTORS = [
        ("010203040506", 1, 0x010001, 1, 0, "000102030405060708090a0b0c0d0e0f",
         "dvgtiblfkbgturecfllberrvkinnctnn"),
        ("010203040506", 1, 0x010001, 2, 0, "000102030405060708090a0b0c0d0e0f",
         "rnibcnfhdninbrdebccrndfhjgnhftee"),
        ("010203040506", 0xFFF, 0x010001, 1, 0, "000102030405060708090a0b0c0d0e0f",
         "iikkijbdknrrdhfdrjltvgrbkkjblcbh"),
        ("888888888888", 0x8888, 0x888888, 0x88, 0x8888, "88" * 16,
         "dcihgvrhjeucvrinhdfddbjhfjftjdei"),
        ("000000000000", 0, 0, 0, 0, "00" * 16,
         "kkkncjnvcnenkjvjgncjihljiibgbhbh"),
        ("33c69e7f249e", 1, 0x2413A7, 0, 0xC63C, "c44228906530" "76cde73d449b191b416a",
         "iucvrkjiegbhidrcicvlgrcgkgurhjnj"),
    ]

    def test_aes_token_vectors(self):
        for uid, use, ts, session, rnd, key, otp in self.VECTORS:
            key = bytes.fromhex(key)
            uid = bytes.fromhex(uid)
            self.assertEqual(m.aes_token(key, uid, use, ts, session, rnd), otp)
            t = m.aes_token_parse("vvccbdefghij" + otp, key)
            self.assertTrue(t["crc_ok"])
            self.assertEqual(t["public_id"], "vvccbdefghij")
            self.assertEqual(t["private_id"], uid)
            self.assertEqual(
                (t["use"], t["timestamp"], t["session"], t["rnd"]),
                (use, ts, session, rnd),
            )

    def test_aes_token_wrong_key(self):
        t = m.aes_token_parse("dvgtiblfkbgturecfllberrvkinnctnn", bytes(16))
        self.assertFalse(t["crc_ok"])

    def test_aes_against_library(self):
        try:
            from cryptography.hazmat.primitives.ciphers import (
                Cipher, algorithms, modes,
            )
        except ImportError:
            self.skipTest("cryptography not installed")
        for i in range(50):
            key = hashlib_bytes(b"k%d" % i)
            block = hashlib_bytes(b"b%d" % i)
            enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
            expect = enc.update(block) + enc.finalize()
            self.assertEqual(m.aes128_encrypt_block(key, block), expect)
            self.assertEqual(m.aes128_decrypt_block(key, expect), block)


def hashlib_bytes(seed):
    import hashlib

    return hashlib.sha256(seed).digest()[:16]


if __name__ == "__main__":
    unittest.main()
