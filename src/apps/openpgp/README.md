# OpenPGP card applet

Defines the applet `applet_openpgp` for the CCID dispatcher: an OpenPGP
card (version 3.4 of the specification) with a signature, a decryption and
an authentication key, as GnuPG uses it.

What it does, what it leaves out, how to try it and what is not verified
is in [docs/openpgp.md](../../../docs/openpgp.md).

| File | |
|------|-|
| `openpgp.c` | commands, data objects, PINs, life cycle; `applet_openpgp` |
| `key.c` | key records, generation, import, signing, decryption (BearSSL) |
| `openpgp_priv.h` | what the two share, record ids |

Status: written and host-tested (`tests/host/test_openpgp.c`), never run
on a badge.

Store records, owner `STORE_OWNER_OPENPGP` (0x05):

| Id | Content |
|----|---------|
| 0x01 | configuration: serial number, life cycle, PIN lengths, touch policy, algorithms |
| 0x02 | signature counter |
| 0x03 | fingerprints, CA fingerprints, generation dates |
| 0x04 to 0x08 | name, language, sex, URL, login data |
| 0x09 to 0x0c | private use objects 0101 to 0104 |
| 0x10 to 0x12 | PW1, resetting code, PW3 (`core/pin`) |
| 0x18 to 0x1a | signature, decryption, authentication key |
| 0x20 to 0x25 | three cardholder certificates, two records each |

Static RAM: 8 bytes. No init or tick hook.
