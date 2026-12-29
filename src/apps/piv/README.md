# PIV applet

Defines the applet `applet_piv` for the CCID dispatcher: the PIV card
application (NIST SP 800-73-4) with RSA 2048 and P-256 keys in the slots
9A, 9C, 9D, 9E and 82 to 85, its data objects, PIN, PUK and management
key, and the extensions of the common management tools.

[docs/piv.md](../../../docs/piv.md) describes the commands, the defaults,
the limits and how to test. Host-tested only; nothing has run on a badge.

| File | |
|------|-|
| `piv.c` | the applet: selection, PINs, management key, data commands, extensions |
| `piv_key.c` | key slots: generation, import, signature, decryption, ECDH |
| `piv_obj.c` | data objects in the store |
| `piv_tlv.c` | BER-TLV reading and writing |
| `piv_internal.h` | shared declarations and the compile-time options |

- Hooks: `applet_piv`, `piv_init()` (removes records of an unfinished
  object write).
- Store records: owner `STORE_OWNER_PIV`; 0x00 configuration, 0x01 PIN,
  0x02 PUK, 0x03 object directory, 0x10 to 0x27 keys, 0x40 to 0xB7 object
  content. At most about 24.5K.
- Static RAM: 28 bytes. Stack: up to 6.7K (RSA key generation).
- Tests: `tests/host/test_piv.c`.
