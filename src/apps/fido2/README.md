# FIDO2 (CTAP 2.1)

The hook `ctap2_handle_cbor()` of the CTAPHID transport, with
`fido2_init()` and `fido2_tick()`. Full description, design choices, limits
and how to try it: [docs/fido2.md](../../../docs/fido2.md).

Status: written and host-tested (`tests/host/test_fido2*.c`), not yet tried
on a badge.

| File | |
|------|---|
| `fido2.c` | dispatcher, authenticatorGetInfo, authenticatorReset, authenticatorSelection, the question on the display |
| `fido2_cred.c` | authenticatorMakeCredential, authenticatorGetAssertion, authenticatorGetNextAssertion, authenticatorCredentialManagement, discoverable credentials, credProtect, hmac-secret |
| `fido2_pin.c` | authenticatorClientPIN, PIN protocols 1 and 2, the pinUvAuthToken |
| `fido2_cbor.c`, `fido2_cbor.h` | CBOR reader and writer |
| `fido2_priv.h` | what the files share |

Commands: MakeCredential, GetAssertion, GetNextAssertion, GetInfo,
ClientPIN (protocols 1 and 2), Reset, CredentialManagement, Selection.
ES256 only. Extensions hmac-secret and credProtect. Attestation: packed
self attestation.

Store records (`STORE_OWNER_FIDO2`):

| Id | Content |
|----|---------|
| 0x0201 | PIN object (`core/pin`) |
| 0x0202 | secret of hmac-secret |
| 0x0220 to 0x0237 | discoverable credentials, 24 at most |

Credentials that are not discoverable are key handles of `core/fidokey`
and take no record.

Static RAM: 321 bytes (key agreement key, pinUvAuthToken, state of a
getNextAssertion or enumeration in progress). No buffers of its own:
requests are read in place, responses written into the buffer of the
transport.
