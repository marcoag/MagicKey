#ifndef APPS_U2F_U2F_H
#define APPS_U2F_U2F_H

#include <stdint.h>

/*
 * FIDO U2F (CTAP1): the raw messages REGISTER, AUTHENTICATE and VERSION
 * behind u2f_handle_apdu(), the hook of the CTAPHID transport for MSG.
 * See docs/u2f.md.
 */

/*
 * 1: every badge attests with the key and certificate in u2f_attest.c,
 *    which are published with the source. Sites cannot tell badges apart.
 * 0: the badge attests with the key it made itself (core/fidokey). Every
 *    site sees the same certificate, unique to the badge.
 */
#ifndef U2F_SHARED_ATTESTATION
#define U2F_SHARED_ATTESTATION 1
#endif

/*
 * 1: while the device announces CTAP2 (CTAPHID_CAP_CBOR), a request that
 *    needs the user waits for the button for U2F_UP_BLOCK_MS and sends
 *    KEEPALIVE messages meanwhile.
 * 0: always the classic behaviour: wait U2F_UP_SLICE_MS at most, without
 *    KEEPALIVE, and let the host ask again.
 */
#ifndef U2F_KEEPALIVE
#define U2F_KEEPALIVE 1
#endif

/* Longest wait for the button in one request, without KEEPALIVE */
#ifndef U2F_UP_SLICE_MS
#define U2F_UP_SLICE_MS 1500
#endif

/* The same with KEEPALIVE */
#ifndef U2F_UP_BLOCK_MS
#define U2F_UP_BLOCK_MS 10000
#endif

/*
 * After the user said no, repetitions of the same request are refused
 * without asking, as long as they keep coming at least this often.
 */
#ifndef U2F_DECLINE_HOLD_MS
#define U2F_DECLINE_HOLD_MS 3000
#endif

/* Texts of the questions; up to 6 characters do not scroll */
#define U2F_TEXT_REGISTER "REGISTER?"
#define U2F_TEXT_REGISTER_SHORT "REG?"
#define U2F_TEXT_LOGIN "LOGIN?"

#define U2F_INS_REGISTER 0x01
#define U2F_INS_AUTHENTICATE 0x02
#define U2F_INS_VERSION 0x03

/* P1 of AUTHENTICATE */
#define U2F_AUTH_ENFORCE 0x03 /* ask the user, then sign */
#define U2F_AUTH_CHECK_ONLY 0x07 /* only tell whether the handle is ours */
#define U2F_AUTH_DONT_ENFORCE 0x08 /* sign without asking */

#define U2F_SW_OK 0x9000
#define U2F_SW_WRONG_LENGTH 0x6700
#define U2F_SW_CONDITIONS_NOT_SATISFIED 0x6985 /* user presence needed */
#define U2F_SW_WRONG_DATA 0x6a80 /* not a key handle of this badge */
#define U2F_SW_WRONG_P1P2 0x6a86
#ifndef U2F_SW_INS_NOT_SUPPORTED /* also in transport/ctaphid.h */
#define U2F_SW_INS_NOT_SUPPORTED 0x6d00
#endif
#define U2F_SW_CLA_NOT_SUPPORTED 0x6e00
#define U2F_SW_INTERNAL 0x6f00 /* store or crypto failed */

#define U2F_CHALLENGE_LEN 32
#define U2F_APPID_LEN 32

#if U2F_SHARED_ATTESTATION
#define U2F_ATTEST_KEY_LEN 32
/* Public on purpose, see u2f_attest.c */
extern const uint8_t u2f_attest_key[U2F_ATTEST_KEY_LEN];
extern const uint8_t u2f_attest_cert[];
extern const uint16_t u2f_attest_cert_len;
#endif

#endif /* APPS_U2F_U2F_H */
