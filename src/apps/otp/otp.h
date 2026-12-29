#ifndef APPS_OTP_OTP_H
#define APPS_OTP_OTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/store.h"

/*
 * One-time passwords and static passwords typed as a keyboard: two slots,
 * fired by a long press of KEY1 or KEY2, programmed through a management
 * applet on the CCID interface. docs/otp.md has the details.
 */

#define OTP_SLOTS 2

/* Slot types */
#define OTP_TYPE_EMPTY 0x00
#define OTP_TYPE_STATIC 0x01 /* static password */
#define OTP_TYPE_HOTP 0x02 /* RFC 4226 */
#define OTP_TYPE_AES 0x03 /* 44-character modhex one-time password */
#define OTP_TYPE_HMAC 0x04 /* HMAC-SHA1 challenge-response, applet only */
#define OTP_TYPE_DAMAGED 0xff /* in the status: the record is unreadable */

/* Slot flags */
#define OTP_FLAG_ENTER 0x01 /* press Enter after the code */
#define OTP_FLAG_KEYPAD 0x02 /* HOTP: digits on the numeric keypad */
#define OTP_FLAG_BUTTON 0x04 /* HMAC: ask on the badge for each response */

#define OTP_SECRET_MAX 64
#define OTP_PREFIX_MAX 16
#define OTP_CHALLENGE_MAX 64
#define OTP_HMAC_LEN 20

/* The secret of an OTP_TYPE_AES slot: private id, then the AES-128 key */
#define OTP_AES_UID_LEN 6
#define OTP_AES_KEY_LEN 16
#define OTP_AES_SECRET_LEN (OTP_AES_UID_LEN + OTP_AES_KEY_LEN)
#define OTP_AES_BLOCK_LEN 16
/* Highest usage counter; a slot that reached it types nothing any more */
#define OTP_AES_USE_MAX 0x7fff

/*
 * A slot as sent by the PROGRAM command: 13 bytes, the prefix, the secret.
 * The store record is the same behind a version byte.
 */
#define OTP_WIRE_HEADER 13
#define OTP_WIRE_MAX (OTP_WIRE_HEADER + OTP_PREFIX_MAX + OTP_SECRET_MAX)
#define OTP_RECORD_VERSION 0x01
#define OTP_RECORD_MAX (1 + OTP_WIRE_MAX)

/* Store records */
#define OTP_ID_MAP STORE_ID(STORE_OWNER_OTP, 0x00) /* 1 byte: slots swapped */
#define OTP_ID_SLOT(phys) STORE_ID(STORE_OWNER_OTP, 0x01 + (phys))
#define OTP_ID_ACCESS STORE_ID(STORE_OWNER_OTP, 0x10) /* core/pin object */

#define OTP_OK 0
#define OTP_ERR_EMPTY (-1)
#define OTP_ERR_STORE (-2) /* store failure or unreadable record */
#define OTP_ERR_FULL (-3)
#define OTP_ERR_DATA (-4) /* not a valid slot description */

struct otp_slot {
	uint8_t type;
	uint8_t flags;
	uint8_t digits; /* HOTP: 6 or 8 */
	uint8_t prefix_len;
	uint8_t secret_len;
	/* HOTP: next moving factor. AES: usage counter of the last session */
	uint64_t counter;
	/* HOTP: token identifier, typed as is. AES: public id */
	uint8_t prefix[OTP_PREFIX_MAX];
	uint8_t secret[OTP_SECRET_MAX];
};

/* otp_slot.c: slots are numbered 1 and 2 */
int otp_slot_parse(struct otp_slot *s, const uint8_t *data, size_t len);
int otp_slot_load(uint8_t slot, struct otp_slot *s);
int otp_slot_save(uint8_t slot, const struct otp_slot *s);
int otp_slot_delete(uint8_t slot);
int otp_slot_swap(void);
/* The record (0 or 1) behind a slot, which a swap exchanges */
uint8_t otp_slot_phys(uint8_t slot);

/* otp.c: forgets the session of a record that was programmed or deleted */
void otp_session_reset(uint8_t phys);

/* otp_code.c: the code formats */
void otp_hmac_sha1(const uint8_t *key, size_t key_len, const uint8_t *msg,
		size_t msg_len, uint8_t out[OTP_HMAC_LEN]);
/* Writes digits characters and a NUL */
void otp_hotp(const uint8_t *key, size_t key_len, uint64_t counter,
		uint8_t digits, char *out);
uint16_t otp_crc16(const uint8_t *data, size_t len);
/* Writes 2 * len characters, no NUL */
void otp_modhex(const uint8_t *in, size_t len, char *out);
/* Writes the 32 modhex characters of the encrypted block, no NUL */
void otp_aes_token(const uint8_t key[OTP_AES_KEY_LEN],
		const uint8_t uid[OTP_AES_UID_LEN], uint16_t use, uint32_t ts,
		uint8_t session, uint16_t rnd, char out[2 * OTP_AES_BLOCK_LEN]);

#endif /* APPS_OTP_OTP_H */
