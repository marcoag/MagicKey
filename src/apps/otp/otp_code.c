/* The code formats: HOTP, HMAC-SHA1 and the modhex one-time password. */
#include <string.h>

#include "bearssl.h"

#include "apps/otp/otp.h"
#include "core/wipe.h"

void otp_hmac_sha1(const uint8_t *key, size_t key_len, const uint8_t *msg,
		size_t msg_len, uint8_t out[OTP_HMAC_LEN])
{
	br_hmac_key_context kc;
	br_hmac_context hc;

	br_hmac_key_init(&kc, &br_sha1_vtable, key, key_len);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, msg, msg_len);
	br_hmac_out(&hc, out);
	wipe(&kc, sizeof(kc));
	wipe(&hc, sizeof(hc));
}

/* RFC 4226 */
void otp_hotp(const uint8_t *key, size_t key_len, uint64_t counter,
		uint8_t digits, char *out)
{
	uint8_t msg[8], mac[OTP_HMAC_LEN];
	uint32_t code, mod = 1;
	unsigned off;

	for (int i = 7; i >= 0; i--) {
		msg[i] = counter & 0xff;
		counter >>= 8;
	}
	otp_hmac_sha1(key, key_len, msg, sizeof(msg), mac);

	off = mac[OTP_HMAC_LEN - 1] & 0x0f;
	code = ((uint32_t)(mac[off] & 0x7f) << 24) |
		((uint32_t)mac[off + 1] << 16) |
		((uint32_t)mac[off + 2] << 8) | mac[off + 3];
	for (uint8_t i = 0; i < digits; i++)
		mod *= 10;
	code %= mod;
	for (int i = digits - 1; i >= 0; i--) {
		out[i] = '0' + code % 10;
		code /= 10;
	}
	out[digits] = '\0';
	wipe(mac, sizeof(mac));
}

/* CRC-16 of ISO 13239, without the final inversion */
uint16_t otp_crc16(const uint8_t *data, size_t len)
{
	uint16_t crc = 0xffff;

	while (len--) {
		crc ^= *data++;
		for (int i = 0; i < 8; i++)
			crc = (crc & 1) ? (crc >> 1) ^ 0x8408 : crc >> 1;
	}
	return crc;
}

void otp_modhex(const uint8_t *in, size_t len, char *out)
{
	static const char alphabet[] = "cbdefghijklnrtuv";

	while (len--) {
		*out++ = alphabet[*in >> 4];
		*out++ = alphabet[*in++ & 0x0f];
	}
}

/*
 * The block: private id (6), usage counter (2), timestamp (3), session
 * counter (1), random (2), CRC (2); numbers little-endian. One block of
 * AES-128, so CBC with a zero IV is ECB.
 */
void otp_aes_token(const uint8_t key[OTP_AES_KEY_LEN],
		const uint8_t uid[OTP_AES_UID_LEN], uint16_t use, uint32_t ts,
		uint8_t session, uint16_t rnd, char out[2 * OTP_AES_BLOCK_LEN])
{
	br_aes_ct_cbcenc_keys ctx;
	/* BearSSL reads these as words: keep them aligned */
	_Alignas(uint32_t) uint8_t block[OTP_AES_BLOCK_LEN];
	_Alignas(uint32_t) uint8_t iv[OTP_AES_BLOCK_LEN] = { 0 };
	_Alignas(uint32_t) uint8_t k[OTP_AES_KEY_LEN];
	uint16_t crc;

	memcpy(block, uid, OTP_AES_UID_LEN);
	block[6] = use & 0xff;
	block[7] = use >> 8;
	block[8] = ts & 0xff;
	block[9] = (ts >> 8) & 0xff;
	block[10] = (ts >> 16) & 0xff;
	block[11] = session;
	block[12] = rnd & 0xff;
	block[13] = rnd >> 8;
	crc = ~otp_crc16(block, 14);
	block[14] = crc & 0xff;
	block[15] = crc >> 8;

	memcpy(k, key, sizeof(k));
	br_aes_ct_cbcenc_init(&ctx, k, sizeof(k));
	br_aes_ct_cbcenc_run(&ctx, iv, block, sizeof(block));
	otp_modhex(block, sizeof(block), out);
	wipe(&ctx, sizeof(ctx));
	wipe(k, sizeof(k));
	wipe(block, sizeof(block));
	wipe(iv, sizeof(iv));
}
