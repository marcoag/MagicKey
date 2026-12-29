/*
 * PIV applet, driven through the CCID dispatcher: the test plays the host
 * and sends short, chained and extended command APDUs.
 *
 * The test that generates an RSA 2048 key takes a few seconds; set the
 * environment variable PIV_TEST_SKIP_RSA_GEN to leave it out.
 */
#include <stdlib.h>

#include "bearssl.h"

#include "apps/piv/piv_internal.h"
#include "core/app.h"
#include "core/crypto_rng.h"
#include "core/store.h"
#include "core/time.h"
#include "mock_ui_ext.h"
#include "transport/ccid.h"
#include "test.h"

#define HEADER 10
#define ICC_POWER_ON 0x62
#define XFR_BLOCK 0x6f
#define DATA_BLOCK 0x80

#define ALG_3DES 0x03
#define ALG_RSA 0x07
#define ALG_AES128 0x08
#define ALG_AES192 0x0a
#define ALG_AES256 0x0c
#define ALG_P256 0x11

/* The host side of CCID */

static uint8_t seq_no;
static uint8_t msg[HEADER + CCID_RESP_MAX + 2 + 64];
static int msg_len;
/* Time extension requests seen, and the multiplier of the last one */
static int wtx_count;
static uint8_t wtx_mult;

static void host_send(uint8_t type, const uint8_t *data, size_t len)
{
	static uint8_t out[HEADER + CCID_APDU_MAX + 64];
	size_t total = HEADER + len, off = 0;

	memset(out, 0, HEADER);
	out[0] = type;
	out[1] = len & 0xff;
	out[2] = (len >> 8) & 0xff;
	out[6] = ++seq_no;
	if (len)
		memcpy(out + HEADER, data, len);
	while (total - off >= USB_PACKET_SIZE) {
		mock_usb_host_ccid_send(out + off, USB_PACKET_SIZE);
		off += USB_PACKET_SIZE;
	}
	if (total - off)
		mock_usb_host_ccid_send(out + off, total - off);
}

/* Runs the device and collects its answer; false if there is none */
static bool host_exchange(uint8_t type, const uint8_t *data, size_t len)
{
	uint8_t packet[USB_PACKET_SIZE];
	int n;

	host_send(type, data, len);
	ccid_task();
	msg_len = 0;
	for (;;) {
		n = mock_usb_host_ccid_recv(packet);
		if (n < 0)
			break;
		if (msg_len + n > (int)sizeof(msg))
			return false;
		memcpy(msg + msg_len, packet, n);
		msg_len += n;
		if (n < USB_PACKET_SIZE) {
			/* Time extensions come first; skip them */
			if (msg_len == HEADER && (msg[7] & 0xc0) == 0x80) {
				wtx_count++;
				wtx_mult = msg[8];
				msg_len = 0;
				continue;
			}
			break;
		}
	}
	return msg_len >= HEADER && msg[0] == DATA_BLOCK && msg[6] == seq_no
		&& msg[7] == 0;
}

/* The response data of the last command, without the status word */
static uint8_t rbuf[8192];
static int rlen;

/* One command APDU as it is; returns the status word, 0 on failure */
static uint16_t apdu_raw(const uint8_t *apdu, size_t len)
{
	int n;

	if (!host_exchange(XFR_BLOCK, apdu, len)) {
		CHECK(!"no answer to the APDU");
		return 0;
	}
	n = msg_len - HEADER;
	if (n < 2 || rlen + n - 2 > (int)sizeof(rbuf)) {
		CHECK(!"bad answer to the APDU");
		return 0;
	}
	memcpy(rbuf + rlen, msg + HEADER, n - 2);
	rlen += n - 2;
	return (msg[HEADER + n - 2] << 8) | msg[HEADER + n - 1];
}

/* The same, and fetches the rest of a long response */
static uint16_t apdu(const uint8_t *apdu, size_t len)
{
	uint16_t sw;

	rlen = 0;
	sw = apdu_raw(apdu, len);
	while ((sw >> 8) == 0x61) {
		uint8_t get[5] = { 0x00, 0xc0, 0x00, 0x00, sw & 0xff };

		sw = apdu_raw(get, sizeof(get));
	}
	return sw;
}

/* A command with a short APDU, or an extended one for more data */
static uint16_t cmd(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data,
		size_t len)
{
	static uint8_t buf[CCID_APDU_MAX + 64];
	size_t n = 0;

	buf[n++] = 0x00;
	buf[n++] = ins;
	buf[n++] = p1;
	buf[n++] = p2;
	if (len > 255) {
		buf[n++] = 0x00;
		buf[n++] = len >> 8;
		buf[n++] = len & 0xff;
		memcpy(buf + n, data, len);
		n += len;
		buf[n++] = 0x00;
		buf[n++] = 0x00;
	} else {
		if (len) {
			buf[n++] = len;
			memcpy(buf + n, data, len);
			n += len;
		}
		buf[n++] = 0x00;
	}
	return apdu(buf, n);
}

/*
 * The same command as a chain of short APDUs. A part that is refused
 * ends the chain.
 */
static uint16_t cmd_chained(uint8_t ins, uint8_t p1, uint8_t p2,
		const uint8_t *data, size_t len)
{
	uint8_t buf[5 + 255 + 1];
	size_t off = 0;
	uint16_t sw;

	while (len - off > 255) {
		buf[0] = 0x10;
		buf[1] = ins;
		buf[2] = p1;
		buf[3] = p2;
		buf[4] = 255;
		memcpy(buf + 5, data + off, 255);
		sw = apdu(buf, 5 + 255);
		if (sw != 0x9000)
			return sw;
		CHECK_EQ(rlen, 0);
		off += 255;
	}
	buf[0] = 0x00;
	buf[1] = ins;
	buf[2] = p1;
	buf[3] = p2;
	buf[4] = len - off;
	memcpy(buf + 5, data + off, len - off);
	buf[5 + len - off] = 0x00;
	return apdu(buf, 5 + len - off + 1);
}

static const uint8_t aid[] = {
	0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
};

static uint16_t select_piv(void)
{
	return cmd(0xa4, 0x04, 0x00, aid, 9);
}

/* Starts the transport, powers the card on and selects the applet */
static void start(void)
{
	uint8_t notify[USB_CCID_NOTIFY_SIZE];

	seq_no = 0;
	ccid_init();
	ccid_task();
	(void)mock_usb_host_ccid_recv_notify(notify);
	CHECK(host_exchange(ICC_POWER_ON, NULL, 0));
	CHECK_EQ(select_piv(), 0x9000);
}

/* TLV helpers of the test */

static size_t put_tl(uint8_t *out, uint8_t tag, size_t len)
{
	size_t n = 0;

	out[n++] = tag;
	if (len > 255) {
		out[n++] = 0x82;
		out[n++] = len >> 8;
	} else if (len > 127) {
		out[n++] = 0x81;
	}
	out[n++] = len & 0xff;
	return n;
}

static size_t put_tlv(uint8_t *out, uint8_t tag, const uint8_t *val,
		size_t len)
{
	size_t n = put_tl(out, tag, len);

	if (len)
		memcpy(out + n, val, len);
	return n + len;
}

/* Finds a tag among the objects in buf; NULL if it is not there */
static const uint8_t *find_tlv(const uint8_t *buf, size_t len, uint8_t tag,
		size_t *vlen)
{
	size_t p = 0;

	while (p + 2 <= len) {
		uint8_t t = buf[p++];
		size_t l = buf[p++];

		if (l == 0x81) {
			l = buf[p++];
		} else if (l == 0x82) {
			l = (buf[p] << 8) | buf[p + 1];
			p += 2;
		}
		if (p + l > len)
			return NULL;
		if (t == tag) {
			*vlen = l;
			return buf + p;
		}
		p += l;
	}
	return NULL;
}

/* Data objects */

static uint16_t get_data(uint8_t t1, uint8_t t2, uint8_t t3)
{
	uint8_t d[5] = { 0x5c, 0x03, t1, t2, t3 };

	return cmd(0xcb, 0x3f, 0xff, d, sizeof(d));
}

static uint8_t obj_buf[CCID_APDU_MAX];

static size_t put_data_field(uint8_t t3, const uint8_t *val, size_t len)
{
	size_t n = 0;

	obj_buf[n++] = 0x5c;
	obj_buf[n++] = 0x03;
	obj_buf[n++] = 0x5f;
	obj_buf[n++] = 0xc1;
	obj_buf[n++] = t3;
	n += put_tlv(obj_buf + n, 0x53, val, len);
	return n;
}

static uint16_t put_data(uint8_t t3, const uint8_t *val, size_t len)
{
	size_t n = put_data_field(t3, val, len);

	return cmd(0xdb, 0x3f, 0xff, obj_buf, n);
}

/* True if the last response is tag 53 with exactly this content */
static bool got_object(const uint8_t *val, size_t len)
{
	size_t vlen = 0;
	const uint8_t *v = find_tlv(rbuf, rlen, 0x53, &vlen);
	uint8_t head[4];

	return v && vlen == len && memcmp(v, val, len) == 0
		&& (size_t)rlen == put_tl(head, 0x53, len) + len;
}

static uint8_t blob[4096];

static void fill_blob(uint8_t seed)
{
	for (size_t i = 0; i < sizeof(blob); i++)
		blob[i] = (uint8_t)(i * 13 + (i >> 8) * 7 + seed);
}

/* PINs */

static uint16_t verify(const char *pin)
{
	uint8_t d[8];
	size_t n = strlen(pin);

	memset(d, 0xff, sizeof(d));
	memcpy(d, pin, n > 8 ? 8 : n);
	return cmd(0x20, 0x00, 0x80, d, sizeof(d));
}

static uint16_t pin_status(void)
{
	return cmd(0x20, 0x00, 0x80, NULL, 0);
}

static uint16_t pin_pair(uint8_t ins, uint8_t ref, const char *first,
		const char *second)
{
	uint8_t d[16];

	memset(d, 0xff, sizeof(d));
	memcpy(d, first, strlen(first));
	memcpy(d + 8, second, strlen(second));
	return cmd(ins, 0x00, ref, d, sizeof(d));
}

#define change_pin(old, new) pin_pair(0x24, 0x80, old, new)
#define change_puk(old, new) pin_pair(0x24, 0x81, old, new)
#define unblock_pin(puk, new) pin_pair(0x2c, 0x80, puk, new)

/* Management key */

static const uint8_t default_key[24] = {
	1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
	1, 2, 3, 4, 5, 6, 7, 8,
};

static size_t key_len(uint8_t alg)
{
	return alg == ALG_AES128 ? 16 : alg == ALG_AES256 ? 32 : 24;
}

static size_t block_len(uint8_t alg)
{
	return alg == ALG_3DES || alg == 0x00 ? 8 : 16;
}

static void mgm_crypt(uint8_t alg, const uint8_t *key, uint8_t *block,
		bool encrypt)
{
	uint8_t iv[16] = { 0 };

	if (alg == 0x00)
		alg = ALG_3DES;
	if (alg == ALG_3DES && encrypt) {
		br_des_ct_cbcenc_keys c;

		br_des_ct_cbcenc_init(&c, key, 24);
		br_des_ct_cbcenc_run(&c, iv, block, 8);
	} else if (alg == ALG_3DES) {
		br_des_ct_cbcdec_keys c;

		br_des_ct_cbcdec_init(&c, key, 24);
		br_des_ct_cbcdec_run(&c, iv, block, 8);
	} else if (encrypt) {
		br_aes_ct_cbcenc_keys c;

		br_aes_ct_cbcenc_init(&c, key, key_len(alg));
		br_aes_ct_cbcenc_run(&c, iv, block, 16);
	} else {
		br_aes_ct_cbcdec_keys c;

		br_aes_ct_cbcdec_init(&c, key, key_len(alg));
		br_aes_ct_cbcdec_run(&c, iv, block, 16);
	}
}

/* Mutual authentication as the management tools do it */
static uint16_t auth_mutual(uint8_t alg, const uint8_t *key)
{
	static const uint8_t ask[] = { 0x7c, 0x02, 0x80, 0x00 };
	size_t b = block_len(alg), n = 0;
	uint8_t witness[16], chal[16], d[40];
	uint16_t sw;

	sw = cmd(0x87, alg, 0x9b, ask, sizeof(ask));
	if (sw != 0x9000)
		return sw;
	CHECK_EQ(rlen, 4 + b);
	CHECK_EQ(rbuf[0], 0x7c);
	CHECK_EQ(rbuf[1], b + 2);
	CHECK_EQ(rbuf[2], 0x80);
	CHECK_EQ(rbuf[3], b);
	memcpy(witness, rbuf + 4, b);
	mgm_crypt(alg, key, witness, false);
	for (size_t i = 0; i < b; i++)
		chal[i] = 0xa0 + i;

	d[n++] = 0x7c;
	d[n++] = 2 * b + 4;
	n += put_tlv(d + n, 0x80, witness, b);
	n += put_tlv(d + n, 0x81, chal, b);
	sw = cmd(0x87, alg, 0x9b, d, n);
	if (sw != 0x9000)
		return sw;
	mgm_crypt(alg, key, chal, true);
	CHECK_EQ(rlen, 4 + b);
	CHECK_EQ(rbuf[0], 0x7c);
	CHECK_EQ(rbuf[1], b + 2);
	CHECK_EQ(rbuf[2], 0x82);
	CHECK_EQ(rbuf[3], b);
	CHECK_MEM(rbuf + 4, chal, b);
	return sw;
}

/* Challenge and response, as OpenSC does it */
static uint16_t auth_external(uint8_t alg, const uint8_t *key)
{
	static const uint8_t ask[] = { 0x7c, 0x02, 0x81, 0x00 };
	size_t b = block_len(alg), n = 0;
	uint8_t chal[16], d[24];
	uint16_t sw;

	sw = cmd(0x87, alg, 0x9b, ask, sizeof(ask));
	if (sw != 0x9000)
		return sw;
	CHECK_EQ(rlen, 4 + b);
	CHECK_EQ(rbuf[0], 0x7c);
	CHECK_EQ(rbuf[2], 0x81);
	CHECK_EQ(rbuf[3], b);
	memcpy(chal, rbuf + 4, b);
	mgm_crypt(alg, key, chal, true);
	d[n++] = 0x7c;
	d[n++] = b + 2;
	n += put_tlv(d + n, 0x82, chal, b);
	return cmd(0x87, alg, 0x9b, d, n);
}

static void authenticate(void)
{
	CHECK_EQ(auth_mutual(ALG_3DES, default_key), 0x9000);
}

/* True if the management key is accepted as proven right now */
static bool is_admin(void)
{
	static const uint8_t x[] = { 0x58 };
	uint16_t sw = put_data(0x0c, x, sizeof(x));

	CHECK(sw == 0x9000 || sw == 0x6982);
	return sw == 0x9000;
}

/* Keys */

/* RFC 6979, A.2.5 */
static const uint8_t ec_priv[32] = {
	0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21,
	0x57, 0x67, 0xb1, 0xd6, 0x93, 0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8,
	0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
};
static const uint8_t ec_pub[65] = {
	0x04,
	0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb,
	0x74, 0xc6, 0x35, 0x6d, 0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61,
	0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6,
	0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9,
	0xe9, 0x56, 0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e,
	0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99,
};
/* Its signature over SHA-256("sample"), r and s */
static const uint8_t ec_sample_sig[64] = {
	0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd,
	0x9c, 0xd4, 0x5e, 0x81, 0xd6, 0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa,
	0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16,
	0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7,
	0xa1, 0xb6, 0xe2, 0x9f, 0x65, 0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf,
	0xf4, 0x06, 0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8,
};

/* An RSA 2048 key made for this test, e = 65537 */
static const uint8_t rsa_n[256] = {
	0xd2, 0xec, 0x69, 0xca, 0x5d, 0x18, 0x1a, 0x17, 0x0b, 0x35, 0xa1, 0x6b,
	0xed, 0x32, 0xf8, 0xe9, 0xb3, 0x6c, 0xad, 0xc7, 0x38, 0x1d, 0x51, 0x91,
	0x2b, 0x64, 0x6f, 0x5c, 0x7c, 0xe2, 0x38, 0x76, 0xc9, 0x97, 0x87, 0x55,
	0x12, 0x11, 0x4a, 0xd2, 0x2d, 0x80, 0x6e, 0x57, 0x96, 0xf8, 0x3e, 0xab,
	0x31, 0x24, 0x61, 0xe3, 0x5b, 0x2a, 0xbb, 0x96, 0xde, 0xe9, 0x5e, 0xfc,
	0x62, 0x10, 0x00, 0xfb, 0x82, 0xaa, 0x78, 0x1a, 0x5e, 0x65, 0x5e, 0x9b,
	0x14, 0xee, 0x26, 0x32, 0x2d, 0x1a, 0x59, 0x07, 0x4c, 0x77, 0xe9, 0x01,
	0xa0, 0x2b, 0xc9, 0xa3, 0xaf, 0xb0, 0x3b, 0x5f, 0xfb, 0xc4, 0x50, 0xe5,
	0xd3, 0x4b, 0x24, 0x5a, 0x10, 0x56, 0x95, 0x7a, 0x1c, 0xa5, 0x3a, 0x3a,
	0x28, 0x53, 0xe9, 0x27, 0xa8, 0xae, 0x15, 0x27, 0x51, 0x10, 0x05, 0x08,
	0x7e, 0x16, 0x1f, 0x7f, 0xc0, 0xc0, 0x40, 0xa2, 0x5d, 0xa4, 0x41, 0xa2,
	0xb1, 0x9f, 0x75, 0x7f, 0xb2, 0xac, 0x62, 0x39, 0x43, 0x98, 0xeb, 0xf0,
	0x73, 0x31, 0xc5, 0xbf, 0x80, 0xf2, 0x87, 0x85, 0xd1, 0xf4, 0x6e, 0x3d,
	0x1d, 0x27, 0x10, 0x7b, 0xf2, 0x92, 0x9c, 0x5c, 0xd6, 0x3c, 0x6e, 0x87,
	0x2a, 0x80, 0x85, 0x4b, 0x8c, 0xaf, 0xcd, 0xc7, 0x07, 0x75, 0x0a, 0x89,
	0x95, 0xd9, 0x9d, 0x50, 0x0d, 0x0f, 0x3d, 0x6f, 0x98, 0xee, 0xbc, 0x24,
	0xa7, 0xb4, 0x0d, 0x71, 0x3e, 0xbc, 0x75, 0x29, 0xee, 0x28, 0x35, 0x02,
	0xfd, 0x1f, 0xcc, 0x91, 0x94, 0x80, 0xc3, 0xe6, 0x36, 0x1c, 0xa2, 0x78,
	0x28, 0xc5, 0x9a, 0xd9, 0x3d, 0xb4, 0x7d, 0xab, 0x4c, 0xb6, 0x88, 0x0d,
	0x9a, 0xdf, 0x65, 0x95, 0x56, 0xa1, 0xef, 0xa5, 0xfc, 0x38, 0x67, 0xaf,
	0x79, 0xe5, 0x2c, 0x78, 0x66, 0xdf, 0x1e, 0xe9, 0xc2, 0x8b, 0xa1, 0x9e,
	0x8a, 0xe4, 0x2b, 0x6f,
};

static const uint8_t rsa_p[128] = {
	0xfc, 0x19, 0xa9, 0xd7, 0x93, 0xe2, 0xe7, 0xf4, 0xa8, 0xe7, 0x85, 0x11,
	0x3a, 0xac, 0x89, 0xf6, 0x82, 0x30, 0xd9, 0x42, 0x1c, 0xa9, 0x0a, 0x81,
	0x8b, 0x00, 0x8e, 0xda, 0x1c, 0x60, 0x05, 0xfc, 0xf6, 0x92, 0x6f, 0x6e,
	0xec, 0x7b, 0x5f, 0x2a, 0x05, 0xe8, 0x77, 0x42, 0x6c, 0x5c, 0x99, 0xfc,
	0x04, 0x67, 0x09, 0x2c, 0x1b, 0xde, 0xf9, 0x24, 0x63, 0x7b, 0xc7, 0xe8,
	0x54, 0x3a, 0xf2, 0xae, 0xfe, 0x87, 0x37, 0x84, 0xe9, 0x37, 0xe6, 0x83,
	0x83, 0x8a, 0x27, 0x02, 0x34, 0x8c, 0x97, 0xbb, 0x5e, 0x2f, 0x33, 0x70,
	0xa2, 0x85, 0x83, 0x04, 0xc6, 0xa3, 0xa1, 0x32, 0x9d, 0xd5, 0xa4, 0x39,
	0xb4, 0x67, 0xbc, 0x99, 0xe4, 0x54, 0x2e, 0xc5, 0x88, 0x6d, 0xe1, 0x40,
	0x54, 0x7b, 0xf1, 0x33, 0x3c, 0x0b, 0x86, 0xab, 0x0a, 0x2b, 0xcc, 0x1a,
	0xd4, 0xa5, 0xd8, 0x50, 0xd1, 0xbc, 0x6b, 0x03,
};

static const uint8_t rsa_q[128] = {
	0xd6, 0x2f, 0xaf, 0xc7, 0x77, 0xa9, 0x88, 0x0a, 0x0e, 0x13, 0x26, 0xd4,
	0x62, 0xe4, 0x35, 0x5b, 0xda, 0x36, 0xb2, 0x18, 0x1f, 0x9d, 0x02, 0xa4,
	0x0c, 0x69, 0x5e, 0x05, 0xc0, 0x79, 0x76, 0x38, 0x48, 0xc8, 0x1a, 0xa6,
	0xbf, 0x9b, 0x9c, 0x40, 0x60, 0x65, 0x08, 0x59, 0x87, 0xae, 0x00, 0xfd,
	0x4b, 0x91, 0xbd, 0x8a, 0x4b, 0x8b, 0xad, 0xb5, 0x0d, 0xc2, 0xea, 0xfd,
	0x5f, 0x92, 0x15, 0xc0, 0x3a, 0xba, 0xb8, 0x79, 0x56, 0x5e, 0x21, 0x1d,
	0xfa, 0x9d, 0xe8, 0xf0, 0x5d, 0xab, 0x88, 0x50, 0xe7, 0xed, 0xf7, 0x23,
	0x74, 0x96, 0x74, 0xfb, 0xee, 0x38, 0x55, 0x00, 0x83, 0x5f, 0x2d, 0xfc,
	0xd8, 0x30, 0xde, 0xc5, 0xd7, 0x42, 0xbf, 0x9b, 0x3a, 0xd3, 0x36, 0xcf,
	0x1a, 0x1e, 0xf2, 0x8a, 0xb1, 0xb5, 0x5e, 0xb6, 0x01, 0x89, 0x2f, 0x26,
	0x4c, 0xd0, 0x94, 0xb3, 0x09, 0xdc, 0x3c, 0x25,
};

static const uint8_t rsa_dp[128] = {
	0x57, 0x8c, 0xf2, 0x17, 0x14, 0x1c, 0xf1, 0x41, 0x5e, 0x87, 0x49, 0x07,
	0x3a, 0xc1, 0x41, 0x08, 0x83, 0x1e, 0x43, 0xd5, 0x59, 0xee, 0xba, 0xdf,
	0x52, 0x4e, 0xd7, 0x4d, 0x98, 0x1d, 0x20, 0xf7, 0x41, 0x0a, 0x89, 0xf8,
	0x93, 0xd8, 0x24, 0xac, 0x8b, 0x70, 0xb8, 0x3a, 0x31, 0x37, 0xd7, 0xa2,
	0x56, 0x45, 0x12, 0x42, 0x67, 0x4b, 0x80, 0x6a, 0xca, 0xc1, 0xea, 0x23,
	0x1d, 0x5d, 0x7b, 0x7a, 0x9a, 0x9a, 0x8b, 0x05, 0x75, 0x99, 0x1c, 0x4d,
	0x00, 0x19, 0xb2, 0x82, 0x69, 0x8d, 0x8a, 0x04, 0x60, 0x29, 0x34, 0x4c,
	0x21, 0xa5, 0x0c, 0x63, 0x54, 0x38, 0xef, 0x7a, 0x8c, 0xa5, 0xed, 0x6a,
	0xbc, 0xe4, 0x69, 0xf3, 0x68, 0x00, 0x74, 0x5d, 0xd5, 0x8b, 0x93, 0x76,
	0xab, 0xe0, 0x7f, 0x5b, 0xb3, 0xb6, 0xad, 0x06, 0x29, 0x7a, 0x1c, 0x60,
	0x15, 0x09, 0xa3, 0x9e, 0x2d, 0xb8, 0xa9, 0xd1,
};

static const uint8_t rsa_dq[128] = {
	0x08, 0x33, 0xff, 0x59, 0x76, 0x5d, 0xc9, 0xd6, 0x08, 0xbf, 0xf7, 0x06,
	0xbf, 0x5a, 0xda, 0x28, 0x50, 0x6d, 0x33, 0xd8, 0xf4, 0xad, 0x00, 0xc2,
	0xe3, 0xae, 0xcd, 0x69, 0x0e, 0xfc, 0x17, 0xe9, 0x03, 0xf0, 0x96, 0x04,
	0xb8, 0xe5, 0xee, 0xd0, 0x10, 0x61, 0x0e, 0x36, 0xcf, 0x99, 0x7c, 0x74,
	0x37, 0x06, 0xb7, 0xe9, 0xaa, 0x07, 0x09, 0x7a, 0x1b, 0xb2, 0xd1, 0x69,
	0x2e, 0xd5, 0xdb, 0x7b, 0x67, 0x44, 0x6b, 0x78, 0x4a, 0x34, 0x84, 0xb4,
	0x2f, 0x3b, 0x09, 0x06, 0xdb, 0xaf, 0x8c, 0x22, 0xfd, 0x1f, 0x02, 0x0e,
	0x1b, 0x92, 0xff, 0x9b, 0xfe, 0x7d, 0xad, 0xd3, 0xbd, 0x34, 0x52, 0x00,
	0x93, 0x0f, 0x1c, 0x19, 0x1b, 0xab, 0x74, 0xc7, 0x2f, 0x33, 0x93, 0xaf,
	0xce, 0xe2, 0x4c, 0x8b, 0xbf, 0x4e, 0xa0, 0xf7, 0xfb, 0x8b, 0x13, 0x81,
	0x36, 0x03, 0xef, 0x0e, 0x04, 0x5c, 0xa8, 0xf9,
};

static const uint8_t rsa_qinv[128] = {
	0x7a, 0x23, 0x71, 0x04, 0x16, 0xeb, 0xab, 0x94, 0x77, 0xed, 0x5b, 0x90,
	0x8b, 0xfc, 0x2d, 0x6c, 0x93, 0xfe, 0x4c, 0xa5, 0xcc, 0x23, 0xe2, 0x76,
	0x91, 0x71, 0x73, 0x00, 0xbe, 0x66, 0xfc, 0xf0, 0x25, 0xfa, 0xe0, 0xe5,
	0x96, 0xed, 0x04, 0x35, 0xcb, 0xac, 0x51, 0x81, 0xa5, 0xf4, 0xf0, 0x1b,
	0x61, 0xe4, 0x4e, 0xf1, 0x49, 0x04, 0xe3, 0x02, 0x90, 0x38, 0xee, 0xbb,
	0x20, 0x1b, 0x7c, 0xf3, 0x79, 0xcd, 0x10, 0x2f, 0x85, 0xe4, 0x25, 0x41,
	0xdd, 0xa4, 0x2b, 0xe3, 0x50, 0x6b, 0x37, 0xa6, 0x26, 0x73, 0x7b, 0x75,
	0x7d, 0x95, 0x55, 0xe7, 0x50, 0x5e, 0xc6, 0xfb, 0xbf, 0x23, 0x46, 0x2c,
	0x26, 0x1b, 0xf2, 0xbe, 0xa5, 0xac, 0x11, 0xe3, 0x36, 0x89, 0x3a, 0x35,
	0xb2, 0x41, 0xe1, 0x95, 0xaa, 0x22, 0x98, 0xe9, 0xaa, 0x0f, 0xf1, 0xc3,
	0xab, 0x08, 0x09, 0xa6, 0xf2, 0xcb, 0x70, 0x11,
};

static uint8_t key_buf[1024];

static uint16_t import_ec(uint8_t slot, const uint8_t *scalar, size_t len,
		int pin_policy, int touch_policy)
{
	size_t n = put_tlv(key_buf, 0x06, scalar, len);
	uint8_t v;

	if (pin_policy >= 0) {
		v = pin_policy;
		n += put_tlv(key_buf + n, 0xaa, &v, 1);
	}
	if (touch_policy >= 0) {
		v = touch_policy;
		n += put_tlv(key_buf + n, 0xab, &v, 1);
	}
	return cmd(0xfe, ALG_P256, slot, key_buf, n);
}

static size_t rsa_import_field(const uint8_t *dq, int touch_policy)
{
	size_t n = 0;
	uint8_t v = touch_policy;

	n += put_tlv(key_buf + n, 0x01, rsa_p, 128);
	n += put_tlv(key_buf + n, 0x02, rsa_q, 128);
	n += put_tlv(key_buf + n, 0x03, rsa_dp, 128);
	n += put_tlv(key_buf + n, 0x04, dq, 128);
	n += put_tlv(key_buf + n, 0x05, rsa_qinv, 128);
	if (touch_policy >= 0)
		n += put_tlv(key_buf + n, 0xab, &v, 1);
	return n;
}

static uint16_t import_rsa(uint8_t slot, int touch_policy)
{
	size_t n = rsa_import_field(rsa_dq, touch_policy);

	return cmd_chained(0xfe, ALG_RSA, slot, key_buf, n);
}

static uint16_t generate(uint8_t slot, uint8_t alg)
{
	uint8_t d[5] = { 0xac, 0x03, 0x80, 0x01, alg };

	return cmd(0x47, 0x00, slot, d, sizeof(d));
}

static uint8_t ga_buf[600];

/* GENERAL AUTHENTICATE: empty response, and the input under tag */
static uint16_t ga(uint8_t alg, uint8_t slot, uint8_t tag,
		const uint8_t *in, size_t len, bool chained)
{
	uint8_t inner[300];
	size_t n = 0, m;

	inner[n++] = 0x82;
	inner[n++] = 0x00;
	n += put_tlv(inner + n, tag, in, len);
	m = put_tlv(ga_buf, 0x7c, inner, n);
	if (chained)
		return cmd_chained(0x87, alg, slot, ga_buf, m);
	return cmd(0x87, alg, slot, ga_buf, m);
}

static uint16_t sign(uint8_t alg, uint8_t slot, const uint8_t *in, size_t len)
{
	return ga(alg, slot, 0x81, in, len, false);
}

/* The content of tag 82 in the template of the last response */
static const uint8_t *ga_result(size_t *len)
{
	size_t tlen = 0;
	const uint8_t *t = find_tlv(rbuf, rlen, 0x7c, &tlen);
	const uint8_t *v;

	*len = 0;
	if (!t || (t - rbuf) + tlen != (size_t)rlen)
		return NULL;
	v = find_tlv(t, tlen, 0x82, len);
	if (!v || (size_t)(v - t) + *len != tlen)
		return NULL;
	return v;
}

static bool ecdsa_ok(const uint8_t *pub, const uint8_t *hash, size_t hash_len,
		const uint8_t *sig, size_t sig_len)
{
	br_ec_public_key pk = {
		.curve = BR_EC_secp256r1,
		.q = (unsigned char *)pub,
		.qlen = 65,
	};

	return br_ecdsa_i31_vrfy_asn1(&br_ec_p256_m31, hash, hash_len, &pk,
			sig, sig_len) == 1;
}

/* A block as PKCS#1 v1.5 puts it together for a signature */
static void rsa_block(uint8_t block[256], uint8_t seed)
{
	memset(block, 0xff, 256);
	block[0] = 0x00;
	block[1] = 0x01;
	block[223] = 0x00;
	for (int i = 224; i < 256; i++)
		block[i] = seed + i;
}

/* True if out is what the private key of (n, 65537) makes of block */
static bool rsa_ok(const uint8_t *n, const uint8_t *block, const uint8_t *out)
{
	static const uint8_t e[] = { 0x01, 0x00, 0x01 };
	br_rsa_public_key pk = {
		.n = (unsigned char *)n,
		.nlen = 256,
		.e = (unsigned char *)e,
		.elen = sizeof(e),
	};
	uint8_t x[256];

	memcpy(x, out, 256);
	return br_rsa_i31_public(x, 256, &pk) == 1
		&& memcmp(x, block, 256) == 0;
}

static void sample_hash(uint8_t hash[32])
{
	br_sha256_context c;

	br_sha256_init(&c);
	br_sha256_update(&c, "sample", 6);
	br_sha256_out(&c, hash);
}

/* Selection */

TEST(select_response)
{
	static const uint8_t expect[] = {
		0x61, 0x28, 0x4f, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
		0x79, 0x07, 0x4f, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08,
		0xac, 0x15, 0x80, 0x01, 0x03, 0x80, 0x01, 0x08, 0x80, 0x01,
		0x0a, 0x80, 0x01, 0x0c, 0x80, 0x01, 0x07, 0x80, 0x01, 0x11,
		0x06, 0x01, 0x00,
	};

	start();
	CHECK_EQ(rlen, sizeof(expect));
	CHECK_MEM(rbuf, expect, sizeof(expect));
	/* By RID, and by the full AID with its version */
	CHECK_EQ(cmd(0xa4, 0x04, 0x00, aid, 5), 0x9000);
	CHECK_EQ(rlen, sizeof(expect));
	CHECK_EQ(cmd(0xa4, 0x04, 0x00, aid, 11), 0x9000);
	CHECK_MEM(rbuf, expect, sizeof(expect));
}

TEST(select_other_names)
{
	uint8_t other[11];

	start();
	/* Another version is the same application */
	memcpy(other, aid, sizeof(aid));
	other[9] = 0x02;
	CHECK_EQ(cmd(0xa4, 0x04, 0x00, other, 11), 0x9000);
	/* Another application of the same RID is not */
	memcpy(other, aid, sizeof(aid));
	other[7] = 0x20;
	CHECK_EQ(cmd(0xa4, 0x04, 0x00, other, 9), 0x6a82);
	other[0] = 0xa1;
	CHECK_EQ(cmd(0xa4, 0x04, 0x00, other, 5), 0x6a82);
}

TEST(unknown_commands)
{
	static const uint8_t prop[] = { 0x80, 0xcb, 0x3f, 0xff, 0x00 };

	start();
	CHECK_EQ(cmd(0x12, 0x00, 0x00, NULL, 0), 0x6d00);
	CHECK_EQ(cmd(0xf9, 0x00, 0x9a, NULL, 0), 0x6d00);
	CHECK_EQ(apdu(prop, sizeof(prop)), 0x6e00);
}

/* Data objects */

TEST(default_chuid_and_ccc)
{
	uint8_t guid[16], zero[16] = { 0 };
	size_t len = 0;
	const uint8_t *obj, *v;

	start();
	CHECK_EQ(get_data(0x5f, 0xc1, 0x02), 0x9000);
	obj = find_tlv(rbuf, rlen, 0x53, &len);
	CHECK(obj != NULL);
	CHECK_EQ(len, 59);
	CHECK_EQ(rlen, 61);
	v = find_tlv(obj, len, 0x30, &len);
	CHECK(v != NULL && len == 25);
	len = 59;
	v = find_tlv(obj, len, 0x34, &len);
	CHECK(v != NULL && len == 16);
	if (!v)
		return;
	memcpy(guid, v, 16);
	CHECK(memcmp(guid, zero, 16) != 0);
	CHECK(find_tlv(obj, 59, 0x35, &len) != NULL && len == 8);
	CHECK(find_tlv(obj, 59, 0x3e, &len) != NULL && len == 0);
	CHECK(find_tlv(obj, 59, 0xfe, &len) != NULL && len == 0);

	CHECK_EQ(get_data(0x5f, 0xc1, 0x07), 0x9000);
	obj = find_tlv(rbuf, rlen, 0x53, &len);
	CHECK(obj != NULL);
	CHECK_EQ(len, 51);
	v = find_tlv(obj, 51, 0xf0, &len);
	CHECK(v != NULL && len == 21);
	if (v)
		CHECK(memcmp(v + 7, zero, 14) != 0);
	CHECK(find_tlv(obj, 51, 0xfe, &len) != NULL && len == 0);

	/* The same after selecting again, another on another badge */
	CHECK_EQ(select_piv(), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x02), 0x9000);
	CHECK_MEM(rbuf + 2 + 29, guid, 16);
	mock_reset();
	start();
	CHECK_EQ(get_data(0x5f, 0xc1, 0x02), 0x9000);
	CHECK(memcmp(rbuf + 2 + 29, guid, 16) != 0);
}

TEST(discovery_object)
{
	static const uint8_t tag[] = { 0x5c, 0x01, 0x7e };
	static const uint8_t expect[] = {
		0x7e, 0x12, 0x4f, 0x0b, 0xa0, 0x00, 0x00, 0x03, 0x08, 0x00,
		0x00, 0x10, 0x00, 0x01, 0x00, 0x5f, 0x2f, 0x02, 0x40, 0x00,
	};

	start();
	CHECK_EQ(cmd(0xcb, 0x3f, 0xff, tag, sizeof(tag)), 0x9000);
	CHECK_EQ(rlen, sizeof(expect));
	CHECK_MEM(rbuf, expect, sizeof(expect));
	/* It cannot be written */
	authenticate();
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, expect, sizeof(expect)), 0x6a81);
}

TEST(absent_and_unknown_objects)
{
	static const uint8_t bit[] = { 0x5c, 0x02, 0x7f, 0x61 };

	start();
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x6a82); /* empty slot */
	CHECK_EQ(get_data(0x5f, 0xc1, 0x0c), 0x6a82);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x08), 0x6a82); /* not kept here */
	CHECK_EQ(get_data(0x5f, 0xc1, 0x23), 0x6a82);
	CHECK_EQ(get_data(0x5f, 0xc2, 0x02), 0x6a82);
	CHECK_EQ(cmd(0xcb, 0x3f, 0xff, bit, sizeof(bit)), 0x6a82);
	/* Retired slots beyond the ones that exist */
	CHECK_EQ(get_data(0x5f, 0xc1, 0x0d + PIV_RETIRED_SLOTS), 0x6a82);
	authenticate();
	fill_blob(1);
	CHECK_EQ(put_data(0x0d + PIV_RETIRED_SLOTS, blob, 10), 0x6a82);
	CHECK_EQ(put_data(0x0d + PIV_RETIRED_SLOTS - 1, blob, 10), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x0d + PIV_RETIRED_SLOTS - 1), 0x9000);
	CHECK(got_object(blob, 10));
}

TEST(put_data_needs_management_key)
{
	start();
	fill_blob(2);
	CHECK_EQ(put_data(0x05, blob, 100), 0x6982);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x6a82);
	/* The PIN does not help */
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(put_data(0x05, blob, 100), 0x6982);
	authenticate();
	CHECK_EQ(put_data(0x05, blob, 100), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x9000);
	CHECK(got_object(blob, 100));
	/* A response of 128 to 255 bytes has a two-byte length */
	CHECK_EQ(put_data(0x05, blob, 200), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x9000);
	CHECK(got_object(blob, 200));
	CHECK_EQ(rbuf[1], 0x81);
}

TEST(chunked_certificate)
{
	uint8_t part[PIV_OBJ_CHUNK + 1];
	uint16_t first = PIV_ID(PIV_REC_OBJ + 4 * 2);
	size_t n;

	start();
	authenticate();
	fill_blob(3);
	/* 1900 bytes, sent as a chain of short commands */
	n = put_data_field(0x05, blob, 1900);
	CHECK_EQ(cmd_chained(0xdb, 0x3f, 0xff, obj_buf, n), 0x9000);
	CHECK_EQ(store_read(first, part, sizeof(part)), PIV_OBJ_CHUNK);
	CHECK_MEM(part, blob, PIV_OBJ_CHUNK);
	CHECK_EQ(store_read(first + 1, part, sizeof(part)), 900);
	CHECK_MEM(part, blob + PIV_OBJ_CHUNK, 900);
	CHECK_EQ(store_read(first + 2, NULL, 0), STORE_ERR_NOT_FOUND);
	/* Read back in pieces of 256 bytes with GET RESPONSE */
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x9000);
	CHECK(got_object(blob, 1900));

	/* Replaced by an extended command */
	fill_blob(4);
	CHECK_EQ(put_data(0x05, blob, 1777), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x9000);
	CHECK(got_object(blob, 1777));
	/* Read with an extended command, in one piece */
	{
		static const uint8_t ext[] = {
			0x00, 0xcb, 0x3f, 0xff, 0x00, 0x00, 0x05,
			0x5c, 0x03, 0x5f, 0xc1, 0x05, 0x00, 0x00,
		};

		rlen = 0;
		CHECK_EQ(apdu_raw(ext, sizeof(ext)), 0x9000);
		CHECK(got_object(blob, 1777));
	}

	/* A shorter one leaves no record behind */
	CHECK_EQ(put_data(0x05, blob, 300), 0x9000);
	CHECK_EQ(store_read(first, part, sizeof(part)), 300);
	CHECK_EQ(store_read(first + 1, NULL, 0), STORE_ERR_NOT_FOUND);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x9000);
	CHECK(got_object(blob, 300));

	/* Empty content removes the object */
	CHECK_EQ(put_data(0x05, blob, 0), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x6a82);
	CHECK_EQ(store_read(first, NULL, 0), STORE_ERR_NOT_FOUND);
}

TEST(largest_object)
{
	size_t n;

	start();
	authenticate();
	fill_blob(5);
	CHECK_EQ(PIV_OBJ_MAX, 2039);
	CHECK_EQ(put_data(0x0a, blob, PIV_OBJ_MAX), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x0a), 0x9000);
	CHECK(got_object(blob, PIV_OBJ_MAX));
	CHECK_EQ(store_read(PIV_ID(PIV_REC_OBJ + 4 * 3 + 2), NULL, 0),
			STORE_ERR_SIZE);
	/* One byte more does not fit a command */
	fill_blob(6);
	n = put_data_field(0x0a, blob, PIV_OBJ_MAX + 1);
	CHECK_EQ(cmd_chained(0xdb, 0x3f, 0xff, obj_buf, n), 0x6700);
	fill_blob(5);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x0a), 0x9000);
	CHECK(got_object(blob, PIV_OBJ_MAX));
}

TEST(object_budget)
{
	static const uint8_t tags[] = {
		0x05, 0x0a, 0x0b, 0x01, 0x0c, 0x06, 0x0d, 0x0e,
	};
	static const uint8_t vendor[] = { 0x5c, 0x03, 0x5f, 0xff, 0x00, 0x53,
		0x03, 0x01, 0x02, 0x03 };
	size_t total = 59 + 51;

	start();
	authenticate();
	fill_blob(7);
	for (size_t i = 0; i < sizeof(tags); i++) {
		uint16_t sw = put_data(tags[i], blob + i, PIV_OBJ_MAX);

		if (total + PIV_OBJ_MAX <= PIV_OBJ_BUDGET) {
			CHECK_EQ(sw, 0x9000);
			total += PIV_OBJ_MAX;
		} else {
			CHECK_EQ(sw, 0x6a84);
			CHECK_EQ(i, 7);
			CHECK_EQ(get_data(0x5f, 0xc1, tags[i]), 0x6a82);
		}
	}
	CHECK_EQ(total, 59 + 51 + 7 * 2039);
	/* What is left can still be used, to the byte */
	CHECK_EQ(put_data(0x0e, blob, PIV_OBJ_BUDGET - total + 1), 0x6a84);
	CHECK_EQ(put_data(0x0e, blob, PIV_OBJ_BUDGET - total), 0x9000);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, vendor, sizeof(vendor)), 0x6a84);
	/* Replacing counts the difference only */
	CHECK_EQ(put_data(0x05, blob, PIV_OBJ_MAX), 0x9000);
	CHECK_EQ(put_data(0x05, blob, PIV_OBJ_MAX - 3), 0x9000);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, vendor, sizeof(vendor)), 0x9000);
	for (size_t i = 1; i < 7; i++) {
		CHECK_EQ(get_data(0x5f, 0xc1, tags[i]), 0x9000);
		CHECK(got_object(blob + i, PIV_OBJ_MAX));
	}
	CHECK_EQ(get_data(0x5f, 0xff, 0x00), 0x9000);
	CHECK(got_object(vendor + 7, 3));
}

TEST(object_access_rules)
{
	start();
	authenticate();
	fill_blob(8);
	CHECK_EQ(put_data(0x09, blob, 40), 0x9000); /* printed information */
	CHECK_EQ(put_data(0x06, blob, 50), 0x9000); /* security object */
	CHECK_EQ(put_data(0x0c, blob, 20), 0x9000); /* key history */
	CHECK_EQ(put_data(0x01, blob, 60), 0x9000); /* certificate 9E */

	/* A new session: no PIN, no management key */
	CHECK_EQ(select_piv(), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x02), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x07), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x06), 0x9000);
	CHECK(got_object(blob, 50));
	CHECK_EQ(get_data(0x5f, 0xc1, 0x0c), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x01), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x09), 0x6982);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x09), 0x9000);
	CHECK(got_object(blob, 40));
	/* Logging out closes it again */
	CHECK_EQ(cmd(0x20, 0xff, 0x80, NULL, 0), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x09), 0x6982);
}

TEST(malformed_data_commands)
{
	static const uint8_t bad[][12] = {
		{ 4, 0x5c, 0x03, 0x5f, 0xc1 }, /* tag list cut short */
		{ 6, 0x5c, 0x03, 0x5f, 0xc1, 0x02, 0x00 }, /* trailing byte */
		{ 5, 0x5d, 0x03, 0x5f, 0xc1, 0x02 }, /* not a tag list */
		{ 6, 0x5c, 0x84, 0x00, 0x00, 0x00, 0x03 }, /* long length */
		{ 3, 0x5c, 0x80, 0x5f }, /* indefinite length */
		{ 2, 0x5c, 0x00 }, /* empty tag list */
	};
	static const uint8_t no_value[] = { 0x5c, 0x03, 0x5f, 0xc1, 0x05 };
	static const uint8_t beyond[] = { 0x5c, 0x03, 0x5f, 0xc1, 0x05, 0x53,
		0x05, 0x01, 0x02 };
	static const uint8_t trailing[] = { 0x5c, 0x03, 0x5f, 0xc1, 0x05, 0x53,
		0x01, 0x01, 0x02 };
	static const uint8_t other[] = { 0x5c, 0x03, 0x5f, 0xc1, 0x05, 0x54,
		0x01, 0x01 };
	static const uint8_t good[] = { 0x5c, 0x03, 0x5f, 0xc1, 0x05, 0x53,
		0x01, 0x01 };

	start();
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		uint16_t sw = cmd(0xcb, 0x3f, 0xff, bad[i] + 1, bad[i][0]);

		CHECK(sw == 0x6a80 || sw == 0x6a82);
		CHECK_EQ(rlen, 0);
	}
	CHECK_EQ(cmd(0xcb, 0x3f, 0xff, NULL, 0), 0x6a80);
	CHECK_EQ(cmd(0xcb, 0x00, 0x00, good, 5), 0x6a86);
	CHECK_EQ(cmd(0xcb, 0x3f, 0x00, good, 5), 0x6a86);

	authenticate();
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, no_value, sizeof(no_value)), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, beyond, sizeof(beyond)), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, trailing, sizeof(trailing)), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, other, sizeof(other)), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, NULL, 0), 0x6a80);
	/* An indefinite length is not 128 bytes of content */
	memcpy(obj_buf, good, 6);
	obj_buf[6] = 0x80;
	memset(obj_buf + 7, 0x33, 128);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, obj_buf, 7 + 128), 0x6a80);
	obj_buf[6] = 0x83;
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, obj_buf, 7 + 131), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0x00, good, sizeof(good)), 0x6a86);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x6a82);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, good, sizeof(good)), 0x9000);
}

/* A write that loses power leaves the old object, the new one or none */
TEST(object_write_power_cut)
{
	uint8_t chuid[61];
	uint32_t ops;
	int absent = 0, old = 0, new = 0;

	start();
	authenticate();
	fill_blob(9);
	CHECK_EQ(put_data(0x05, blob, 1900), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x02), 0x9000);
	memcpy(chuid, rbuf, sizeof(chuid));
	mock_flash_save();
	ops = mock_flash_ops();
	CHECK_EQ(put_data(0x05, blob + 1000, 1800), 0x9000);
	ops = mock_flash_ops() - ops;
	CHECK(ops > 10);

	for (uint32_t i = 0; i < ops; i++) {
		uint16_t sw;

		mock_flash_restore();
		store_init();
		start();
		authenticate();
		mock_flash_cut_after(i, i % 3);
		(void)put_data(0x05, blob + 1000, 1800);
		CHECK(mock_flash_is_off());
		mock_flash_power_on();
		store_init();
		piv_init();
		start();
		sw = get_data(0x5f, 0xc1, 0x05);
		if (sw == 0x6a82) {
			absent++;
		} else {
			CHECK_EQ(sw, 0x9000);
			if (got_object(blob, 1900))
				old++;
			else if (got_object(blob + 1000, 1800))
				new++;
			else
				CHECK(!"mixed object");
		}
		CHECK_EQ(get_data(0x5f, 0xc1, 0x02), 0x9000);
		CHECK_EQ(rlen, sizeof(chuid));
		CHECK_MEM(rbuf, chuid, sizeof(chuid));
		/* Nothing is left over that the directory does not know */
		if (sw == 0x6a82) {
			for (int c = 0; c < 3; c++)
				CHECK_EQ(store_read(PIV_ID(PIV_REC_OBJ + 8 + c),
						NULL, 0), STORE_ERR_NOT_FOUND);
		}
	}
	CHECK(absent > 0 && old > 0 && new > 0);
}

/* PINs */

TEST(pin_verify_and_status)
{
	start();
	CHECK_EQ(pin_status(), 0x63c3);
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(pin_status(), 0x9000);
	/* Logout */
	CHECK_EQ(cmd(0x20, 0xff, 0x80, NULL, 0), 0x9000);
	CHECK_EQ(pin_status(), 0x63c3);

	CHECK_EQ(verify("123457"), 0x63c2);
	CHECK_EQ(pin_status(), 0x63c2);
	CHECK_EQ(verify("1234567"), 0x63c1);
	/* The right PIN gives all tries back */
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(cmd(0x20, 0xff, 0x80, NULL, 0), 0x9000);
	CHECK_EQ(pin_status(), 0x63c3);
	/* A wrong PIN ends a verified state */
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(verify("000000"), 0x63c2);
	CHECK_EQ(pin_status(), 0x63c2);
}

TEST(pin_lockout)
{
	start();
	CHECK_EQ(verify("111111"), 0x63c2);
	CHECK_EQ(verify("111111"), 0x63c1);
	CHECK_EQ(verify("111111"), 0x6983);
	CHECK_EQ(pin_status(), 0x6983);
	CHECK_EQ(verify("123456"), 0x6983);
	CHECK_EQ(pin_status(), 0x6983);
	/* Selecting again or changing does not help */
	CHECK_EQ(select_piv(), 0x9000);
	CHECK_EQ(verify("123456"), 0x6983);
	CHECK_EQ(change_pin("123456", "654321"), 0x6983);
}

TEST(pin_format)
{
	static const uint8_t short_pin[] = { '1', '2', '3', '4', '5', 0xff,
		0xff, 0xff };
	static const uint8_t gap[] = { '1', '2', '3', '4', '5', '6', 0xff,
		'7' };
	static const uint8_t early[] = { '1', '2', 0xff, '4', '5', '6', '7',
		'8' };
	static const uint8_t unpadded[] = { '1', '2', '3', '4', '5', '6' };
	static const uint8_t long_pin[] = { '1', '2', '3', '4', '5', '6',
		0xff, 0xff, 0xff };

	start();
	CHECK_EQ(cmd(0x20, 0x00, 0x80, short_pin, 8), 0x6a80);
	CHECK_EQ(cmd(0x20, 0x00, 0x80, gap, 8), 0x6a80);
	CHECK_EQ(cmd(0x20, 0x00, 0x80, early, 8), 0x6a80);
	CHECK_EQ(cmd(0x20, 0x00, 0x80, unpadded, 6), 0x6a80);
	CHECK_EQ(cmd(0x20, 0x00, 0x80, long_pin, 9), 0x6a80);
	/* None of that cost a try */
	CHECK_EQ(pin_status(), 0x63c3);
	/* Other references and parameters */
	CHECK_EQ(cmd(0x20, 0x00, 0x00, short_pin, 8), 0x6a88);
	CHECK_EQ(cmd(0x20, 0x00, 0x81, short_pin, 8), 0x6a88);
	CHECK_EQ(cmd(0x20, 0x01, 0x80, short_pin, 8), 0x6a86);
	CHECK_EQ(cmd(0x20, 0xff, 0x80, short_pin, 8), 0x6a80);
	/* A PIN of eight characters has no padding */
	CHECK_EQ(change_pin("123456", "12345678"), 0x9000);
	CHECK_EQ(verify("123456"), 0x63c2);
	CHECK_EQ(verify("1234567"), 0x63c1);
	CHECK_EQ(verify("12345678"), 0x9000);
}

TEST(pin_change)
{
	uint8_t d[16];

	start();
	CHECK_EQ(change_pin("111111", "222222"), 0x63c2);
	CHECK_EQ(change_pin("123456", "222222"), 0x9000);
	/* Changing verifies */
	CHECK_EQ(pin_status(), 0x9000);
	CHECK_EQ(cmd(0x20, 0xff, 0x80, NULL, 0), 0x9000);
	CHECK_EQ(verify("123456"), 0x63c2);
	CHECK_EQ(verify("222222"), 0x9000);

	/* A new PIN of the wrong form is refused before the old is tried */
	CHECK_EQ(change_pin("999999", "12345"), 0x6a80);
	CHECK_EQ(cmd(0x20, 0xff, 0x80, NULL, 0), 0x9000);
	CHECK_EQ(pin_status(), 0x63c3);
	memset(d, 0xff, sizeof(d));
	memcpy(d, "222222", 6);
	memcpy(d + 8, "333333", 6);
	CHECK_EQ(cmd(0x24, 0x00, 0x80, d, 15), 0x6a80);
	CHECK_EQ(cmd(0x24, 0x00, 0x82, d, 16), 0x6a88);
	CHECK_EQ(cmd(0x24, 0x01, 0x80, d, 16), 0x6a86);
	CHECK_EQ(verify("222222"), 0x9000);

	/* The PIN is not in the store as it is */
	CHECK(!mock_flash_contains("222222\xff\xff", 8));
}

TEST(puk_change_and_unblock)
{
	start();
	CHECK_EQ(change_puk("12345678", "87654321"), 0x9000);
	/* That is not the PIN being verified */
	CHECK_EQ(pin_status(), 0x63c3);
	CHECK_EQ(verify("000000"), 0x63c2);
	CHECK_EQ(verify("000000"), 0x63c1);
	CHECK_EQ(verify("000000"), 0x6983);

	CHECK_EQ(unblock_pin("12345678", "444444"), 0x63c2);
	CHECK_EQ(verify("444444"), 0x6983);
	CHECK_EQ(unblock_pin("87654321", "44444"), 0x6a80);
	CHECK_EQ(unblock_pin("87654321", "444444"), 0x9000);
	/* Unblocking does not verify */
	CHECK_EQ(pin_status(), 0x63c3);
	CHECK_EQ(verify("123456"), 0x63c2);
	CHECK_EQ(verify("444444"), 0x9000);
	CHECK_EQ(cmd(0x2c, 0x00, 0x81, (const uint8_t *)"8765432144444444",
			16), 0x6a88);

	/* The PUK has a counter of its own */
	CHECK_EQ(unblock_pin("00000000", "555555"), 0x63c2);
	CHECK_EQ(unblock_pin("00000000", "555555"), 0x63c1);
	CHECK_EQ(unblock_pin("00000000", "555555"), 0x6983);
	CHECK_EQ(unblock_pin("87654321", "555555"), 0x6983);
	CHECK_EQ(change_puk("87654321", "11111111"), 0x6983);
	CHECK_EQ(verify("444444"), 0x9000);
}

/* Management key */

TEST(management_key_default)
{
	start();
	CHECK(!is_admin());
	CHECK_EQ(auth_mutual(ALG_3DES, default_key), 0x9000);
	CHECK(is_admin());
	/* It lasts until the applet is selected again or the card reset */
	CHECK_EQ(select_piv(), 0x9000);
	CHECK(!is_admin());
	CHECK_EQ(auth_external(ALG_3DES, default_key), 0x9000);
	CHECK(is_admin());
	CHECK(host_exchange(ICC_POWER_ON, NULL, 0));
	CHECK_EQ(select_piv(), 0x9000);
	CHECK(!is_admin());
	/* Algorithm 00 stands for 3DES */
	CHECK_EQ(auth_external(0x00, default_key), 0x9000);
	CHECK(is_admin());
}

TEST(management_key_wrong)
{
	static const uint8_t ask_c[] = { 0x7c, 0x02, 0x81, 0x00 };
	static const uint8_t ask_w[] = { 0x7c, 0x02, 0x80, 0x00 };
	uint8_t wrong[24], d[24], first[8];

	start();
	memcpy(wrong, default_key, 24);
	wrong[23] ^= 1;
	wrong[0] ^= 0x10;
	CHECK_EQ(auth_external(ALG_3DES, wrong), 0x6982);
	CHECK(!is_admin());
	CHECK_EQ(auth_mutual(ALG_3DES, wrong), 0x6982);
	CHECK(!is_admin());
	/* A failed attempt ends what an earlier one gave */
	authenticate();
	CHECK_EQ(auth_external(ALG_3DES, wrong), 0x6982);
	CHECK(!is_admin());
	authenticate();
	CHECK_EQ(auth_mutual(ALG_3DES, wrong), 0x6982);
	CHECK(!is_admin());

	/* A response without a challenge */
	memcpy(d, "\x7c\x0a\x82\x08", 4);
	memset(d + 4, 0, 8);
	CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, d, 12), 0x6985);
	/* A challenge is good for the next command only */
	CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, ask_c, 4), 0x9000);
	memcpy(first, rbuf + 4, 8);
	CHECK_EQ(pin_status(), 0x63c3);
	mgm_crypt(ALG_3DES, default_key, first, true);
	memcpy(d + 4, first, 8);
	CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, d, 12), 0x6985);
	CHECK(!is_admin());
	/* And for one answer */
	CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, ask_c, 4), 0x9000);
	memcpy(first, rbuf + 4, 8);
	memset(d + 4, 0x55, 8);
	CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, d, 12), 0x6982);
	mgm_crypt(ALG_3DES, default_key, first, true);
	memcpy(d + 4, first, 8);
	CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, d, 12), 0x6985);
	/* Challenges differ */
	CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, ask_c, 4), 0x9000);
	memcpy(first, rbuf + 4, 8);
	CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, ask_c, 4), 0x9000);
	CHECK(memcmp(first, rbuf + 4, 8) != 0);
	/* The answer to one kind of challenge does not fit the other */
	CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, ask_w, 4), 0x9000);
	CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, d, 12), 0x6985);

	/* A witness without having asked for one, even the obvious guess */
	{
		uint8_t m[24] = { 0x7c, 0x14, 0x80, 0x08, 0, 0, 0, 0, 0, 0, 0,
			0, 0x81, 0x08, 1, 2, 3, 4, 5, 6, 7, 8 };
		uint8_t w[8];

		CHECK_EQ(select_piv(), 0x9000);
		CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, m, 22), 0x6985);
		CHECK_EQ(rlen, 0);
		CHECK(!is_admin());
		/* The right one, but not in the very next command */
		CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, ask_w, 4), 0x9000);
		memcpy(w, rbuf + 4, 8);
		mgm_crypt(ALG_3DES, default_key, w, false);
		memcpy(m + 4, w, 8);
		CHECK_EQ(pin_status(), 0x63c3);
		CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, m, 22), 0x6985);
		CHECK(!is_admin());
		/* Nor twice */
		CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, ask_w, 4), 0x9000);
		memcpy(w, rbuf + 4, 8);
		mgm_crypt(ALG_3DES, default_key, w, false);
		memcpy(m + 4, w, 8);
		CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, m, 22), 0x9000);
		CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, m, 22), 0x6985);
		CHECK_EQ(select_piv(), 0x9000);
	}

	/* Another algorithm than the key has */
	CHECK_EQ(cmd(0x87, ALG_AES128, 0x9b, ask_c, 4), 0x6a86);
	CHECK_EQ(cmd(0x87, ALG_P256, 0x9b, ask_c, 4), 0x6a86);
	CHECK(!is_admin());
}

TEST(management_key_aes)
{
	static const uint8_t algs[] = { ALG_AES128, ALG_AES192, ALG_AES256,
		ALG_3DES };
	uint8_t key[32], prev[32], d[3 + 32], prev_alg = ALG_3DES;

	start();
	memcpy(prev, default_key, 24);
	for (size_t i = 0; i < sizeof(algs); i++) {
		size_t klen = key_len(algs[i]);

		for (size_t k = 0; k < sizeof(key); k++)
			key[k] = 0x31 + 5 * k + 16 * i;
		d[0] = algs[i];
		d[1] = 0x9b;
		d[2] = klen;
		memcpy(d + 3, key, klen);
		/* Needs the current key */
		CHECK_EQ(select_piv(), 0x9000);
		CHECK_EQ(cmd(0xff, 0xff, 0xff, d, 3 + klen), 0x6982);
		CHECK_EQ(auth_mutual(prev_alg, prev), 0x9000);
		CHECK_EQ(cmd(0xff, 0xff, 0xff, d, 3 + klen), 0x9000);

		CHECK_EQ(select_piv(), 0x9000);
		if (prev_alg != algs[i]) {
			CHECK_EQ(auth_mutual(prev_alg, prev), 0x6a86);
		} else {
			CHECK_EQ(auth_mutual(prev_alg, prev), 0x6982);
		}
		CHECK(!is_admin());
		CHECK_EQ(auth_mutual(algs[i], key), 0x9000);
		CHECK(is_admin());
		CHECK_EQ(select_piv(), 0x9000);
		CHECK_EQ(auth_external(algs[i], key), 0x9000);
		CHECK(is_admin());
		key[klen - 1] ^= 0x80;
		CHECK_EQ(auth_external(algs[i], key), 0x6982);
		CHECK_EQ(auth_mutual(algs[i], key), 0x6982);
		CHECK(!is_admin());
		key[klen - 1] ^= 0x80;

		/* Metadata: algorithm, policy, not the default key */
		CHECK_EQ(cmd(0xf7, 0x00, 0x9b, NULL, 0), 0x9000);
		CHECK_EQ(rlen, 10);
		CHECK_MEM(rbuf, "\x01\x01", 2);
		CHECK_EQ(rbuf[2], algs[i]);
		CHECK_MEM(rbuf + 3, "\x02\x02\x01\x01\x05\x01\x00", 7);

		memcpy(prev, key, sizeof(key));
		prev_alg = algs[i];
	}
}

TEST(set_management_key_malformed)
{
	uint8_t d[40] = { ALG_AES128, 0x9b, 16 };

	start();
	authenticate();
	CHECK_EQ(cmd(0xff, 0xff, 0xff, d, 3 + 15), 0x6700);
	CHECK_EQ(cmd(0xff, 0xff, 0xff, d, 3 + 17), 0x6700);
	CHECK_EQ(cmd(0xff, 0xff, 0xff, d, 2), 0x6700);
	d[2] = 24;
	CHECK_EQ(cmd(0xff, 0xff, 0xff, d, 3 + 24), 0x6a80);
	d[0] = ALG_RSA;
	CHECK_EQ(cmd(0xff, 0xff, 0xff, d, 3 + 24), 0x6a80);
	d[0] = ALG_3DES;
	d[1] = 0x9a;
	CHECK_EQ(cmd(0xff, 0xff, 0xff, d, 3 + 24), 0x6a80);
	d[1] = 0x9b;
	CHECK_EQ(cmd(0xff, 0x00, 0xff, d, 3 + 24), 0x6a86);
	CHECK_EQ(cmd(0xff, 0xff, 0xfd, d, 3 + 24), 0x6a86);
	/* Nothing changed: the default key still works and is marked so */
	CHECK_EQ(select_piv(), 0x9000);
	authenticate();
	CHECK_EQ(cmd(0xf7, 0x00, 0x9b, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\x03\x02\x02\x01\x01\x05\x01\x01", 10);
}

TEST(management_key_touch)
{
	uint8_t d[3 + 24] = { ALG_3DES, 0x9b, 24 };

	start();
	authenticate();
	CHECK_EQ(mock_ui_confirm_count(), 0);
	memcpy(d + 3, default_key, 24);
	CHECK_EQ(cmd(0xff, 0xff, 0xfe, d, sizeof(d)), 0x9000);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9b, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\x03\x02\x02\x01\x02\x05\x01\x01", 10);

	CHECK_EQ(select_piv(), 0x9000);
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(auth_mutual(ALG_3DES, default_key), 0x6982);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_STR(mock_ui_last_confirm(), "ADMIN 9B?");
	CHECK_EQ(auth_external(ALG_3DES, default_key), 0x6982); /* timeout */
	CHECK(!is_admin());
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(auth_mutual(ALG_3DES, default_key), 0x9000);
	CHECK_EQ(mock_ui_confirm_count(), 3);
	CHECK(is_admin());
}

/* Keys */

TEST(generate_p256_and_sign)
{
	uint8_t pub[65], hash[32];
	const uint8_t *sig;
	size_t len;

	start();
	CHECK_EQ(generate(0x9a, ALG_P256), 0x6982);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x6a88);
	authenticate();
	CHECK_EQ(generate(0x9a, ALG_P256), 0x9000);
	CHECK_EQ(rlen, 70);
	CHECK_MEM(rbuf, "\x7f\x49\x43\x86\x41\x04", 6);
	memcpy(pub, rbuf + 5, 65);
	CHECK_EQ(mock_ui_confirm_count(), 0);

	for (int i = 0; i < 32; i++)
		hash[i] = 0x40 + i;
	/* Without the PIN: refused before the user is asked */
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x6982);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(mock_ui_confirm_count(), 0);

	CHECK_EQ(verify("123456"), 0x9000);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_STR(mock_ui_last_confirm(), "SIGN 9A?");
	sig = ga_result(&len);
	CHECK(sig != NULL);
	CHECK(sig && ecdsa_ok(pub, hash, 32, sig, len));
	hash[0] ^= 1;
	CHECK(sig && !ecdsa_ok(pub, hash, 32, sig, len));

	/* The PIN counts for the session, the touch for one operation */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	sig = ga_result(&len);
	CHECK(sig && ecdsa_ok(pub, hash, 32, sig, len));
	CHECK_EQ(mock_ui_confirm_count(), 2);

	/* A second key pair is another one */
	CHECK_EQ(generate(0x9a, ALG_P256), 0x9000);
	CHECK(memcmp(pub, rbuf + 5, 65) != 0);
}

TEST(touch_decline_and_timeout)
{
	uint8_t hash[32] = { 1, 2, 3 };
	uint32_t before;

	start();
	authenticate();
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, -1, -1), 0x9000);
	CHECK_EQ(verify("123456"), 0x9000);

	mock_ui_push_answer(UI_NO);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x6982);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(mock_ui_confirm_count(), 1);

	/* No answer: the question times out after 30 s */
	before = millis();
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x6982);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(mock_ui_confirm_count(), 2);
	CHECK_EQ(millis() - before, PIV_TOUCH_TIMEOUT_MS);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	/* The PIN is still verified after all that */
	CHECK_EQ(pin_status(), 0x9000);
}

TEST(import_p256_known_signature)
{
	uint8_t hash[32], raw[64];
	const uint8_t *sig;
	size_t len;

	start();
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, -1, -1), 0x6982);
	authenticate();
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, -1, -1), 0x9000);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(verify("123456"), 0x9000);

	sample_hash(hash);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	sig = ga_result(&len);
	CHECK(sig != NULL);
	if (!sig)
		return;
	CHECK(ecdsa_ok(ec_pub, hash, 32, sig, len));
	/* The nonce is deterministic (RFC 6979) */
	CHECK(len <= 72);
	memcpy(raw, sig, len < 64 ? len : 64);
	{
		uint8_t der[80];

		memcpy(der, sig, len);
		CHECK_EQ(br_ecdsa_asn1_to_raw(der, len), 64);
		CHECK_MEM(der, ec_sample_sig, 64);
	}

	/* Metadata: algorithm, default policies, imported, public key */
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x9000);
	CHECK_EQ(rlen, 10 + 4 + 65);
	CHECK_MEM(rbuf, "\x01\x01\x11\x02\x02\x02\x02\x03\x01\x02\x04\x43"
			"\x86\x41", 14);
	CHECK_MEM(rbuf + 14, ec_pub, 65);
}

TEST(sign_short_hash)
{
	uint8_t hash[32] = { 0 };
	const uint8_t *sig;
	size_t len;

	start();
	authenticate();
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, -1, -1), 0x9000);
	CHECK_EQ(verify("123456"), 0x9000);
	/* SHA-1: 20 bytes, the same number as with 12 zeros in front */
	for (int i = 12; i < 32; i++)
		hash[i] = 0x90 + i;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash + 12, 20), 0x9000);
	sig = ga_result(&len);
	CHECK(sig && ecdsa_ok(ec_pub, hash, 32, sig, len));
	CHECK(sig && ecdsa_ok(ec_pub, hash + 12, 20, sig, len));
	/* More than the curve takes */
	CHECK_EQ(sign(ALG_P256, 0x9a, blob, 33), 0x6a80);
	CHECK_EQ(sign(ALG_P256, 0x9a, blob, 48), 0x6a80);
	CHECK_EQ(mock_ui_confirm_count(), 1);
}

TEST(ecdh)
{
	uint8_t kbuf[BR_EC_KBUF_PRIV_MAX_SIZE], peer_pub[65], expect[65];
	br_ec_private_key peer;
	const uint8_t *z;
	size_t len;

	start();
	authenticate();
	CHECK_EQ(import_ec(0x9d, ec_priv, 32, -1, -1), 0x9000);
	CHECK_EQ(br_ec_keygen(crypto_rng(), &br_ec_p256_m31, &peer, kbuf,
			BR_EC_secp256r1), 32);
	CHECK_EQ(br_ec_compute_pub(&br_ec_p256_m31, NULL, peer_pub, &peer),
			65);
	memcpy(expect, ec_pub, 65);
	CHECK_EQ(br_ec_p256_m31.mul(expect, 65, peer.x, peer.xlen,
			BR_EC_secp256r1), 1);

	CHECK_EQ(ga(ALG_P256, 0x9d, 0x85, peer_pub, 65, false), 0x6982);
	CHECK_EQ(verify("123456"), 0x9000);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(ga(ALG_P256, 0x9d, 0x85, peer_pub, 65, false), 0x9000);
	CHECK_STR(mock_ui_last_confirm(), "ECDH 9D?");
	CHECK_EQ(rlen, 36);
	z = ga_result(&len);
	CHECK(z != NULL && len == 32);
	if (z)
		CHECK_MEM(z, expect + 1, 32);

	/* Not a point of the curve, wrong form, wrong length */
	peer_pub[40] ^= 1;
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(ga(ALG_P256, 0x9d, 0x85, peer_pub, 65, false), 0x6a80);
	CHECK_EQ(rlen, 0);
	peer_pub[40] ^= 1;
	peer_pub[0] = 0x02;
	CHECK_EQ(ga(ALG_P256, 0x9d, 0x85, peer_pub, 65, false), 0x6a80);
	CHECK_EQ(ga(ALG_P256, 0x9d, 0x85, peer_pub, 33, false), 0x6a80);
	peer_pub[0] = 0x04;
	CHECK_EQ(ga(ALG_P256, 0x9d, 0x85, peer_pub, 64, false), 0x6a80);
	CHECK_EQ(mock_ui_confirm_count(), 2);
}

TEST(import_p256_invalid)
{
	static const uint8_t order[32] = {
		0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad,
		0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
		0x25, 0x51,
	};
	uint8_t d[40] = { 0 };
	size_t n;

	start();
	authenticate();
	CHECK_EQ(import_ec(0x9a, d, 32, -1, -1), 0x6a80); /* zero */
	CHECK_EQ(import_ec(0x9a, order, 32, -1, -1), 0x6a80);
	memset(d, 0xff, 32);
	CHECK_EQ(import_ec(0x9a, d, 32, -1, -1), 0x6a80);
	memset(d, 0x11, 33);
	CHECK_EQ(import_ec(0x9a, d, 33, -1, -1), 0x6a80);
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, 4, -1), 0x6a80);
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, -1, 4), 0x6a80);
	CHECK_EQ(import_ec(0x99, ec_priv, 32, -1, -1), 0x6a86);
	CHECK_EQ(import_ec(0x9b, ec_priv, 32, -1, -1), 0x6a86);
	/* The parts of an RSA key, an unknown part, the scalar twice */
	n = put_tlv(key_buf, 0x01, ec_priv, 32);
	CHECK_EQ(cmd(0xfe, ALG_P256, 0x9a, key_buf, n), 0x6a80);
	n = put_tlv(key_buf, 0x06, ec_priv, 32);
	n += put_tlv(key_buf + n, 0x07, ec_priv, 32);
	CHECK_EQ(cmd(0xfe, ALG_P256, 0x9a, key_buf, n), 0x6a80);
	n = put_tlv(key_buf, 0x06, ec_priv, 32);
	n += put_tlv(key_buf + n, 0x06, ec_priv, 32);
	CHECK_EQ(cmd(0xfe, ALG_P256, 0x9a, key_buf, n), 0x6a80);
	n = put_tlv(key_buf, 0x06, ec_priv, 32);
	CHECK_EQ(cmd(0xfe, ALG_P256, 0x9a, key_buf, n - 1), 0x6a80);
	CHECK_EQ(cmd(0xfe, ALG_P256, 0x9a, NULL, 0), 0x6a80);
	CHECK_EQ(cmd(0xfe, 0x14, 0x9a, key_buf, n), 0x6a80); /* P-384 */
	/* The slot is still empty */
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x6a88);
	/* The order minus one is a key; leading zeros do no harm */
	memcpy(d + 1, order, 32);
	d[0] = 0;
	d[32]--;
	CHECK_EQ(import_ec(0x9a, d, 33, -1, -1), 0x9000);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x9000);
}

TEST(import_rsa_and_sign)
{
	uint8_t block[256];
	const uint8_t *sig;
	size_t len;

	start();
	CHECK_EQ(import_rsa(0x9a, -1), 0x6982);
	authenticate();
	CHECK_EQ(import_rsa(0x9a, -1), 0x9000);
	CHECK_EQ(mock_ui_confirm_count(), 0);

	/* Metadata with the public key that was worked out */
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x9000);
	CHECK_EQ(rlen, 10 + 4 + 4 + 256 + 5);
	CHECK_MEM(rbuf, "\x01\x01\x07\x02\x02\x02\x02\x03\x01\x02\x04\x82"
			"\x01\x09\x81\x82\x01\x00", 18);
	CHECK_MEM(rbuf + 18, rsa_n, 256);
	CHECK_MEM(rbuf + 18 + 256, "\x82\x03\x01\x00\x01", 5);

	rsa_block(block, 1);
	CHECK_EQ(sign(ALG_RSA, 0x9a, block, 256), 0x6982);
	CHECK_EQ(verify("123456"), 0x9000);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_RSA, 0x9a, block, 256), 0x9000);
	CHECK_STR(mock_ui_last_confirm(), "SIGN 9A?");
	CHECK_EQ(rlen, 264);
	CHECK_MEM(rbuf, "\x7c\x82\x01\x04\x82\x82\x01\x00", 8);
	sig = ga_result(&len);
	CHECK(sig != NULL && len == 256);
	CHECK(sig && rsa_ok(rsa_n, block, sig));

	/* The same as a chain of short commands */
	rsa_block(block, 2);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(ga(ALG_RSA, 0x9a, 0x81, block, 256, true), 0x9000);
	sig = ga_result(&len);
	CHECK(sig != NULL && len == 256);
	CHECK(sig && rsa_ok(rsa_n, block, sig));

	/* Not below the modulus; not its length */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_RSA, 0x9a, rsa_n, 256), 0x6a80);
	CHECK_EQ(rlen, 0);
	memset(block, 0xff, 256);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_RSA, 0x9a, block, 256), 0x6a80);
	CHECK_EQ(mock_ui_confirm_count(), 4);
	CHECK_EQ(sign(ALG_RSA, 0x9a, block, 255), 0x6a80);
	CHECK_EQ(sign(ALG_RSA, 0x9a, block, 128), 0x6a80);
	CHECK_EQ(ga(ALG_RSA, 0x9a, 0x85, block, 256, false), 0x6a80);
	CHECK_EQ(mock_ui_confirm_count(), 4);
	/* The algorithm of the command is not the one of the key */
	CHECK_EQ(sign(ALG_P256, 0x9a, block, 32), 0x6a86);
	/* An empty slot, a slot that does not exist */
	CHECK_EQ(sign(ALG_RSA, 0x9d, block, 256), 0x6a88);
	CHECK_EQ(sign(ALG_RSA, 0x82 + PIV_RETIRED_SLOTS, block, 256), 0x6a86);
	CHECK_EQ(sign(0x14, 0x9a, block, 48), 0x6a86);
}

TEST(rsa_decrypt)
{
	static const uint8_t e[] = { 0x01, 0x00, 0x01 };
	br_rsa_public_key pk = {
		.n = (unsigned char *)rsa_n,
		.nlen = 256,
		.e = (unsigned char *)e,
		.elen = 3,
	};
	uint8_t plain[256], cipher[256];
	const uint8_t *out;
	size_t len;

	start();
	authenticate();
	CHECK_EQ(import_rsa(0x9d, -1), 0x9000);
	/* A message as PKCS#1 v1.5 pads it for encryption */
	for (int i = 0; i < 256; i++)
		plain[i] = 0x11 + i * 3;
	plain[0] = 0x00;
	plain[1] = 0x02;
	memcpy(cipher, plain, 256);
	CHECK_EQ(br_rsa_i31_public(cipher, 256, &pk), 1);

	CHECK_EQ(verify("123456"), 0x9000);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_RSA, 0x9d, cipher, 256), 0x9000);
	CHECK_STR(mock_ui_last_confirm(), "DECRYPT 9D?");
	out = ga_result(&len);
	CHECK(out != NULL && len == 256);
	if (out)
		CHECK_MEM(out, plain, 256);
}

TEST(import_rsa_invalid)
{
	uint8_t dq[128];
	size_t n;

	start();
	authenticate();
	/* A part that does not belong to the others */
	memcpy(dq, rsa_dq, 128);
	dq[100] ^= 0x04;
	n = rsa_import_field(dq, -1);
	CHECK_EQ(cmd_chained(0xfe, ALG_RSA, 0x9a, key_buf, n), 0x6a80);
	/* A part missing, a part too long, a part twice */
	n = rsa_import_field(rsa_dq, -1);
	CHECK_EQ(cmd_chained(0xfe, ALG_RSA, 0x9a, key_buf, n - 131), 0x6a80);
	n = put_tlv(key_buf, 0x01, rsa_n, 129);
	CHECK_EQ(cmd(0xfe, ALG_RSA, 0x9a, key_buf, n), 0x6a80);
	n = rsa_import_field(rsa_dq, -1);
	n += put_tlv(key_buf + n, 0x03, rsa_dp, 128);
	CHECK_EQ(cmd_chained(0xfe, ALG_RSA, 0x9a, key_buf, n), 0x6a80);
	/* A scalar for an RSA key, RSA parts under the wrong algorithm */
	n = put_tlv(key_buf, 0x06, ec_priv, 32);
	CHECK_EQ(cmd(0xfe, ALG_RSA, 0x9a, key_buf, n), 0x6a80);
	n = rsa_import_field(rsa_dq, -1);
	CHECK_EQ(cmd_chained(0xfe, ALG_P256, 0x9a, key_buf, n), 0x6a80);
	/* Primes of half the size */
	n = put_tlv(key_buf, 0x01, rsa_p + 64, 64);
	n += put_tlv(key_buf + n, 0x02, rsa_q + 64, 64);
	n += put_tlv(key_buf + n, 0x03, rsa_dp + 64, 64);
	n += put_tlv(key_buf + n, 0x04, rsa_dq + 64, 64);
	n += put_tlv(key_buf + n, 0x05, rsa_qinv + 64, 64);
	CHECK_EQ(cmd_chained(0xfe, ALG_RSA, 0x9a, key_buf, n), 0x6a80);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x6a88);
}

/* 9C: the PIN has to be given right before every signature */
TEST(pin_always_for_9c)
{
	uint8_t hash[32] = { 9, 9, 9 };
	const uint8_t *sig;
	size_t len;

	start();
	authenticate();
	CHECK_EQ(import_ec(0x9c, ec_priv, 32, -1, -1), 0x9000);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9c, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\x11\x02\x02\x03\x02", 7);

	CHECK_EQ(verify("123456"), 0x9000);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9c, hash, 32), 0x9000);
	CHECK_STR(mock_ui_last_confirm(), "SIGN 9C?");
	sig = ga_result(&len);
	CHECK(sig && ecdsa_ok(ec_pub, hash, 32, sig, len));
	/* Not a second time */
	CHECK_EQ(sign(ALG_P256, 0x9c, hash, 32), 0x6982);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_EQ(pin_status(), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9c, hash, 32), 0x6982);

	/* Not with another command in between */
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x02), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9c, hash, 32), 0x6982);
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(pin_status(), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9c, hash, 32), 0x6982);
	/* Not after a wrong PIN */
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(verify("123450"), 0x63c2);
	CHECK_EQ(sign(ALG_P256, 0x9c, hash, 32), 0x6982);
	CHECK_EQ(mock_ui_confirm_count(), 1);

	/* A chained command counts as one */
	CHECK_EQ(verify("123456"), 0x9000);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(ga(ALG_P256, 0x9c, 0x81, hash, 32, true), 0x9000);
	/* Changing the PIN verifies it, but not for 9C */
	CHECK_EQ(change_pin("123456", "654321"), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9c, hash, 32), 0x6982);
	/* Other slots go on with the PIN of the session */
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, -1, -1), 0x9000);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
}

TEST(default_policies)
{
	uint8_t hash[32] = { 7 };

	start();
	authenticate();
	/* 9E: card authentication, no PIN; the touch stays */
	CHECK_EQ(import_ec(0x9e, ec_priv, 32, -1, -1), 0x9000);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9e, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\x11\x02\x02\x01\x02", 7);
	CHECK_EQ(sign(ALG_P256, 0x9e, hash, 32), 0x6982); /* timeout */
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_STR(mock_ui_last_confirm(), "SIGN 9E?");
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9e, hash, 32), 0x9000);
	/* A retired slot: PIN once */
	CHECK_EQ(import_rsa(0x82, -1), 0x9000);
	CHECK_EQ(cmd(0xf7, 0x00, 0x82, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\x07\x02\x02\x02\x02", 7);
	rsa_block(blob, 3);
	CHECK_EQ(sign(ALG_RSA, 0x82, blob, 256), 0x6982);
	CHECK_EQ(mock_ui_confirm_count(), 2);
	CHECK_EQ(verify("123456"), 0x9000);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_RSA, 0x82, blob, 256), 0x9000);
	CHECK_STR(mock_ui_last_confirm(), "RSA 82?");
}

TEST(key_policies)
{
	static const uint8_t gen[] = { 0xac, 0x09, 0x80, 0x01, ALG_P256,
		0xaa, 0x01, 0x01, 0xab, 0x01, 0x01 };
	uint8_t hash[32] = { 5 }, pub[65];
	const uint8_t *sig;
	size_t len;

	start();
	authenticate();
	/* PIN never, touch never: nothing is asked */
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, 1, 1), 0x9000);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\x11\x02\x02\x01\x01", 7);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	sig = ga_result(&len);
	CHECK(sig && ecdsa_ok(ec_pub, hash, 32, sig, len));
	CHECK_EQ(mock_ui_confirm_count(), 0);

	/* The same for a generated key */
	CHECK_EQ(cmd(0x47, 0x00, 0x9d, gen, sizeof(gen)), 0x9000);
	memcpy(pub, rbuf + 5, 65);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9d, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\x11\x02\x02\x01\x01\x03\x01\x01", 10);
	CHECK_MEM(rbuf + 14, pub, 65);
	CHECK_EQ(sign(ALG_P256, 0x9d, hash, 32), 0x9000);
	sig = ga_result(&len);
	CHECK(sig && ecdsa_ok(pub, hash, 32, sig, len));
	CHECK_EQ(mock_ui_confirm_count(), 0);

	/* PIN always on a slot that would take it once */
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, 3, 1), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x6982);
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x6982);
	/* PIN once on 9C */
	CHECK_EQ(import_ec(0x9c, ec_priv, 32, 2, 1), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9c, hash, 32), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9c, hash, 32), 0x9000);
	CHECK_EQ(mock_ui_confirm_count(), 0);
}

TEST(touch_cached)
{
	uint8_t hash[32] = { 6 };

	start();
	authenticate();
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, 1, 3), 0x9000);
	CHECK_EQ(import_ec(0x9d, ec_priv, 32, 1, 3), 0x9000);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\x11\x02\x02\x01\x03", 7);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	mock_time_advance(PIV_TOUCH_CACHE_MS - 1);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	CHECK_EQ(mock_ui_confirm_count(), 1);
	/* Counted from the touch, not from the last use */
	mock_time_advance(1);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x6982);
	CHECK_EQ(mock_ui_confirm_count(), 2);
	/* A declined question leaves nothing to reuse */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(sign(ALG_P256, 0x9d, hash, 32), 0x6982);
	CHECK_EQ(mock_ui_confirm_count(), 4);
	/* The touch for one slot is not one for another */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9d, hash, 32), 0x6982);
	CHECK_EQ(mock_ui_confirm_count(), 6);
	/* Nor one after the applet was selected again */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	CHECK_EQ(select_piv(), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x6982);
	CHECK_EQ(mock_ui_confirm_count(), 8);
}

TEST(generate_malformed)
{
	static const uint8_t no_alg[] = { 0xac, 0x03, 0xaa, 0x01, 0x01 };
	static const uint8_t twice[] = { 0xac, 0x06, 0x80, 0x01, ALG_P256,
		0x80, 0x01, ALG_P256 };
	static const uint8_t unknown[] = { 0xac, 0x06, 0x80, 0x01, ALG_P256,
		0x90, 0x01, 0x00 };
	static const uint8_t trailing[] = { 0xac, 0x03, 0x80, 0x01, ALG_P256,
		0x00 };
	static const uint8_t beyond[] = { 0xac, 0x04, 0x80, 0x01, ALG_P256 };
	static const uint8_t inner[] = { 0xac, 0x03, 0x80, 0x02, ALG_P256 };
	static const uint8_t policy[] = { 0xac, 0x06, 0x80, 0x01, ALG_P256,
		0xab, 0x01, 0x07 };
	static const uint8_t exp3[] = { 0xac, 0x06, 0x80, 0x01, ALG_RSA,
		0x81, 0x01, 0x03 };
	static const uint8_t plain[] = { 0x80, 0x01, ALG_P256 };

	start();
	authenticate();
	CHECK_EQ(cmd(0x47, 0x00, 0x9a, no_alg, sizeof(no_alg)), 0x6a80);
	CHECK_EQ(cmd(0x47, 0x00, 0x9a, twice, sizeof(twice)), 0x6a80);
	CHECK_EQ(cmd(0x47, 0x00, 0x9a, unknown, sizeof(unknown)), 0x6a80);
	CHECK_EQ(cmd(0x47, 0x00, 0x9a, trailing, sizeof(trailing)), 0x6a80);
	CHECK_EQ(cmd(0x47, 0x00, 0x9a, beyond, sizeof(beyond)), 0x6a80);
	CHECK_EQ(cmd(0x47, 0x00, 0x9a, inner, sizeof(inner)), 0x6a80);
	CHECK_EQ(cmd(0x47, 0x00, 0x9a, policy, sizeof(policy)), 0x6a80);
	CHECK_EQ(cmd(0x47, 0x00, 0x9a, exp3, sizeof(exp3)), 0x6a80);
	CHECK_EQ(cmd(0x47, 0x00, 0x9a, plain, sizeof(plain)), 0x6a80);
	CHECK_EQ(cmd(0x47, 0x00, 0x9a, NULL, 0), 0x6a80);
	CHECK_EQ(generate(0x9a, 0x14), 0x6a80); /* P-384 */
	CHECK_EQ(generate(0x9a, 0x06), 0x6a80); /* RSA 1024 */
	CHECK_EQ(generate(0x9a, ALG_3DES), 0x6a80);
	CHECK_EQ(generate(0x9b, ALG_P256), 0x6a86);
	CHECK_EQ(generate(0x80, ALG_P256), 0x6a86);
	CHECK_EQ(generate(0x82 + PIV_RETIRED_SLOTS, ALG_P256), 0x6a86);
	CHECK_EQ(cmd(0x47, 0x01, 0x9a, twice, 5), 0x6a86);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x6a88);
	CHECK_EQ(generate(0x82 + PIV_RETIRED_SLOTS - 1, ALG_P256), 0x9000);
	/* The exponent 65537 may be named, with leading zeros or without */
	{
		static const uint8_t e[] = { 0xac, 0x09, 0x80, 0x01, ALG_P256,
			0x81, 0x04, 0x00, 0x01, 0x00, 0x01 };
		static const uint8_t e2[] = { 0xac, 0x09, 0x80, 0x01, ALG_P256,
			0x81, 0x04, 0x01, 0x00, 0x01, 0x00 };

		CHECK_EQ(cmd(0x47, 0x00, 0x9a, e, sizeof(e)), 0x9000);
		CHECK_EQ(cmd(0x47, 0x00, 0x9d, e2, sizeof(e2)), 0x6a80);
	}
}

TEST(authenticate_malformed)
{
	static const uint8_t cases[][12] = {
		{ 4, 0x7d, 0x02, 0x82, 0x00 }, /* not the template */
		{ 5, 0x7c, 0x02, 0x82, 0x00, 0x00 }, /* trailing byte */
		{ 4, 0x7c, 0x03, 0x82, 0x00 }, /* template beyond the data */
		{ 6, 0x7c, 0x04, 0x82, 0x00, 0x81, 0x05 }, /* part beyond */
		{ 6, 0x7c, 0x04, 0x82, 0x00, 0x82, 0x00 }, /* twice */
		{ 6, 0x7c, 0x04, 0x82, 0x00, 0x83, 0x00 }, /* unknown part */
		{ 2, 0x7c, 0x00 }, /* empty */
		{ 4, 0x7c, 0x02, 0x82, 0x00 }, /* nothing to work on */
		{ 5, 0x7c, 0x03, 0x81, 0x01, 0x55 }, /* no response asked */
		{ 8, 0x7c, 0x06, 0x82, 0x01, 0x00, 0x81, 0x01, 0x55 },
		{ 9, 0x7c, 0x07, 0x82, 0x00, 0x81, 0x01, 0x55, 0x80, 0x00 },
		{ 6, 0x7c, 0x84, 0x00, 0x00, 0x00, 0x02 }, /* long length */
		{ 3, 0x7c, 0x80, 0x82 }, /* indefinite length */
		{ 1, 0x7c },
	};
	uint8_t hash[32] = { 1 };

	start();
	authenticate();
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, 1, 1), 0x9000);
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		CHECK_EQ(cmd(0x87, ALG_P256, 0x9a, cases[i] + 1, cases[i][0]),
				0x6a80);
		CHECK_EQ(rlen, 0);
		CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, cases[i] + 1, cases[i][0]),
				0x6a80);
	}
	CHECK_EQ(cmd(0x87, ALG_P256, 0x9a, NULL, 0), 0x6a80);
	CHECK_EQ(cmd(0x87, ALG_P256, 0x80, cases[7] + 1, 4), 0x6a86);
	CHECK_EQ(cmd(0x87, ALG_P256, 0x00, cases[7] + 1, 4), 0x6a86);
	/* The management key answers no challenge of the host alone */
	{
		static const uint8_t internal[] = { 0x7c, 0x0c, 0x82, 0x00,
			0x81, 0x08, 1, 2, 3, 4, 5, 6, 7, 8 };

		CHECK_EQ(cmd(0x87, ALG_3DES, 0x9b, internal,
				sizeof(internal)), 0x6a80);
		CHECK_EQ(rlen, 0);
	}
	/* Well-formed but for a part given twice, or a byte too many */
	{
		uint8_t d[80] = { 0x7c, 0x46, 0x82, 0x00, 0x81, 0x20 };
		size_t n = 6 + 32;

		memcpy(d + 6, hash, 32);
		d[n++] = 0x81;
		d[n++] = 0x20;
		memcpy(d + n, hash, 32);
		n += 32;
		CHECK_EQ(cmd(0x87, ALG_P256, 0x9a, d, n), 0x6a80);
		d[1] = 0x24;
		d[6 + 32] = 0x00;
		CHECK_EQ(cmd(0x87, ALG_P256, 0x9a, d, 6 + 32 + 1), 0x6a80);
		CHECK_EQ(rlen, 0);
		CHECK_EQ(cmd(0x87, ALG_P256, 0x9a, d, 6 + 32), 0x9000);
	}
	/* The malformed commands above did not end the session */
	CHECK(is_admin());
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
}

TEST(generate_rsa)
{
	uint8_t n[256], block[256];
	const uint8_t *sig;
	size_t len;

	if (getenv("PIV_TEST_SKIP_RSA_GEN")) {
		printf("     generate_rsa: skipped\n");
		return;
	}
	start();
	authenticate();
	CHECK_EQ(generate(0x9c, ALG_RSA), 0x9000);
	CHECK_EQ(rlen, 5 + 4 + 256 + 5);
	CHECK_MEM(rbuf, "\x7f\x49\x82\x01\x09\x81\x82\x01\x00", 9);
	CHECK_MEM(rbuf + 9 + 256, "\x82\x03\x01\x00\x01", 5);
	CHECK(rbuf[9] & 0x80);
	memcpy(n, rbuf + 9, 256);
	/* The host was kept informed, the user too */
	CHECK(mock_ui_busy_count() > 0);
	CHECK_EQ(mock_ui_confirm_count(), 0);

	CHECK_EQ(cmd(0xf7, 0x00, 0x9c, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\x07\x02\x02\x03\x02\x03\x01\x01", 10);
	CHECK_MEM(rbuf + 18, n, 256);

	rsa_block(block, 4);
	CHECK_EQ(verify("123456"), 0x9000);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(ALG_RSA, 0x9c, block, 256), 0x9000);
	sig = ga_result(&len);
	CHECK(sig != NULL && len == 256);
	CHECK(sig && rsa_ok(n, block, sig));
}

/*
 * An RSA operation cannot be interrupted: right before it the host is
 * asked for two waiting times, without waiting for anything.
 */
TEST(rsa_operation_asks_for_time_first)
{
	uint8_t block[256], hash[32];
	uint32_t t0;

	start();
	authenticate();
	/* The import checks the key with one private key operation */
	wtx_count = 0;
	t0 = millis();
	CHECK_EQ(import_rsa(0x9a, -1), 0x9000);
	CHECK_EQ(wtx_count, 1);
	CHECK_EQ(wtx_mult, 2);
	CHECK_EQ(millis(), t0);

	rsa_block(block, 3);
	CHECK_EQ(verify("123456"), 0x9000);
	mock_ui_push_answer(UI_YES);
	wtx_count = 0;
	wtx_mult = 0;
	CHECK_EQ(sign(ALG_RSA, 0x9a, block, 256), 0x9000);
	CHECK_EQ(wtx_count, 1);
	CHECK_EQ(wtx_mult, 2);
	CHECK_EQ(millis(), t0);

	/* Also when the last request has just gone out */
	mock_time_advance(5000);
	t0 = millis();
	mock_ui_push_answer(UI_YES);
	wtx_count = 0;
	CHECK_EQ(sign(ALG_RSA, 0x9a, block, 256), 0x9000);
	CHECK_EQ(wtx_count, 1);
	CHECK_EQ(wtx_mult, 2);
	CHECK_EQ(millis(), t0);

	/* P-256 is over long before the host loses patience */
	CHECK_EQ(import_ec(0x9e, ec_priv, 32, -1, -1), 0x9000);
	memset(hash, 0x5a, sizeof(hash));
	mock_ui_push_answer(UI_YES);
	wtx_count = 0;
	CHECK_EQ(sign(ALG_P256, 0x9e, hash, 32), 0x9000);
	CHECK_EQ(wtx_count, 0);
}

/* A key that is replaced is gone from the flash */
TEST(replaced_key_is_erased)
{
	start();
	authenticate();
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, -1, -1), 0x9000);
	CHECK(mock_flash_contains(ec_priv, 32));
	CHECK_EQ(generate(0x9a, ALG_P256), 0x9000);
	CHECK(!mock_flash_contains(ec_priv, 32));
	CHECK_EQ(import_rsa(0x9a, -1), 0x9000);
	CHECK(mock_flash_contains(rsa_p, 128));
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, -1, -1), 0x9000);
	CHECK(!mock_flash_contains(rsa_p, 128));
	CHECK(!mock_flash_contains(rsa_dq, 128));
}

/* Extensions */

TEST(version_and_serial)
{
	uint8_t serial[4];

	start();
	CHECK_EQ(cmd(0xfd, 0x00, 0x00, NULL, 0), 0x9000);
	CHECK_EQ(rlen, 3);
	CHECK_MEM(rbuf, "\x05\x04\x03", 3);
	CHECK_EQ(cmd(0xfd, 0x01, 0x00, NULL, 0), 0x6a86);
	CHECK_EQ(cmd(0xf8, 0x00, 0x00, NULL, 0), 0x9000);
	CHECK_EQ(rlen, 4);
	memcpy(serial, rbuf, 4);
	CHECK(!(serial[0] & 0x80));
	CHECK_EQ(select_piv(), 0x9000);
	CHECK_EQ(cmd(0xf8, 0x00, 0x00, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, serial, 4);
	CHECK_EQ(cmd(0xf8, 0x00, 0x01, NULL, 0), 0x6a86);
	/* Another badge has another one */
	mock_reset();
	start();
	CHECK_EQ(cmd(0xf8, 0x00, 0x00, NULL, 0), 0x9000);
	CHECK(memcmp(rbuf, serial, 4) != 0);
}

TEST(metadata_of_pin_and_puk)
{
	start();
	CHECK_EQ(cmd(0xf7, 0x00, 0x80, NULL, 0), 0x9000);
	CHECK_EQ(rlen, 10);
	CHECK_MEM(rbuf, "\x01\x01\xff\x05\x01\x01\x06\x02\x03\x03", 10);
	CHECK_EQ(cmd(0xf7, 0x00, 0x81, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\xff\x05\x01\x01\x06\x02\x03\x03", 10);
	CHECK_EQ(verify("000000"), 0x63c2);
	CHECK_EQ(cmd(0xf7, 0x00, 0x80, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\xff\x05\x01\x01\x06\x02\x03\x02", 10);
	CHECK_EQ(change_pin("123456", "777777"), 0x9000);
	CHECK_EQ(cmd(0xf7, 0x00, 0x80, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\xff\x05\x01\x00\x06\x02\x03\x03", 10);
	CHECK_EQ(cmd(0xf7, 0x00, 0x81, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\xff\x05\x01\x01\x06\x02\x03\x03", 10);
	CHECK_EQ(unblock_pin("00000000", "888888"), 0x63c2);
	CHECK_EQ(change_puk("12345678", "abcdefgh"), 0x9000);
	CHECK_EQ(cmd(0xf7, 0x00, 0x81, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\xff\x05\x01\x00\x06\x02\x03\x03", 10);
	/* Slots that do not exist */
	CHECK_EQ(cmd(0xf7, 0x00, 0x00, NULL, 0), 0x6a86);
	CHECK_EQ(cmd(0xf7, 0x00, 0xf9, NULL, 0), 0x6a86);
	CHECK_EQ(cmd(0xf7, 0x01, 0x80, NULL, 0), 0x6a86);
}

TEST(set_pin_retries)
{
	start();
	/* Needs both the management key and the PIN */
	CHECK_EQ(cmd(0xfa, 5, 4, NULL, 0), 0x6982);
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(cmd(0xfa, 5, 4, NULL, 0), 0x6982);
	CHECK_EQ(select_piv(), 0x9000);
	authenticate();
	CHECK_EQ(cmd(0xfa, 5, 4, NULL, 0), 0x6982);
	CHECK_EQ(change_pin("123456", "222222"), 0x9000);
	CHECK_EQ(change_puk("12345678", "22222222"), 0x9000);
	CHECK_EQ(cmd(0xfa, 0, 4, NULL, 0), 0x6a86);
	CHECK_EQ(cmd(0xfa, 5, 0, NULL, 0), 0x6a86);
	CHECK_EQ(cmd(0xfa, 5, 4, NULL, 0), 0x9000);

	/* PIN and PUK are the default ones again, with the new tries */
	CHECK_EQ(pin_status(), 0x63c5);
	CHECK_EQ(cmd(0xf7, 0x00, 0x80, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\xff\x05\x01\x01\x06\x02\x05\x05", 10);
	CHECK_EQ(cmd(0xf7, 0x00, 0x81, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\xff\x05\x01\x01\x06\x02\x04\x04", 10);
	CHECK_EQ(verify("222222"), 0x63c4);
	CHECK_EQ(verify("222222"), 0x63c3);
	CHECK_EQ(verify("222222"), 0x63c2);
	CHECK_EQ(verify("222222"), 0x63c1);
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(pin_status(), 0x9000);
	for (int i = 4; i > 0; i--)
		CHECK_EQ(verify("222222"), 0x63c0 + i);
	CHECK_EQ(verify("222222"), 0x6983);
	for (int i = 3; i > 0; i--)
		CHECK_EQ(unblock_pin("22222222", "333333"), 0x63c0 + i);
	CHECK_EQ(unblock_pin("22222222", "333333"), 0x6983);
	CHECK_EQ(unblock_pin("12345678", "333333"), 0x6983);
}

TEST(reset)
{
	uint8_t chuid[61], serial[4], d[3 + 16] = { ALG_AES128, 0x9b, 16 };

	start();
	authenticate();
	fill_blob(10);
	memcpy(d + 3, blob + 3000, 16);
	CHECK_EQ(put_data(0x05, blob, 1500), 0x9000);
	CHECK_EQ(put_data(0x0d, blob, 20), 0x9000);
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, -1, -1), 0x9000);
	CHECK_EQ(import_rsa(0x82, -1), 0x9000);
	CHECK_EQ(cmd(0xff, 0xff, 0xff, d, sizeof(d)), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x02), 0x9000);
	memcpy(chuid, rbuf, sizeof(chuid));
	CHECK_EQ(cmd(0xf8, 0x00, 0x00, NULL, 0), 0x9000);
	memcpy(serial, rbuf, 4);
	CHECK_EQ(change_puk("12345678", "87654321"), 0x9000);

	/* Not while the PIN or the PUK works */
	CHECK_EQ(cmd(0xfb, 0x00, 0x00, NULL, 0), 0x6985);
	for (int i = 0; i < 3; i++)
		(void)verify("999999");
	CHECK_EQ(pin_status(), 0x6983);
	CHECK_EQ(cmd(0xfb, 0x00, 0x00, NULL, 0), 0x6985);
	for (int i = 0; i < 2; i++)
		(void)unblock_pin("00000000", "111111");
	CHECK_EQ(cmd(0xfb, 0x00, 0x00, NULL, 0), 0x6985);
	CHECK_EQ(unblock_pin("00000000", "111111"), 0x6983);
	CHECK_EQ(cmd(0xfb, 0x00, 0x01, NULL, 0), 0x6a86);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x9000);

	CHECK_EQ(cmd(0xfb, 0x00, 0x00, NULL, 0), 0x9000);
	/* The management key has to be shown again, and is the default */
	CHECK(!is_admin());
	CHECK_EQ(pin_status(), 0x63c3);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x6a88);
	CHECK_EQ(cmd(0xf7, 0x00, 0x82, NULL, 0), 0x6a88);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x6a82);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x0d), 0x6a82);
	CHECK(!mock_flash_contains(ec_priv, 32));
	CHECK(!mock_flash_contains(rsa_p, 128));
	CHECK(!mock_flash_contains(blob + 1000, 500));
	CHECK(!mock_flash_contains(d + 3, 16));
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(change_puk("12345678", "12345678"), 0x9000);
	authenticate();
	CHECK_EQ(cmd(0xf7, 0x00, 0x9b, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, "\x01\x01\x03\x02\x02\x01\x01\x05\x01\x01", 10);
	/* A new CHUID, the same serial number */
	CHECK_EQ(get_data(0x5f, 0xc1, 0x02), 0x9000);
	CHECK_EQ(rlen, sizeof(chuid));
	CHECK(memcmp(rbuf, chuid, sizeof(chuid)) != 0);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x07), 0x9000);
	CHECK_EQ(cmd(0xf8, 0x00, 0x00, NULL, 0), 0x9000);
	CHECK_MEM(rbuf, serial, 4);
	/* Only the records of this applet were touched */
	for (int i = 0; i < 256; i++) {
		int r = store_read(PIV_ID(i), NULL, 0);

		if (i <= PIV_REC_DIR || i == PIV_REC_OBJ
				|| i == PIV_REC_OBJ + 4)
			CHECK(r == 0 || r == STORE_ERR_SIZE);
		else
			CHECK_EQ(r, STORE_ERR_NOT_FOUND);
	}
}

TEST(reset_keeps_other_records)
{
	uint16_t other = STORE_ID(STORE_OWNER_OPENPGP, PIV_REC_KEY);
	uint8_t x[4] = { 1, 2, 3, 4 }, y[4];

	start();
	CHECK_EQ(store_write(other, x, sizeof(x)), 0);
	for (int i = 0; i < 3; i++) {
		(void)verify("999999");
		(void)unblock_pin("00000000", "111111");
	}
	CHECK_EQ(cmd(0xfb, 0x00, 0x00, NULL, 0), 0x9000);
	CHECK_EQ(store_read(other, y, sizeof(y)), 4);
	CHECK_MEM(x, y, 4);
}

/* What a session holds is gone when the card is reset */
TEST(session_ends_with_power)
{
	uint8_t hash[32] = { 3 };

	start();
	authenticate();
	CHECK_EQ(import_ec(0x9a, ec_priv, 32, -1, 1), 0x9000);
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
	CHECK(host_exchange(ICC_POWER_ON, NULL, 0));
	CHECK_EQ(select_piv(), 0x9000);
	CHECK_EQ(pin_status(), 0x63c3);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x6982);
	CHECK(!is_admin());
	/* The key itself is still there */
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK_EQ(sign(ALG_P256, 0x9a, hash, 32), 0x9000);
}

/* Another applet being selected ends the session as well */
TEST(deselect_ends_session)
{
	start();
	authenticate();
	CHECK_EQ(verify("123456"), 0x9000);
	CHECK(piv_session.pin_ok && piv_session.mgm_ok);
	applet_piv.deselect();
	CHECK(!piv_session.pin_ok && !piv_session.mgm_ok);
	CHECK(!piv_session.pin_fresh && !piv_session.touch_valid);
}

/* The store is full: commands fail, nothing breaks */
TEST(store_full)
{
	uint8_t fill[2000];
	int n = 0;

	start();
	authenticate();
	memset(fill, 0x77, sizeof(fill));
	while (n < 255 && store_write(STORE_ID(STORE_OWNER_OATH, n), fill,
			sizeof(fill)) == 0)
		n++;
	CHECK(n > 30 && n < 60);
	for (size_t size = 500; size >= 4; size /= 5) {
		while (n < 200 && store_write(STORE_ID(STORE_OWNER_OATH, n),
				fill, size) == 0)
			n++;
	}
	fill_blob(11);
	CHECK_EQ(put_data(0x05, blob, 1900), 0x6a84);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x6a82);
	CHECK_EQ(store_read(PIV_ID(PIV_REC_OBJ + 8), NULL, 0),
			STORE_ERR_NOT_FOUND);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x02), 0x9000);
	CHECK_EQ(import_rsa(0x9a, -1), 0x6a84);
	CHECK_EQ(cmd(0xf7, 0x00, 0x9a, NULL, 0), 0x6a88);
	CHECK_EQ(store_delete(STORE_ID(STORE_OWNER_OATH, 0)), 0);
	CHECK_EQ(put_data(0x05, blob, 1900), 0x9000);
	CHECK_EQ(get_data(0x5f, 0xc1, 0x05), 0x9000);
	CHECK(got_object(blob, 1900));
}

TEST_MAIN()
