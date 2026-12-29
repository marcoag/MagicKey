/*
 * OpenPGP card applet, driven as a host would: CCID messages through the
 * real dispatcher, with the command sequences GnuPG sends.
 *
 * The on-card generation of an RSA key takes a few seconds here. Set
 * OPENPGP_TEST_SKIP_RSA_KEYGEN=1 in the environment to leave it out.
 */
#include <stdlib.h>

#include "bearssl.h"

#include "apps/openpgp/openpgp_priv.h"
#include "core/pin.h"
#include "core/store.h"
#include "core/time.h"
#include "core/ui.h"
#include "mock_ui_ext.h"
#include "transport/ccid.h"
#include "test.h"

/* The host side of CCID */

#define HEADER 10
#define ICC_POWER_ON 0x62
#define ICC_POWER_OFF 0x63
#define XFR_BLOCK 0x6f
#define DATA_BLOCK 0x80

static uint8_t seq_no;
static int wtx_count; /* time extension requests seen */
static uint8_t wtx_mult; /* the multiplier of the last one */
static uint8_t msg_error; /* bError of the last message */
static uint8_t rbuf[8192]; /* response data of the last command */
static int rlen;

static void host_send(uint8_t type, const uint8_t *data, size_t len)
{
	static uint8_t msg[HEADER + 4096];
	size_t total = HEADER + len, off = 0;

	memset(msg, 0, HEADER);
	msg[0] = type;
	msg[1] = len & 0xff;
	msg[2] = (len >> 8) & 0xff;
	msg[6] = ++seq_no;
	if (len)
		memcpy(msg + HEADER, data, len);
	while (total - off >= USB_PACKET_SIZE) {
		mock_usb_host_ccid_send(msg + off, USB_PACKET_SIZE);
		off += USB_PACKET_SIZE;
	}
	if (total - off)
		mock_usb_host_ccid_send(msg + off, total - off);
}

/* The next message of the device; returns the length of its data or -1 */
static int host_recv(uint8_t *type, uint8_t *status, uint8_t *data, size_t max)
{
	static uint8_t msg[HEADER + 4096];
	uint8_t packet[USB_PACKET_SIZE];
	size_t total = 0;
	int n;

	do {
		n = mock_usb_host_ccid_recv(packet);
		if (n < 0 || total + n > sizeof(msg))
			return -1;
		memcpy(msg + total, packet, n);
		total += n;
	} while (n == USB_PACKET_SIZE);
	if (total < HEADER || total - HEADER > max)
		return -1;
	*type = msg[0];
	*status = msg[7];
	msg_error = msg[8];
	CHECK_EQ(msg[6], seq_no);
	memcpy(data, msg + HEADER, total - HEADER);
	return total - HEADER;
}

/* One command APDU; the response data is appended to rbuf */
static uint16_t xfr(const uint8_t *apdu, size_t len)
{
	uint8_t data[2100];
	uint8_t type, status;
	int n;

	host_send(XFR_BLOCK, apdu, len);
	ccid_task();
	for (;;) {
		n = host_recv(&type, &status, data, sizeof(data));
		if (n < 0) {
			CHECK(!"no answer");
			return 0;
		}
		CHECK_EQ(type, DATA_BLOCK);
		if ((status & 0xc0) != 0x80)
			break;
		wtx_count++;
		wtx_mult = msg_error;
	}
	CHECK_EQ(status, 0);
	if (n < 2 || rlen + n - 2 > (int)sizeof(rbuf)) {
		CHECK(!"bad answer");
		return 0;
	}
	memcpy(rbuf + rlen, data, n - 2);
	rlen += n - 2;
	return (data[n - 2] << 8) | data[n - 1];
}

/* A command with everything GET RESPONSE brings */
static uint16_t run(const uint8_t *apdu, size_t len)
{
	uint16_t sw;

	rlen = 0;
	sw = xfr(apdu, len);
	while ((sw >> 8) == 0x61) {
		uint8_t next[5] = { 0x00, 0xc0, 0x00, 0x00, sw & 0xff };

		sw = xfr(next, sizeof(next));
	}
	return sw;
}

/* The same for an APDU written as a string */
static uint16_t raw(const char *apdu, size_t len)
{
	return run((const uint8_t *)apdu, len);
}

enum { SHORT, EXTENDED, CHAINED };

static uint16_t cmd_as(int how, uint8_t cla, uint8_t ins, uint8_t p1,
		uint8_t p2, const void *bytes, size_t lc)
{
	static uint8_t apdu[4200];
	const uint8_t *data = bytes;
	size_t n = 0;

	if (how == CHAINED) {
		/* As GnuPG does without extended length: 254 bytes a piece */
		while (lc > 254) {
			apdu[0] = cla | 0x10;
			apdu[1] = ins;
			apdu[2] = p1;
			apdu[3] = p2;
			apdu[4] = 254;
			memcpy(apdu + 5, data, 254);
			rlen = 0;
			uint16_t sw = xfr(apdu, 5 + 254);
			if (sw != SW_OK)
				return sw;
			data += 254;
			lc -= 254;
		}
		how = SHORT;
	}
	apdu[n++] = cla;
	apdu[n++] = ins;
	apdu[n++] = p1;
	apdu[n++] = p2;
	if (how == SHORT) {
		if (lc) {
			apdu[n++] = lc;
			memcpy(apdu + n, data, lc);
			n += lc;
		}
		apdu[n++] = 0x00;
	} else {
		apdu[n++] = 0x00;
		if (lc) {
			apdu[n++] = lc >> 8;
			apdu[n++] = lc & 0xff;
			memcpy(apdu + n, data, lc);
			n += lc;
		}
		apdu[n++] = 0x00;
		apdu[n++] = 0x00;
	}
	return run(apdu, n);
}

static uint16_t cmd(uint8_t ins, uint8_t p1, uint8_t p2, const void *data,
		size_t lc)
{
	return cmd_as(lc > 255 ? EXTENDED : SHORT, 0x00, ins, p1, p2, data, lc);
}

static const uint8_t aid[] = { 0xd2, 0x76, 0x00, 0x01, 0x24, 0x01 };

static uint16_t select_app(void)
{
	return cmd(0xa4, 0x04, 0x00, aid, sizeof(aid));
}

static void power_on(void)
{
	uint8_t data[64], type, status;

	host_send(ICC_POWER_ON, NULL, 0);
	ccid_task();
	CHECK(host_recv(&type, &status, data, sizeof(data)) > 0);
}

static void power_off(void)
{
	uint8_t data[64], type, status;

	host_send(ICC_POWER_OFF, NULL, 0);
	ccid_task();
	CHECK(host_recv(&type, &status, data, sizeof(data)) == 0);
}

/* A new card, powered and selected */
static void fresh(void)
{
	uint8_t notify[USB_CCID_NOTIFY_SIZE];

	seq_no = 0;
	wtx_count = 0;
	ccid_init();
	ccid_task();
	(void)mock_usb_host_ccid_recv_notify(notify);
	power_on();
	CHECK_EQ(select_app(), SW_OK);
}

static uint16_t get(uint16_t tag)
{
	return cmd(0xca, tag >> 8, tag & 0xff, NULL, 0);
}

static uint16_t put(uint16_t tag, const void *data, size_t len)
{
	return cmd(0xda, tag >> 8, tag & 0xff, data, len);
}

static uint16_t verify(uint8_t p2, const char *pin)
{
	return cmd(0x20, 0x00, p2, pin, strlen(pin));
}

static void admin(void)
{
	CHECK_EQ(verify(0x83, "12345678"), SW_OK);
}

/* All three: what most tests need before they use keys */
static void login(void)
{
	admin();
	CHECK_EQ(verify(0x81, "123456"), SW_OK);
	CHECK_EQ(verify(0x82, "123456"), SW_OK);
}

/* The response is exactly these bytes */
static bool got(const void *data, int len)
{
	return rlen == len && !memcmp(rbuf, data, len);
}

/* Finds an object in BER-TLV data, also inside constructed ones */
static const uint8_t *find(const uint8_t *buf, int len, uint16_t want,
		int *out_len)
{
	const uint8_t *p = buf, *end = buf + len, *val;
	uint16_t tag, l;

	while (p < end && openpgp_tlv(&p, end, &tag, &l, &val)) {
		if (tag == want) {
			*out_len = l;
			return val;
		}
		if ((tag > 0xff ? tag >> 8 : tag) & 0x20) {
			const uint8_t *in = find(val, l, want, out_len);

			if (in)
				return in;
		}
	}
	return NULL;
}

/* PW status bytes */
static void check_tries(int pw1, int rc, int pw3)
{
	CHECK_EQ(get(0xc4), SW_OK);
	CHECK_EQ(rlen, 7);
	CHECK_EQ(rbuf[4], pw1);
	CHECK_EQ(rbuf[5], rc);
	CHECK_EQ(rbuf[6], pw3);
}

static void set_uif(int slot, uint8_t value)
{
	uint8_t uif[2] = { value, 0x20 };

	CHECK_EQ(put(0xd6 + slot, uif, 2), SW_OK);
}

static void touch_off(void)
{
	for (int i = 0; i < 3; i++)
		set_uif(i, 0);
}

static const uint8_t attr_rsa2048[] = { 0x01, 0x08, 0x00, 0x00, 0x20, 0x02 };
static const uint8_t attr_ecdsa_p256[] = {
	0x13, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
};
static const uint8_t attr_ecdh_p256[] = {
	0x12, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
};
static const uint8_t attr_x25519[] = {
	0x12, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
};

static const uint8_t crt_tag[3] = { 0xb6, 0xb8, 0xa4 };

/* GENERATE ASYMMETRIC KEY PAIR; p1 80 makes a key, 81 reads it */
static uint16_t genkey(uint8_t p1, int slot)
{
	uint8_t crt[2] = { crt_tag[slot], 0x00 };

	return cmd(0x47, p1, 0x00, crt, 2);
}

/* The public key of a slot from the card */
static bool card_ec_pub(int slot, uint8_t *pub, int want)
{
	const uint8_t *v;
	int l;

	CHECK_EQ(genkey(0x81, slot), SW_OK);
	v = find(rbuf, rlen, 0x86, &l);
	if (!v || l != want) {
		CHECK(!"no public key");
		return false;
	}
	memcpy(pub, v, l);
	return true;
}

static uint8_t card_n[256], card_e[4];
static br_rsa_public_key card_rsa;

static bool card_rsa_pub(int slot)
{
	const uint8_t *n, *e;
	int nl, el;

	CHECK_EQ(genkey(0x81, slot), SW_OK);
	CHECK(rlen > 4 && rbuf[0] == 0x7f && rbuf[1] == 0x49);
	n = find(rbuf, rlen, 0x81, &nl);
	e = find(rbuf, rlen, 0x82, &el);
	if (!n || !e || nl != 256 || el < 1 || el > 4) {
		CHECK(!"no public key");
		return false;
	}
	memcpy(card_n, n, 256);
	memcpy(card_e, e, el);
	card_rsa.n = card_n;
	card_rsa.nlen = 256;
	card_rsa.e = card_e;
	card_rsa.elen = el;
	return true;
}

static void sha256(const void *data, size_t len, uint8_t hash[32])
{
	br_sha256_context ctx;

	br_sha256_init(&ctx);
	br_sha256_update(&ctx, data, len);
	br_sha256_out(&ctx, hash);
}

/* DigestInfo of a SHA-256 hash, as GnuPG sends it for RSA */
static void digest_info(const uint8_t hash[32], uint8_t di[51])
{
	static const uint8_t prefix[19] = {
		0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
		0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
	};

	memcpy(di, prefix, 19);
	memcpy(di + 19, hash, 32);
}

/* Is the response an RSA signature of the hash by the key card_rsa? */
static bool rsa_sig_ok(const uint8_t hash[32])
{
	uint8_t out[32];

	if (rlen != 256)
		return false;
	if (!br_rsa_i31_pkcs1_vrfy(rbuf, 256, BR_HASH_OID_SHA256, 32,
			&card_rsa, out))
		return false;
	return !memcmp(out, hash, 32);
}

/* Is the response an ECDSA signature r | s of the hash? */
static bool ecdsa_sig_ok(const uint8_t *pub, const uint8_t *hash, size_t len)
{
	br_ec_public_key pk = { BR_EC_secp256r1, (unsigned char *)pub, 65 };

	if (rlen != 64)
		return false;
	return br_ecdsa_i31_vrfy_raw(&br_ec_p256_m31, hash, len, &pk, rbuf,
			64) == 1;
}

static uint16_t sign(const void *data, size_t len)
{
	return cmd(0x2a, 0x9e, 0x9a, data, len);
}

static uint16_t decipher_as(int how, const void *data, size_t len)
{
	return cmd_as(how, 0x00, 0x2a, 0x80, 0x86, data, len);
}

static uint16_t authenticate(const void *data, size_t len)
{
	return cmd(0x88, 0x00, 0x00, data, len);
}

static int sig_count(void)
{
	CHECK_EQ(get(0x7a), SW_OK);
	CHECK_EQ(rlen, 7);
	CHECK_EQ(rbuf[0], 0x7a);
	CHECK_EQ(rbuf[2], 0x93);
	return (rbuf[4] << 16) | (rbuf[5] << 8) | rbuf[6];
}

/* Key templates for import */

static size_t tl(uint8_t *out, uint16_t tag, size_t len)
{
	size_t n = 0;

	if (tag > 0xff)
		out[n++] = tag >> 8;
	out[n++] = tag & 0xff;
	if (len >= 0x100) {
		out[n++] = 0x82;
		out[n++] = len >> 8;
	} else if (len >= 0x80) {
		out[n++] = 0x81;
	}
	out[n++] = len & 0xff;
	return n;
}

struct part {
	uint8_t tag;
	const uint8_t *data;
	size_t len;
};

/* 4D { crt 00, 7F48 { tags and lengths }, 5F48 { values } } */
static size_t template(uint8_t *out, uint8_t crt, const struct part *parts,
		int count)
{
	uint8_t hdr[64], val[1500], body[1700];
	size_t hl = 0, vl = 0, n = 0, bl = 0;

	for (int i = 0; i < count; i++) {
		hl += tl(hdr + hl, parts[i].tag, parts[i].len);
		memcpy(val + vl, parts[i].data, parts[i].len);
		vl += parts[i].len;
	}
	body[bl++] = crt;
	body[bl++] = 0x00;
	bl += tl(body + bl, 0x7f48, hl);
	memcpy(body + bl, hdr, hl);
	bl += hl;
	bl += tl(body + bl, 0x5f48, vl);
	memcpy(body + bl, val, vl);
	bl += vl;
	n = tl(out, 0x4d, bl);
	memcpy(out + n, body, bl);
	return n + bl;
}

static uint16_t import_as(int how, int slot, const struct part *parts,
		int count)
{
	uint8_t t[1800];
	size_t n = template(t, crt_tag[slot], parts, count);

	return cmd_as(how, 0x00, 0xdb, 0x3f, 0xff, t, n);
}

static uint16_t import(int slot, const struct part *parts, int count)
{
	return import_as(EXTENDED, slot, parts, count);
}

/* Test keys */

static const uint8_t rsa_n[256] = {
	0xda, 0xa8, 0x66, 0x71, 0x7a, 0x9f, 0xa9, 0x34, 0x22, 0xce, 0x8e, 0xce,
	0xd2, 0x80, 0x95, 0xec, 0x52, 0x7d, 0x43, 0x78, 0xac, 0x43, 0xeb, 0x3c,
	0xc2, 0xc1, 0xad, 0xfd, 0xbc, 0x93, 0x28, 0x53, 0xac, 0x4f, 0xc1, 0xfc,
	0xb7, 0xaa, 0x80, 0x68, 0x7a, 0x56, 0xa5, 0x17, 0x33, 0xbe, 0x53, 0x6d,
	0xbf, 0x0d, 0xe4, 0xd5, 0x33, 0xb8, 0x3e, 0x39, 0x2c, 0xc2, 0x48, 0x03,
	0xe8, 0xbf, 0x93, 0xba, 0x0f, 0x4c, 0x36, 0x25, 0x8b, 0x2a, 0x24, 0xc7,
	0x58, 0x3f, 0x57, 0x12, 0x57, 0xdb, 0x16, 0x24, 0x08, 0x83, 0x2b, 0x77,
	0xc3, 0x36, 0x55, 0xf5, 0x2d, 0xb3, 0xf7, 0x71, 0x58, 0x7e, 0x9a, 0xd1,
	0x85, 0x52, 0x6f, 0xea, 0xf8, 0x27, 0xd3, 0xac, 0x44, 0x8b, 0x51, 0x43,
	0x61, 0xd1, 0x9f, 0xc0, 0x90, 0x4c, 0xfc, 0x7f, 0xac, 0x6f, 0x12, 0x18,
	0xac, 0xcb, 0xaf, 0x87, 0xc8, 0x7b, 0x11, 0x88, 0xa6, 0x9f, 0x54, 0x47,
	0x36, 0x4f, 0x35, 0x73, 0x4a, 0x66, 0x64, 0xae, 0x18, 0xed, 0x68, 0xe3,
	0xff, 0x10, 0x59, 0x3b, 0xbc, 0x48, 0x1f, 0xfe, 0x8b, 0x08, 0x74, 0x14,
	0x11, 0x6c, 0xf0, 0x58, 0xd6, 0xb5, 0x08, 0x50, 0x53, 0x16, 0x81, 0xca,
	0x39, 0xf2, 0x8a, 0x64, 0xbf, 0xc1, 0x6a, 0x59, 0xfa, 0xa8, 0xb2, 0x8d,
	0xab, 0x83, 0x45, 0xe1, 0xd6, 0x3d, 0x86, 0xa0, 0x30, 0x54, 0xdc, 0x8d,
	0x33, 0xe6, 0x45, 0x82, 0x27, 0x04, 0xf1, 0xa2, 0x64, 0x85, 0x0b, 0x81,
	0x80, 0x5f, 0xb3, 0xac, 0x60, 0xf0, 0x79, 0xc9, 0x5f, 0xc8, 0xff, 0xef,
	0xd6, 0x34, 0x26, 0xf6, 0x6e, 0x11, 0x47, 0xc3, 0x8e, 0xeb, 0xda, 0x90,
	0xe0, 0x6a, 0x61, 0xad, 0x19, 0x5a, 0xd5, 0xb4, 0x4c, 0x0c, 0x94, 0x19,
	0x85, 0xb7, 0xfc, 0x4c, 0x92, 0xf1, 0x9f, 0xa0, 0x22, 0x73, 0x65, 0x65,
	0x02, 0xc1, 0x3d, 0x6d,
};

static const uint8_t rsa_p[128] = {
	0xf7, 0xeb, 0xd7, 0xfc, 0x1b, 0x3f, 0x45, 0xb4, 0xc6, 0x0c, 0x59, 0x69,
	0x34, 0x10, 0xb2, 0x05, 0xda, 0x16, 0x6c, 0xf2, 0x51, 0xa5, 0xaf, 0x90,
	0xa2, 0xa8, 0x76, 0xdf, 0xa4, 0x73, 0x9c, 0x18, 0xb4, 0x48, 0x96, 0x3f,
	0xc6, 0xec, 0x1b, 0x44, 0x07, 0xf0, 0x71, 0x10, 0x1c, 0x7c, 0xd9, 0x06,
	0x2c, 0xf1, 0xbb, 0x17, 0x02, 0x4f, 0x87, 0x1d, 0x31, 0x53, 0x52, 0x83,
	0x93, 0x5f, 0xe4, 0x8a, 0x41, 0xfa, 0x86, 0x82, 0x09, 0x9a, 0x70, 0x4d,
	0xa5, 0x56, 0x87, 0x20, 0x75, 0x3b, 0x7b, 0xa7, 0xb9, 0x67, 0x55, 0xa0,
	0x53, 0x72, 0x0c, 0xd9, 0x4a, 0xc7, 0x9e, 0xe4, 0x16, 0x27, 0x85, 0xc3,
	0x3e, 0x95, 0xb7, 0x7b, 0x0b, 0x92, 0xcc, 0xd9, 0x2d, 0x78, 0xc0, 0xf6,
	0xf2, 0x98, 0xc3, 0x24, 0xd5, 0x27, 0xcd, 0x92, 0xbf, 0x04, 0xa5, 0x76,
	0x55, 0x7e, 0xbb, 0xe6, 0x80, 0xfc, 0x98, 0xa1,
};

static const uint8_t rsa_q[128] = {
	0xe1, 0xc8, 0x70, 0xec, 0x71, 0x62, 0x5b, 0x70, 0xc1, 0x4a, 0xb7, 0x14,
	0x2f, 0x38, 0x94, 0x64, 0x98, 0xdd, 0xb9, 0x59, 0x66, 0xa6, 0x79, 0x6b,
	0x1f, 0x1d, 0xe0, 0x60, 0x77, 0x44, 0x16, 0x5e, 0x6b, 0xf4, 0xec, 0xd9,
	0xcc, 0x1c, 0x2a, 0x4a, 0xe8, 0x7a, 0x4c, 0x95, 0x2c, 0x90, 0x0d, 0xc8,
	0xe3, 0x18, 0x58, 0x1c, 0x97, 0xdd, 0xb4, 0xf3, 0x14, 0x2b, 0xca, 0x8c,
	0xa5, 0xd5, 0xcd, 0xe6, 0xe7, 0x06, 0x5c, 0xcb, 0x04, 0x06, 0xf7, 0x0c,
	0xa1, 0x61, 0xe3, 0x62, 0xf4, 0x3b, 0x58, 0x45, 0xf4, 0x0d, 0x1f, 0x63,
	0xba, 0x74, 0x7b, 0x6f, 0x92, 0x7b, 0xdc, 0xa2, 0x0d, 0xca, 0x6e, 0xa0,
	0x7f, 0xff, 0xfe, 0xd4, 0x53, 0xa5, 0xdd, 0x5e, 0x47, 0x5b, 0x10, 0xdd,
	0x6d, 0xad, 0x9e, 0x7f, 0x5b, 0xac, 0x25, 0xdb, 0x67, 0x52, 0x1d, 0xa8,
	0xaf, 0xdb, 0xeb, 0xe4, 0x96, 0x6e, 0x35, 0x4d,
};

static const uint8_t rsa_dp[128] = {
	0x60, 0xc6, 0x51, 0x02, 0xf9, 0xe7, 0xd2, 0xdf, 0xe3, 0xc7, 0x02, 0x47,
	0xcc, 0xa9, 0x0f, 0xb4, 0xb5, 0x12, 0xb7, 0xe8, 0x46, 0xf2, 0xb3, 0xfb,
	0x73, 0x62, 0xeb, 0x34, 0x15, 0x4f, 0x83, 0x89, 0x29, 0x26, 0x84, 0x6f,
	0xd4, 0xc8, 0x69, 0x44, 0x3f, 0x0d, 0x1e, 0x35, 0x39, 0xc9, 0x8a, 0x35,
	0x9c, 0xe9, 0xa7, 0x2c, 0x2e, 0x1c, 0xb9, 0x13, 0x2e, 0x23, 0xe6, 0x3b,
	0xb2, 0x15, 0x66, 0x72, 0x89, 0x9a, 0xaf, 0x52, 0xa7, 0x48, 0xff, 0xb9,
	0x6f, 0x66, 0xbd, 0x4c, 0x70, 0x36, 0x8d, 0xe8, 0x44, 0xb9, 0x0f, 0x75,
	0x8b, 0xdd, 0x23, 0x22, 0xd6, 0xcb, 0xe1, 0x3c, 0x0b, 0x61, 0xd6, 0x17,
	0x06, 0xa1, 0x0e, 0x84, 0x1b, 0x5a, 0x6c, 0x58, 0x02, 0x25, 0xf6, 0xbc,
	0xee, 0xa9, 0xae, 0xd2, 0xfb, 0xd9, 0x93, 0xa7, 0x4a, 0xa5, 0x17, 0xa9,
	0x7f, 0x69, 0xff, 0x12, 0xd5, 0x1a, 0xc4, 0xc1,
};

static const uint8_t rsa_dq[128] = {
	0xd7, 0xee, 0xf1, 0x40, 0xd0, 0x77, 0xb6, 0xe8, 0x31, 0x94, 0x99, 0x5f,
	0xae, 0x81, 0xb8, 0x3a, 0x35, 0x90, 0xe8, 0x71, 0x3e, 0x21, 0x3c, 0xc2,
	0x5c, 0x72, 0x20, 0x63, 0x61, 0xed, 0x36, 0x4f, 0x7b, 0x84, 0x34, 0xf9,
	0x5f, 0xa2, 0x18, 0x38, 0xa7, 0xfa, 0x3f, 0x3f, 0xf3, 0xec, 0x99, 0xa2,
	0x64, 0xbe, 0xa5, 0x96, 0x43, 0x10, 0x00, 0xbc, 0xf1, 0xaf, 0xa7, 0xf9,
	0xb7, 0xa8, 0xb1, 0x51, 0x81, 0xe5, 0xad, 0xdd, 0x63, 0xae, 0x9d, 0x9b,
	0xf0, 0xc4, 0x43, 0xca, 0x21, 0xb6, 0x98, 0x07, 0xdf, 0x0e, 0xa5, 0xd4,
	0xa5, 0x40, 0x3d, 0xc5, 0x49, 0x1d, 0x38, 0xb7, 0xab, 0xe4, 0xcc, 0xc4,
	0xa7, 0x66, 0x57, 0x7b, 0x0d, 0xbc, 0xf5, 0xe7, 0xf2, 0xea, 0x7f, 0x48,
	0xa6, 0x5a, 0x83, 0xd9, 0x5d, 0xfd, 0x57, 0xff, 0x6b, 0xe3, 0x37, 0x06,
	0x5b, 0x9a, 0x43, 0x12, 0xcd, 0x63, 0xfd, 0x89,
};

static const uint8_t rsa_iq[128] = {
	0x27, 0x41, 0xcc, 0xb6, 0x7e, 0xbb, 0x2b, 0x72, 0x09, 0x6f, 0xd0, 0x35,
	0x4c, 0x99, 0x70, 0x17, 0x97, 0xdb, 0x39, 0x3f, 0xb8, 0xf1, 0x17, 0xf1,
	0x5b, 0xea, 0x97, 0x91, 0xb3, 0x2a, 0x41, 0x73, 0xd5, 0xb3, 0x5b, 0x5b,
	0xd9, 0xa1, 0xca, 0xe6, 0x56, 0xf4, 0xad, 0x16, 0x7d, 0xdb, 0x2b, 0xd7,
	0x4a, 0x72, 0xcb, 0x52, 0x37, 0x0a, 0x00, 0xa5, 0x0d, 0x6a, 0x10, 0x2e,
	0xb8, 0xbe, 0x01, 0xab, 0xd3, 0xba, 0xe7, 0x59, 0xd6, 0x46, 0xc8, 0x95,
	0xc2, 0x44, 0x47, 0xc8, 0x4e, 0x62, 0xd5, 0xe3, 0xa9, 0x75, 0xb3, 0x1a,
	0xa6, 0x67, 0x3a, 0x42, 0xfe, 0x0a, 0xf8, 0x0c, 0xe7, 0x91, 0x3a, 0x53,
	0xfb, 0x48, 0xb3, 0x4d, 0x0c, 0x87, 0xaf, 0x8b, 0x11, 0x13, 0xba, 0xb8,
	0xb9, 0xf5, 0x68, 0xf4, 0x83, 0x6c, 0xca, 0x0c, 0x03, 0x03, 0xf0, 0x45,
	0x18, 0x66, 0xb8, 0xbd, 0x4a, 0xe8, 0x6f, 0xf8,
};

/* PKCS#1 v1.5 signature over SHA-256("sample") */
static const uint8_t rsa_sig_sample[256] = {
	0x3c, 0x11, 0xde, 0xa9, 0x7c, 0x77, 0x84, 0x3c, 0xb4, 0xd9, 0x60, 0xab,
	0xce, 0xf4, 0x5c, 0xae, 0x6e, 0x08, 0x7c, 0xc9, 0x66, 0xe3, 0x00, 0x30,
	0xab, 0xb3, 0xb3, 0x4a, 0x2c, 0xc8, 0x6d, 0x25, 0xd1, 0x35, 0x16, 0xbb,
	0xf1, 0x44, 0xba, 0x95, 0x33, 0x3b, 0xcf, 0xaf, 0x3f, 0x3b, 0xf0, 0x2a,
	0xc6, 0xe6, 0x97, 0xc4, 0x76, 0x4d, 0x71, 0x47, 0xa1, 0xab, 0x28, 0x35,
	0xaa, 0xa7, 0xf3, 0x0a, 0xf7, 0xd1, 0xdf, 0xf3, 0x8c, 0x61, 0x8d, 0x71,
	0x73, 0x71, 0xab, 0x5c, 0x71, 0x39, 0xcb, 0x2d, 0x7d, 0xa9, 0x0c, 0x42,
	0x42, 0x10, 0x4b, 0xb3, 0x0a, 0xd2, 0xb6, 0x06, 0x4c, 0x6f, 0x74, 0xa5,
	0xbb, 0xff, 0x2b, 0x27, 0x6e, 0x3c, 0x74, 0x43, 0x04, 0x35, 0x1a, 0x61,
	0x85, 0xa2, 0x0c, 0x57, 0xfb, 0xe0, 0x8e, 0xda, 0xc4, 0x2b, 0x5f, 0x42,
	0x59, 0x81, 0xb1, 0xc7, 0xa8, 0x3b, 0x86, 0xd1, 0x15, 0xe0, 0xcf, 0xe4,
	0x7a, 0x68, 0x2a, 0xca, 0x73, 0x93, 0x6d, 0xbe, 0x0f, 0xe6, 0x34, 0x75,
	0xf2, 0x00, 0x5a, 0x93, 0x7f, 0x43, 0xb0, 0xd3, 0xd2, 0x9f, 0xf8, 0x7a,
	0xfe, 0x09, 0x35, 0x64, 0xc1, 0xb3, 0x2c, 0x55, 0x1b, 0xdc, 0xff, 0xe0,
	0x3f, 0x3d, 0xe2, 0x3d, 0x00, 0xb2, 0x8f, 0x0f, 0x6a, 0x29, 0xcd, 0x89,
	0x67, 0xbd, 0x00, 0x77, 0x29, 0xd7, 0x39, 0xff, 0x5b, 0xae, 0x88, 0x04,
	0x04, 0x52, 0xcc, 0xa5, 0x03, 0xec, 0x5e, 0xef, 0xe7, 0xf1, 0x70, 0x7f,
	0x32, 0xda, 0x58, 0xee, 0x9e, 0x4e, 0x63, 0xf4, 0x40, 0xf1, 0x3d, 0xcd,
	0x14, 0xb7, 0xd3, 0xec, 0x9f, 0x3f, 0x52, 0xd7, 0xd7, 0x3c, 0xbb, 0x23,
	0xfe, 0xc8, 0xf5, 0xec, 0xbb, 0xbf, 0x82, 0xb8, 0x56, 0x51, 0xb5, 0xd9,
	0x1c, 0x25, 0x8b, 0x1f, 0xb8, 0xa5, 0x64, 0x6e, 0xbe, 0x63, 0x02, 0xd8,
	0x6a, 0xa4, 0x02, 0x42,
};

static const uint8_t rsa_e[4] = { 0x00, 0x01, 0x00, 0x01 };

/* With the CRT values, in the order GnuPG sends them */
static const struct part rsa_parts[] = {
	{ 0x91, rsa_e, sizeof(rsa_e) },
	{ 0x92, rsa_p, sizeof(rsa_p) },
	{ 0x93, rsa_q, sizeof(rsa_q) },
	{ 0x94, rsa_iq, sizeof(rsa_iq) },
	{ 0x95, rsa_dp, sizeof(rsa_dp) },
	{ 0x96, rsa_dq, sizeof(rsa_dq) },
};

/* RFC 6979 A.2.5: a P-256 key and its signature of "sample" with SHA-256 */
static const uint8_t p256_d[32] = {
	0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21,
	0x57, 0x67, 0xb1, 0xd6, 0x93, 0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8,
	0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
};
static const uint8_t p256_pub[65] = {
	0x04,
	0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb,
	0x74, 0xc6, 0x35, 0x6d, 0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61,
	0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6,
	0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9,
	0xe9, 0x56, 0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e,
	0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99,
};
static const uint8_t p256_sig_sample[64] = {
	0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd,
	0x9c, 0xd4, 0x5e, 0x81, 0xd6, 0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa,
	0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16,
	0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7,
	0xa1, 0xb6, 0xe2, 0x9f, 0x65, 0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf,
	0xf4, 0x06, 0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8,
};
static const struct part p256_parts[] = { { 0x92, p256_d, 32 } };

/*
 * RFC 7748 6.1. The private key is turned around: an OpenPGP card gets
 * it as a big-endian number.
 */
static const uint8_t x25519_d[32] = {
	0x2a, 0x2c, 0xb9, 0x1d, 0xa5, 0xfb, 0x77, 0xb1, 0x2a, 0x99, 0xc0,
	0xeb, 0x87, 0x2f, 0x4c, 0xdf, 0x45, 0x66, 0xb2, 0x51, 0x72, 0xc1,
	0x16, 0x3c, 0x7d, 0xa5, 0x18, 0x73, 0x0a, 0x6d, 0x07, 0x77,
};
static const uint8_t x25519_pub[32] = {
	0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
	0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
	0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
};
static const uint8_t x25519_peer[32] = {
	0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61,
	0xc2, 0xec, 0xe4, 0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78,
	0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
};
static const uint8_t x25519_shared[32] = {
	0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b,
	0xf4, 0x80, 0x35, 0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1,
	0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42,
};
static const struct part x25519_parts[] = { { 0x92, x25519_d, 32 } };

/* A6 { 7F49 { 86 point } }: the input of an ECDH decipher */
static size_t ecdh_input(uint8_t *out, const uint8_t *point, size_t len)
{
	size_t n = 0;

	n += tl(out + n, 0xa6, len + 5);
	n += tl(out + n, 0x7f49, len + 2);
	n += tl(out + n, 0x86, len);
	memcpy(out + n, point, len);
	return n + len;
}

/* 00 and the PKCS#1 v1.5 encryption of msg under card_rsa */
static void rsa_encrypt(const uint8_t *msg, size_t len, uint8_t out[257])
{
	uint8_t *em = out + 1;

	out[0] = 0x00;
	em[0] = 0x00;
	em[1] = 0x02;
	for (size_t i = 2; i < 256 - len - 1; i++)
		em[i] = 1 + (i * 7) % 255;
	em[256 - len - 1] = 0x00;
	memcpy(em + 256 - len, msg, len);
	CHECK(br_rsa_i31_public(em, 256, &card_rsa));
}

/* SELECT and what gpg --card-status reads */

TEST(select_and_card_status)
{
	const uint8_t *v, *in;
	uint8_t serial[4];
	int l, il;

	fresh();
	CHECK_EQ(rlen, 0);

	/* The AID: version 3.4, unmanaged manufacturer range, a serial */
	CHECK_EQ(get(0x4f), SW_OK);
	CHECK_EQ(rlen, 16);
	CHECK_MEM(rbuf, aid, 6);
	CHECK_EQ(rbuf[6], 0x03);
	CHECK_EQ(rbuf[7], 0x04);
	CHECK_EQ(rbuf[8], 0xff);
	CHECK_EQ(rbuf[9], 0x00);
	CHECK_EQ(rbuf[14], 0x00);
	CHECK_EQ(rbuf[15], 0x00);
	memcpy(serial, rbuf + 10, 4);

	/* Historical bytes: category 00, capabilities, operational */
	CHECK_EQ(get(0x5f52), SW_OK);
	CHECK(got("\x00\x31\xc1\x73\xc0\x01\xc0\x05\x90\x00", 10));
	/* The same capabilities as in the ATR */
	CHECK_MEM(rbuf + 1, ccid_atr + 7, 6);

	CHECK_EQ(get(0xc4), SW_OK);
	CHECK(got("\x00\x40\x40\x40\x03\x00\x03", 7));

	/* Application related data, with tag and length */
	CHECK_EQ(get(0x6e), SW_OK);
	CHECK_EQ(rbuf[0], 0x6e);
	v = find(rbuf, rlen, 0x6e, &l);
	CHECK(v && v + l == rbuf + rlen);
	in = find(rbuf, rlen, 0x4f, &il);
	CHECK(in && il == 16 && !memcmp(in + 10, serial, 4));
	in = find(rbuf, rlen, 0x5f52, &il);
	CHECK(in && il == 10);
	in = find(rbuf, rlen, 0x7f74, &il);
	CHECK(in && il == 3 && !memcmp(in, "\x81\x01\x20", 3));
	in = find(rbuf, rlen, 0x7f66, &il);
	CHECK(in && il == 8);
	v = find(rbuf, rlen, 0x73, &l);
	CHECK(v != NULL);
	in = find(rbuf, rlen, 0xc0, &il);
	CHECK(in && il == 10 && in[0] == 0x7c);
	for (int i = 0; i < 3; i++) {
		in = find(rbuf, rlen, 0xc1 + i, &il);
		CHECK(in && il == 6 && !memcmp(in, attr_rsa2048, 6));
		/* Touch is asked for unless switched off */
		in = find(rbuf, rlen, 0xd6 + i, &il);
		CHECK(in && il == 2 && in[0] == 0x01 && in[1] == 0x20);
	}
	in = find(rbuf, rlen, 0xc4, &il);
	CHECK(in && il == 7);
	in = find(rbuf, rlen, 0xc5, &il);
	CHECK(in && il == 60);
	for (int i = 0; in && i < 60; i++)
		CHECK_EQ(in[i], 0);
	in = find(rbuf, rlen, 0xc6, &il);
	CHECK(in && il == 60);
	in = find(rbuf, rlen, 0xcd, &il);
	CHECK(in && il == 12);
	in = find(rbuf, rlen, 0xde, &il);
	CHECK(in && il == 6 && !memcmp(in, "\x01\x00\x02\x00\x03\x00", 6));

	CHECK_EQ(get(0x65), SW_OK);
	CHECK(got("\x65\x08\x5b\x00\x5f\x2d\x00\x5f\x35\x00", 10));
	CHECK_EQ(get(0x5f50), SW_OK);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(get(0x5e), SW_OK);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(get(0x7a), SW_OK);
	CHECK(got("\x7a\x05\x93\x03\x00\x00\x00", 7));
	CHECK_EQ(get(0x7f66), SW_OK);
	CHECK(got("\x7f\x66\x08\x02\x02\x08\x09\x02\x02\x08\x02", 11));
	CHECK_EQ(get(0x7f74), SW_OK);
	CHECK(got("\x7f\x74\x03\x81\x01\x20", 6));
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK_EQ(rlen, 0);

	/* Algorithm information: seven choices */
	CHECK_EQ(get(0xfa), SW_OK);
	CHECK_EQ(rbuf[0], 0xfa);
	CHECK_EQ(rlen, 2 + 3 * 8 + 3 * 11 + 13);
	CHECK_MEM(rbuf + 2, "\xc1\x06\x01\x08\x00\x00\x20\x02\xc1\x09\x13", 11);

	/* No key: nothing to read, and GnuPG finds no fingerprints */
	CHECK_EQ(genkey(0x81, 0), 0x6a88);
	CHECK_EQ(get(0x00d5), 0x6a88);
	CHECK_EQ(get(0x1234), 0x6a88);

	CHECK_EQ(mock_ui_confirm_count(), 0);
}

TEST(serial_stays_and_session_ends_with_power)
{
	uint8_t first[16];

	fresh();
	CHECK_EQ(get(0x4f), SW_OK);
	memcpy(first, rbuf, 16);
	admin();
	CHECK_EQ(cmd(0x20, 0x00, 0x83, NULL, 0), SW_OK);

	power_off();
	power_on();
	/* Nothing selected after a reset */
	CHECK_EQ(get(0x4f), 0x6d00);
	CHECK_EQ(select_app(), SW_OK);
	CHECK_EQ(get(0x4f), SW_OK);
	CHECK(got(first, 16));
	/* And the PIN is forgotten */
	CHECK_EQ(cmd(0x20, 0x00, 0x83, NULL, 0), 0x63c3);
	CHECK_EQ(put(0x5b, "x", 1), 0x6982);

	/* Selected by its full AID as well */
	CHECK_EQ(cmd(0xa4, 0x04, 0x00, first, 16), SW_OK);
	CHECK_EQ(get(0x4f), SW_OK);
	/* Selecting again ends the session too */
	admin();
	CHECK_EQ(select_app(), SW_OK);
	CHECK_EQ(put(0x5b, "x", 1), 0x6982);
}

/* PINs */

TEST(verify)
{
	fresh();

	/* Not verified: the status query tells the tries left */
	CHECK_EQ(cmd(0x20, 0x00, 0x81, NULL, 0), 0x63c3);
	CHECK_EQ(cmd(0x20, 0x00, 0x82, NULL, 0), 0x63c3);
	CHECK_EQ(cmd(0x20, 0x00, 0x83, NULL, 0), 0x63c3);

	CHECK_EQ(verify(0x81, "654321"), 0x6982);
	check_tries(2, 0, 3);
	CHECK_EQ(cmd(0x20, 0x00, 0x81, NULL, 0), 0x63c2);
	CHECK_EQ(verify(0x81, "123456"), SW_OK);
	check_tries(3, 0, 3);
	CHECK_EQ(cmd(0x20, 0x00, 0x81, NULL, 0), SW_OK);
	/* 81 and 82 are the same PIN but verified separately */
	CHECK_EQ(cmd(0x20, 0x00, 0x82, NULL, 0), 0x63c3);
	CHECK_EQ(verify(0x82, "123456"), SW_OK);
	CHECK_EQ(cmd(0x20, 0x00, 0x82, NULL, 0), SW_OK);

	/* A wrong PIN takes the status away */
	CHECK_EQ(verify(0x82, "1234567"), 0x6982);
	CHECK_EQ(cmd(0x20, 0x00, 0x82, NULL, 0), 0x63c2);
	CHECK_EQ(cmd(0x20, 0x00, 0x81, NULL, 0), SW_OK);
	CHECK_EQ(verify(0x82, "123456"), SW_OK);

	/* Resetting the status */
	CHECK_EQ(cmd(0x20, 0xff, 0x81, NULL, 0), SW_OK);
	CHECK_EQ(cmd(0x20, 0x00, 0x81, NULL, 0), 0x63c3);
	CHECK_EQ(cmd(0x20, 0x00, 0x82, NULL, 0), SW_OK);
	CHECK_EQ(cmd(0x20, 0xff, 0x82, "1", 1), 0x6700);

	/* PW3 */
	CHECK_EQ(put(0x5b, "x", 1), 0x6982);
	CHECK_EQ(verify(0x83, "123456"), 0x6a80); /* too short: no try */
	check_tries(3, 0, 3);
	CHECK_EQ(verify(0x83, "87654321"), 0x6982);
	check_tries(3, 0, 2);
	admin();
	check_tries(3, 0, 3);
	CHECK_EQ(put(0x5b, "x", 1), SW_OK);
	CHECK_EQ(cmd(0x20, 0xff, 0x83, NULL, 0), SW_OK);
	CHECK_EQ(put(0x5b, "x", 1), 0x6982);

	/* Other references and modes */
	CHECK_EQ(verify(0x80, "123456"), 0x6a86);
	CHECK_EQ(verify(0x84, "123456"), 0x6a86);
	CHECK_EQ(cmd(0x20, 0x01, 0x81, "123456", 6), 0x6a86);
	/* Longer than a PIN can be */
	CHECK_EQ(verify(0x81, "12345678901234567890123456789012345678901234567"
			"890123456789012345"), 0x6a80);
	check_tries(3, 0, 3);
}

TEST(lockout_and_unblock)
{
	fresh();

	for (int i = 0; i < 3; i++)
		CHECK_EQ(verify(0x81, "000000"), 0x6982);
	check_tries(0, 0, 3);
	/* Blocked, also for the right PIN and for the other mode */
	CHECK_EQ(verify(0x81, "123456"), 0x6983);
	CHECK_EQ(verify(0x82, "123456"), 0x6983);
	CHECK_EQ(cmd(0x20, 0x00, 0x81, NULL, 0), 0x63c0);

	/* No resetting code yet */
	CHECK_EQ(cmd(0x2c, 0x00, 0x81, "99999999abcdef", 14), 0x6985);
	/* With PW3 */
	CHECK_EQ(cmd(0x2c, 0x02, 0x81, "abcdef", 6), 0x6982);
	admin();
	CHECK_EQ(cmd(0x2c, 0x02, 0x81, "abc", 3), 0x6a80);
	CHECK_EQ(cmd(0x2c, 0x02, 0x81, "abcdef", 6), SW_OK);
	check_tries(3, 0, 3);
	CHECK_EQ(verify(0x81, "123456"), 0x6982);
	CHECK_EQ(verify(0x81, "abcdef"), SW_OK);

	/* A resetting code: too short, then one that is taken */
	CHECK_EQ(put(0xd3, "1234567", 7), 0x6a80);
	CHECK_EQ(put(0xd3, "resetcode", 9), SW_OK);
	check_tries(3, 3, 3);
	for (int i = 0; i < 3; i++)
		CHECK_EQ(verify(0x82, "000000"), 0x6982);
	check_tries(0, 3, 3);
	/* A wrong code costs a try of the code */
	CHECK_EQ(cmd(0x2c, 0x00, 0x81, "resetcodXnewpin", 15), 0x6982);
	check_tries(0, 2, 3);
	/* A new PIN that is too short costs nothing */
	CHECK_EQ(cmd(0x2c, 0x00, 0x81, "resetcode12345", 14), 0x6a80);
	CHECK_EQ(cmd(0x2c, 0x00, 0x81, "resetcode", 9), 0x6a80);
	CHECK_EQ(cmd(0x2c, 0x00, 0x81, "reset", 5), 0x6a80);
	check_tries(0, 2, 3);
	CHECK_EQ(cmd(0x2c, 0x00, 0x81, "resetcodenewpin", 15), SW_OK);
	check_tries(3, 3, 3);
	CHECK_EQ(verify(0x81, "newpin"), SW_OK);
	/* The card knows how long the new PIN is */
	CHECK_EQ(cmd(0x24, 0x00, 0x81, "newpinnewpin", 12), SW_OK);
	/* A new PIN has to be verified again */
	CHECK_EQ(verify(0x81, "newpin"), SW_OK);
	admin();
	CHECK_EQ(cmd(0x2c, 0x02, 0x81, "newpin", 6), SW_OK);
	CHECK_EQ(cmd(0x20, 0x00, 0x81, NULL, 0), 0x63c3);
	CHECK_EQ(verify(0x81, "newpin"), SW_OK);
	CHECK_EQ(cmd(0x2c, 0x00, 0x83, "resetcodenewpin12", 17), 0x6a86);
	CHECK_EQ(cmd(0x2c, 0x01, 0x81, "resetcodenewpin", 15), 0x6a86);

	/* The code itself gets blocked after three wrong ones */
	for (int i = 0; i < 3; i++)
		CHECK_EQ(cmd(0x2c, 0x00, 0x81, "wrongcodeabcdef", 15), 0x6982);
	CHECK_EQ(cmd(0x2c, 0x00, 0x81, "resetcodeabcdef", 15), 0x6983);
	check_tries(3, 0, 3);
	CHECK_EQ(verify(0x81, "newpin"), SW_OK);

	/* Removing the code */
	CHECK_EQ(put(0xd3, NULL, 0), SW_OK);
	check_tries(3, 0, 3);
	CHECK_EQ(cmd(0x2c, 0x00, 0x81, "resetcodeabcdef", 15), 0x6985);

	/* PW3 blocks too, and then nothing brings it back */
	for (int i = 0; i < 3; i++)
		CHECK_EQ(verify(0x83, "00000000"), 0x6982);
	CHECK_EQ(verify(0x83, "12345678"), 0x6983);
	check_tries(3, 0, 0);
}

TEST(change_pin)
{
	fresh();

	/* As GnuPG: the old and the new PIN in a row, no VERIFY before */
	CHECK_EQ(cmd(0x24, 0x00, 0x81, "123456hello world", 17), SW_OK);
	CHECK_EQ(verify(0x81, "123456"), 0x6982);
	CHECK_EQ(verify(0x81, "hello world"), SW_OK);
	check_tries(3, 0, 3);

	/* Wrong old PIN */
	CHECK_EQ(cmd(0x24, 0x00, 0x81, "hello worlXabcdef", 17), 0x6982);
	check_tries(2, 0, 3);
	/* The change takes the verification away */
	CHECK_EQ(verify(0x81, "hello world"), SW_OK);
	CHECK_EQ(cmd(0x24, 0x00, 0x81, "hello world654321", 17), SW_OK);
	CHECK_EQ(cmd(0x20, 0x00, 0x81, NULL, 0), 0x63c3);
	CHECK_EQ(verify(0x82, "654321"), SW_OK);

	/* New PIN too short or missing: refused, no try used */
	CHECK_EQ(cmd(0x24, 0x00, 0x81, "65432112345", 11), 0x6a80);
	CHECK_EQ(cmd(0x24, 0x00, 0x81, "654321", 6), 0x6a80);
	CHECK_EQ(cmd(0x24, 0x00, 0x81, "6543", 4), 0x6a80);
	CHECK_EQ(cmd(0x24, 0x00, 0x81, NULL, 0), 0x6a80);
	check_tries(3, 0, 3);
	CHECK_EQ(verify(0x81, "654321"), SW_OK);

	/* PW3 */
	CHECK_EQ(cmd(0x24, 0x00, 0x83, "12345678admin pin", 17), SW_OK);
	CHECK_EQ(verify(0x83, "12345678"), 0x6982);
	CHECK_EQ(verify(0x83, "admin pin"), SW_OK);
	CHECK_EQ(cmd(0x24, 0x00, 0x83, "admin pin1234567", 16), 0x6a80);
	CHECK_EQ(cmd(0x24, 0x00, 0x82, "654321abcdef", 12), 0x6a86);
	CHECK_EQ(cmd(0x24, 0x01, 0x81, "654321abcdef", 12), 0x6a86);

	/* Three wrong old PINs block */
	for (int i = 0; i < 3; i++)
		CHECK_EQ(cmd(0x24, 0x00, 0x81, "000000abcdef", 12), 0x6982);
	CHECK_EQ(cmd(0x24, 0x00, 0x81, "654321abcdef", 12), 0x6983);

	/* The new PINs survive a power cycle */
	power_off();
	power_on();
	CHECK_EQ(select_app(), SW_OK);
	CHECK_EQ(verify(0x83, "admin pin"), SW_OK);
}

/*
 * A power loss between the PIN and its length in the configuration: the
 * next successful VERIFY puts the length right.
 */
TEST(pin_length_recovers)
{
	static const struct pin_cfg pw1 = { OPENPGP_REC_PIN(0), 6, 64, 3 };

	fresh();
	CHECK_EQ(pin_set(&pw1, (const uint8_t *)"longer pin", 10), PIN_OK);
	CHECK_EQ(verify(0x81, "longer pin"), SW_OK);
	CHECK_EQ(cmd(0x24, 0x00, 0x81, "longer pinnewest", 16), SW_OK);
	CHECK_EQ(verify(0x81, "newest"), SW_OK);
}

/* Data objects */

TEST(data_objects)
{
	uint8_t big[256], fpr[20], out[60];
	int l;
	const uint8_t *v;

	fresh();
	memset(big, 'u', sizeof(big));

	/* Everything needs PW3 */
	CHECK_EQ(put(0x5b, "Doe<<Jane", 9), 0x6982);
	CHECK_EQ(verify(0x81, "123456"), SW_OK);
	CHECK_EQ(verify(0x82, "123456"), SW_OK);
	CHECK_EQ(put(0x5b, "Doe<<Jane", 9), 0x6982);
	CHECK_EQ(put(0xc4, "\x01", 1), 0x6982);
	CHECK_EQ(put(0xd6, "\x00\x20", 2), 0x6982);
	CHECK_EQ(put(0xc1, attr_ecdsa_p256, 9), 0x6982);
	CHECK_EQ(put(0xd3, "resetcode", 9), 0x6982);
	admin();

	CHECK_EQ(put(0x5b, "Doe<<Jane", 9), SW_OK);
	CHECK_EQ(put(0x5f2d, "ende", 4), SW_OK);
	CHECK_EQ(put(0x5f35, "2", 1), SW_OK);
	CHECK_EQ(get(0x65), SW_OK);
	CHECK(got("\x65\x16\x5b\x09" "Doe<<Jane" "\x5f\x2d\x04" "ende"
			"\x5f\x35\x01" "2", 24));
	CHECK_EQ(get(0x5b), SW_OK);
	CHECK(got("Doe<<Jane", 9));

	CHECK_EQ(put(0x5f50, "https://example.org/key.asc", 27), SW_OK);
	CHECK_EQ(get(0x5f50), SW_OK);
	CHECK(got("https://example.org/key.asc", 27));
	CHECK_EQ(put(0x5e, "jane", 4), SW_OK);
	CHECK_EQ(get(0x5e), SW_OK);
	CHECK(got("jane", 4));

	/* The longest values, and one byte more */
	CHECK_EQ(put(0x5f50, big, 255), SW_OK);
	CHECK_EQ(get(0x5f50), SW_OK);
	CHECK(got(big, 255));
	CHECK_EQ(put(0x5f50, big, 256), 0x6700);
	CHECK_EQ(put(0x5e, big, 256), 0x6700);
	CHECK_EQ(put(0x5b, big, 39), SW_OK);
	CHECK_EQ(put(0x5b, big, 40), 0x6700);
	CHECK_EQ(put(0x5f2d, big, 9), 0x6700);
	CHECK_EQ(put(0x5f35, big, 2), 0x6700);
	CHECK_EQ(get(0x5f50), SW_OK);
	CHECK(got(big, 255));

	/* Empty removes */
	CHECK_EQ(put(0x5f50, NULL, 0), SW_OK);
	CHECK_EQ(get(0x5f50), SW_OK);
	CHECK_EQ(rlen, 0);

	/* Fingerprints, CA fingerprints, dates */
	for (int i = 0; i < 3; i++) {
		memset(fpr, 0x10 + i, 20);
		CHECK_EQ(put(0xc7 + i, fpr, 20), SW_OK);
		memset(fpr, 0x20 + i, 20);
		CHECK_EQ(put(0xca + i, fpr, 20), SW_OK);
		memset(fpr, 0x30 + i, 4);
		CHECK_EQ(put(0xce + i, fpr, 4), SW_OK);
	}
	CHECK_EQ(put(0xc7, fpr, 19), 0x6700);
	CHECK_EQ(put(0xce, fpr, 5), 0x6700);
	CHECK_EQ(get(0xc5), SW_OK);
	for (int i = 0; i < 3; i++)
		memset(out + 20 * i, 0x10 + i, 20);
	CHECK(got(out, 60));
	CHECK_EQ(get(0xc6), SW_OK);
	for (int i = 0; i < 3; i++)
		memset(out + 20 * i, 0x20 + i, 20);
	CHECK(got(out, 60));
	CHECK_EQ(get(0xcd), SW_OK);
	for (int i = 0; i < 3; i++)
		memset(out + 4 * i, 0x30 + i, 4);
	CHECK(got(out, 12));
	CHECK_EQ(get(0x6e), SW_OK);
	v = find(rbuf, rlen, 0xcd, &l);
	CHECK(v && l == 12 && !memcmp(v, out, 12));

	/* PW status: only the first byte, 0 or 1 */
	CHECK_EQ(put(0xc4, "\x01", 1), SW_OK);
	CHECK_EQ(get(0xc4), SW_OK);
	CHECK(got("\x01\x40\x40\x40\x03\x00\x03", 7));
	CHECK_EQ(put(0xc4, "\x02", 1), 0x6a80);
	CHECK_EQ(put(0xc4, NULL, 0), 0x6700);
	CHECK_EQ(put(0xc4, "\x00\x20\x20\x20", 4), SW_OK);
	CHECK_EQ(get(0xc4), SW_OK);
	CHECK(got("\x00\x40\x40\x40\x03\x00\x03", 7));

	/* Objects that cannot be written */
	CHECK_EQ(put(0x4f, "x", 1), 0x6a88);
	CHECK_EQ(put(0xc0, "x", 1), 0x6a88);
	CHECK_EQ(put(0xc5, fpr, 20), 0x6a88);
	CHECK_EQ(put(0xd1, big, 16), 0x6a88);
	CHECK_EQ(put(0xf9, big, 16), 0x6a88);
	CHECK_EQ(get(0x5b), SW_OK);
	CHECK_EQ(cmd(0xca, 0x00, 0x5b, "x", 1), 0x6700);

	/* All of it is still there after a power cycle */
	power_off();
	power_on();
	CHECK_EQ(select_app(), SW_OK);
	CHECK_EQ(get(0x5e), SW_OK);
	CHECK(got("jane", 4));
	CHECK_EQ(get(0xcd), SW_OK);
	CHECK(got(out, 12));
}

TEST(private_use_objects)
{
	fresh();

	/* 0101 and 0103 are written with PW1 (82), 0102 and 0104 with PW3 */
	CHECK_EQ(put(0x0101, "one", 3), 0x6982);
	CHECK_EQ(verify(0x81, "123456"), SW_OK);
	CHECK_EQ(put(0x0101, "one", 3), 0x6982);
	CHECK_EQ(verify(0x82, "123456"), SW_OK);
	CHECK_EQ(put(0x0101, "one", 3), SW_OK);
	CHECK_EQ(put(0x0103, "three", 5), SW_OK);
	CHECK_EQ(put(0x0102, "two", 3), 0x6982);
	CHECK_EQ(put(0x0104, "four", 4), 0x6982);
	admin();
	CHECK_EQ(put(0x0102, "two", 3), SW_OK);
	CHECK_EQ(put(0x0104, "four", 4), SW_OK);

	CHECK_EQ(get(0x0101), SW_OK);
	CHECK(got("one", 3));
	CHECK_EQ(get(0x0102), SW_OK);
	CHECK(got("two", 3));
	CHECK_EQ(get(0x0103), SW_OK);
	CHECK(got("three", 5));
	CHECK_EQ(get(0x0104), SW_OK);
	CHECK(got("four", 4));

	/* 0103 is read with PW1 (82), 0104 with PW3 */
	CHECK_EQ(select_app(), SW_OK);
	CHECK_EQ(get(0x0101), SW_OK);
	CHECK_EQ(get(0x0102), SW_OK);
	CHECK_EQ(get(0x0103), 0x6982);
	CHECK_EQ(get(0x0104), 0x6982);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(verify(0x82, "123456"), SW_OK);
	CHECK_EQ(get(0x0103), SW_OK);
	CHECK_EQ(get(0x0104), 0x6982);
	CHECK_EQ(get(0x0105), 0x6a88);
}

static void fill_cert(uint8_t *cert, size_t len, uint8_t seed)
{
	for (size_t i = 0; i < len; i++)
		cert[i] = (i * 13 + (i >> 8) + seed) & 0xff;
}

static uint16_t select_cert(uint8_t occurrence)
{
	return cmd(0xa5, occurrence, 0x04, "\x60\x04\x5c\x02\x7f\x21", 6);
}

TEST(cardholder_certificate)
{
	static uint8_t cert[2100];
	uint8_t part[1100];

	fresh();
	fill_cert(cert, sizeof(cert), 1);
	CHECK_EQ(cmd(0xda, 0x7f, 0x21, cert, 300), 0x6982);
	admin();

	/* The largest one, in one extended command: kept in two records */
	CHECK_EQ(cmd_as(EXTENDED, 0, 0xda, 0x7f, 0x21, cert, 2048), SW_OK);
	CHECK_EQ(store_read(OPENPGP_REC_CERT(0, 0), part, sizeof(part)), 1024);
	CHECK_EQ(store_read(OPENPGP_REC_CERT(0, 1), part, sizeof(part)), 1024);
	/* Read back in pieces of 256 with GET RESPONSE */
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK(got(cert, 2048));
	/* And at once with an extended Le */
	CHECK_EQ(cmd_as(EXTENDED, 0, 0xca, 0x7f, 0x21, NULL, 0), SW_OK);
	CHECK(got(cert, 2048));

	/* The same with command chaining */
	fill_cert(cert, sizeof(cert), 2);
	CHECK_EQ(cmd_as(CHAINED, 0, 0xda, 0x7f, 0x21, cert, 2048), SW_OK);
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK(got(cert, 2048));

	/* One byte more than fits */
	CHECK_EQ(cmd_as(CHAINED, 0, 0xda, 0x7f, 0x21, cert, 2049), 0x6700);
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK(got(cert, 2048));

	/* Lengths around the size of the first record */
	for (int len = 1023; len <= 1025; len++) {
		fill_cert(cert, sizeof(cert), len);
		CHECK_EQ(put(0x7f21, cert, len), SW_OK);
		CHECK_EQ(get(0x7f21), SW_OK);
		CHECK(got(cert, len));
	}
	/* A short one leaves nothing of the long one behind */
	CHECK_EQ(put(0x7f21, cert, 700), SW_OK);
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK(got(cert, 700));
	CHECK_EQ(store_read(OPENPGP_REC_CERT(0, 1), NULL, 0),
			STORE_ERR_NOT_FOUND);

	/* The other two certificates, chosen with SELECT DATA */
	CHECK_EQ(select_cert(1), SW_OK);
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(put(0x7f21, cert + 100, 1500), SW_OK);
	CHECK_EQ(select_cert(2), SW_OK);
	CHECK_EQ(put(0x7f21, cert + 200, 40), SW_OK);
	CHECK_EQ(select_cert(3), 0x6a86);
	CHECK_EQ(cmd(0xa5, 0x00, 0x00, "\x60\x04\x5c\x02\x7f\x21", 6), 0x6a86);
	CHECK_EQ(cmd(0xa5, 0x00, 0x04, "\x60\x04\x5c\x02\x7f\x22", 6), 0x6a80);
	CHECK_EQ(cmd(0xa5, 0x00, 0x04, "\x60\x04", 2), 0x6a80);
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK(got(cert + 200, 40));
	CHECK_EQ(select_cert(1), SW_OK);
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK(got(cert + 100, 1500));
	CHECK_EQ(select_cert(0), SW_OK);
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK(got(cert, 700));

	/* A new selection of the applet starts at the first one again */
	CHECK_EQ(select_cert(2), SW_OK);
	CHECK_EQ(select_app(), SW_OK);
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK(got(cert, 700));

	/* Removing */
	admin();
	CHECK_EQ(put(0x7f21, NULL, 0), SW_OK);
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(select_cert(1), SW_OK);
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK_EQ(rlen, 1500);
}

TEST(algorithm_attributes)
{
	static const uint8_t rsa3072[] = { 0x01, 0x0c, 0x00, 0x00, 0x20, 0x00 };
	static const uint8_t rsa4096[] = { 0x01, 0x10, 0x00, 0x00, 0x20, 0x00 };
	static const uint8_t rsa_std[] = { 0x01, 0x08, 0x00, 0x00, 0x20, 0x00 };
	static const uint8_t p384[] = { 0x13, 0x2b, 0x81, 0x04, 0x00, 0x22 };
	static const uint8_t ed25519[] = {
		0x16, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01,
	};
	uint8_t with_ff[12], sign_x25519[11];
	uint8_t fpr[20];

	fresh();
	admin();
	touch_off();

	/* What GnuPG sends for nistp256 and cv25519 */
	CHECK_EQ(put(0xc1, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(put(0xc2, attr_ecdh_p256, 9), SW_OK);
	CHECK_EQ(put(0xc3, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(get(0xc1), SW_OK);
	CHECK(got(attr_ecdsa_p256, 9));
	CHECK_EQ(get(0xc2), SW_OK);
	CHECK(got(attr_ecdh_p256, 9));
	CHECK_EQ(get(0xc3), SW_OK);
	CHECK(got(attr_ecdsa_p256, 9));
	CHECK_EQ(put(0xc2, attr_x25519, 11), SW_OK);
	CHECK_EQ(get(0xc2), SW_OK);
	CHECK(got(attr_x25519, 11));

	/* With the import format byte */
	memcpy(with_ff, attr_ecdh_p256, 9);
	with_ff[9] = 0xff;
	CHECK_EQ(put(0xc2, with_ff, 10), SW_OK);
	CHECK_EQ(get(0xc2), SW_OK);
	CHECK(got(attr_ecdh_p256, 9));
	with_ff[9] = 0x00;
	CHECK_EQ(put(0xc2, with_ff, 10), 0x6a80);

	/* Back to RSA as GnuPG asks for it; the card reports its format */
	CHECK_EQ(put(0xc1, rsa_std, 6), SW_OK);
	CHECK_EQ(get(0xc1), SW_OK);
	CHECK(got(attr_rsa2048, 6));

	/* What is not offered is refused and changes nothing */
	CHECK_EQ(put(0xc1, rsa3072, 6), 0x6a80);
	CHECK_EQ(put(0xc1, rsa4096, 6), 0x6a80);
	CHECK_EQ(put(0xc1, p384, 6), 0x6a80);
	CHECK_EQ(put(0xc1, ed25519, 10), 0x6a80);
	CHECK_EQ(put(0xc1, attr_x25519, 11), 0x6a80);
	CHECK_EQ(put(0xc3, attr_x25519, 11), 0x6a80);
	memcpy(sign_x25519, attr_x25519, 11);
	sign_x25519[0] = 0x13;
	CHECK_EQ(put(0xc1, sign_x25519, 11), 0x6a80);
	CHECK_EQ(put(0xc3, sign_x25519, 11), 0x6a80);
	CHECK_EQ(put(0xc1, attr_ecdh_p256, 9), 0x6a80);
	CHECK_EQ(put(0xc2, attr_ecdsa_p256, 9), 0x6a80);
	CHECK_EQ(put(0xc1, attr_rsa2048, 5), 0x6a80);
	CHECK_EQ(put(0xc1, attr_rsa2048, 1), 0x6a80);
	CHECK_EQ(put(0xc1, NULL, 0), 0x6a80);
	CHECK_EQ(get(0xc1), SW_OK);
	CHECK(got(attr_rsa2048, 6));

	/* A change of algorithm removes the key and its fingerprint */
	CHECK_EQ(put(0xc3, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(genkey(0x80, 2), SW_OK);
	memset(fpr, 0xaa, 20);
	CHECK_EQ(put(0xc9, fpr, 20), SW_OK);
	CHECK_EQ(put(0xc7, fpr, 20), SW_OK);
	/* The same attributes again: nothing happens */
	CHECK_EQ(put(0xc3, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(genkey(0x81, 2), SW_OK);
	CHECK_EQ(put(0xc3, attr_rsa2048, 6), SW_OK);
	CHECK_EQ(genkey(0x81, 2), 0x6a88);
	CHECK_EQ(get(0xc5), SW_OK);
	CHECK_EQ(rbuf[0], 0xaa);
	CHECK_EQ(rbuf[40], 0x00);
	CHECK_EQ(rbuf[59], 0x00);
	CHECK_EQ(get(0xde), SW_OK);
	CHECK(got("\x01\x00\x02\x00\x03\x00", 6));
	/* And a key of the other algorithm is not found in the slot */
	CHECK_EQ(put(0xc3, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(genkey(0x81, 2), 0x6a88);
}

/* Keys: NIST P-256 */

TEST(p256_generate_sign_authenticate)
{
	static const size_t hash_len[] = { 20, 28, 32, 48, 64 };
	uint8_t pub[3][65], again[65], hash[64];

	fresh();
	CHECK_EQ(genkey(0x80, 0), 0x6982); /* needs PW3 */
	login();
	touch_off();
	CHECK_EQ(put(0xc4, "\x01", 1), SW_OK);
	CHECK_EQ(put(0xc1, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(put(0xc2, attr_ecdh_p256, 9), SW_OK);
	CHECK_EQ(put(0xc3, attr_ecdsa_p256, 9), SW_OK);

	for (int slot = 0; slot < 3; slot++) {
		CHECK_EQ(genkey(0x80, slot), SW_OK);
		/* 7F49 43 86 41 04 X Y */
		CHECK_EQ(rlen, 70);
		CHECK_MEM(rbuf, "\x7f\x49\x43\x86\x41\x04", 6);
		memcpy(pub[slot], rbuf + 5, 65);
		CHECK(card_ec_pub(slot, again, 65));
		CHECK_MEM(again, pub[slot], 65);
	}
	CHECK(memcmp(pub[0], pub[1], 65) && memcmp(pub[0], pub[2], 65));
	CHECK_EQ(get(0xde), SW_OK);
	CHECK(got("\x01\x01\x02\x01\x03\x01", 6));

	for (size_t i = 0; i < 5; i++) {
		memset(hash, 0x40 + i, sizeof(hash));
		CHECK_EQ(sign(hash, hash_len[i]), SW_OK);
		CHECK(ecdsa_sig_ok(pub[0], hash, hash_len[i]));
		CHECK(!ecdsa_sig_ok(pub[2], hash, hash_len[i]));
		CHECK_EQ(authenticate(hash, hash_len[i]), SW_OK);
		CHECK(ecdsa_sig_ok(pub[2], hash, hash_len[i]));
	}
	CHECK_EQ(sign(hash, 31), 0x6700);
	CHECK_EQ(sign(hash, 33), 0x6700);
	CHECK_EQ(authenticate(hash, 0), 0x6700);
	CHECK_EQ(cmd(0x88, 0x00, 0x01, hash, 32), 0x6a86);

	/* A second generation replaces the key */
	CHECK_EQ(genkey(0x80, 0), SW_OK);
	CHECK(memcmp(rbuf + 5, pub[0], 65) != 0);
	memcpy(pub[0], rbuf + 5, 65);
	CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK(ecdsa_sig_ok(pub[0], hash, 32));

	/* The keys are there after a power cycle */
	power_off();
	power_on();
	CHECK_EQ(select_app(), SW_OK);
	CHECK(card_ec_pub(0, again, 65));
	CHECK_MEM(again, pub[0], 65);

	/* Malformed requests */
	admin();
	CHECK_EQ(cmd(0x47, 0x80, 0x00, "\xb7\x00", 2), 0x6a80);
	CHECK_EQ(cmd(0x47, 0x80, 0x00, "\xb6", 1), 0x6700);
	CHECK_EQ(cmd(0x47, 0x82, 0x00, "\xb6\x00", 2), 0x6a86);
	CHECK_EQ(cmd(0x47, 0x80, 0x01, "\xb6\x00", 2), 0x6a86);
	/* The longer form of the template is taken too */
	CHECK_EQ(cmd(0x47, 0x81, 0x00, "\xb6\x03\x84\x01\x01", 5), SW_OK);
}

TEST(p256_import_known_answer)
{
	uint8_t hash[32], pub[65], d33[33], bad[32];
	struct part part = { 0x92, d33, 33 };
	struct part two[2] = { { 0x92, p256_d, 32 }, { 0x99, p256_pub, 65 } };

	fresh();
	CHECK_EQ(import(0, p256_parts, 1), 0x6982);
	login();
	touch_off();
	CHECK_EQ(put(0xc1, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(put(0xc3, attr_ecdsa_p256, 9), SW_OK);

	CHECK_EQ(import_as(SHORT, 0, p256_parts, 1), SW_OK);
	CHECK_EQ(rlen, 0);
	CHECK(card_ec_pub(0, pub, 65));
	CHECK_MEM(pub, p256_pub, 65);
	CHECK_EQ(get(0xde), SW_OK);
	CHECK(got("\x01\x02\x02\x00\x03\x00", 6));

	/* The nonce is that of RFC 6979, so the signature is known */
	sha256("sample", 6, hash);
	CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK(got(p256_sig_sample, 64));

	/* With a leading zero, and with the public key as GnuPG may send */
	d33[0] = 0;
	memcpy(d33 + 1, p256_d, 32);
	CHECK_EQ(import(2, &part, 1), SW_OK);
	CHECK(card_ec_pub(2, pub, 65));
	CHECK_MEM(pub, p256_pub, 65);
	CHECK_EQ(import(2, two, 2), SW_OK);
	CHECK_EQ(authenticate(hash, 32), SW_OK);
	CHECK(got(p256_sig_sample, 64));

	/* A short private key is a small number */
	part.data = p256_d + 1;
	part.len = 31;
	CHECK_EQ(import(2, &part, 1), SW_OK);
	CHECK(card_ec_pub(2, pub, 65));
	CHECK(memcmp(pub, p256_pub, 65) != 0);

	/* Not a private key: zero, the group order, too long */
	memset(bad, 0, 32);
	part.data = bad;
	part.len = 32;
	CHECK_EQ(import(0, &part, 1), 0x6a80);
	memcpy(bad, br_ec_p256_m31.order(BR_EC_secp256r1, &(size_t){ 0 }), 32);
	CHECK_EQ(import(0, &part, 1), 0x6a80);
	bad[31]--;
	CHECK_EQ(import(2, &part, 1), SW_OK);
	d33[0] = 1;
	part.data = d33;
	part.len = 33;
	CHECK_EQ(import(0, &part, 1), 0x6a80);
	part.len = 0;
	CHECK_EQ(import(0, &part, 1), 0x6a80);
	/* Lengths that do not add up to the values that follow */
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff,
			"\x4d\x0a\xb6\x00\x7f\x48\x02\x92\x20\x5f\x48\x00", 12),
			0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff,
			"\x4d\x0d\xb6\x00\x7f\x48\x02\x92\x01\x5f\x48\x03"
			"\x11\x22\x33", 15), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff,
			"\x4d\x0b\xb6\x00\x7f\x48\x02\x92\x01\x5f\x48\x01"
			"\x11", 13), SW_OK);
	CHECK_EQ(import(0, p256_parts, 1), SW_OK);
	/* The key of the first import is untouched by the failures */
	CHECK(card_ec_pub(0, pub, 65));
	CHECK_MEM(pub, p256_pub, 65);
}

TEST(p256_ecdh)
{
	uint8_t eph[32], eph_pub[65], pub[65], shared[65], in[80];
	br_ec_private_key sk = { BR_EC_secp256r1, eph, 32 };
	size_t n;

	fresh();
	login();
	touch_off();
	CHECK_EQ(put(0xc2, attr_ecdh_p256, 9), SW_OK);
	CHECK_EQ(genkey(0x80, 1), SW_OK);
	CHECK(card_ec_pub(1, pub, 65));

	for (int i = 0; i < 32; i++)
		eph[i] = i + 1;
	CHECK_EQ(br_ec_compute_pub(&br_ec_p256_m31, NULL, eph_pub, &sk), 65);
	memcpy(shared, pub, 65);
	CHECK(br_ec_p256_m31.mul(shared, 65, eph, 32, BR_EC_secp256r1));

	/* The card returns the x coordinate of the shared point */
	n = ecdh_input(in, eph_pub, 65);
	CHECK_EQ(decipher_as(SHORT, in, n), SW_OK);
	CHECK(got(shared + 1, 32));

	/* With a fixed key */
	CHECK_EQ(import(1, p256_parts, 1), SW_OK);
	memcpy(shared, p256_pub, 65);
	CHECK(br_ec_p256_m31.mul(shared, 65, eph, 32, BR_EC_secp256r1));
	CHECK_EQ(decipher_as(SHORT, in, n), SW_OK);
	CHECK(got(shared + 1, 32));

	/* A point that is not on the curve */
	eph_pub[40] ^= 1;
	n = ecdh_input(in, eph_pub, 65);
	CHECK_EQ(decipher_as(SHORT, in, n), 0x6a80);
	CHECK_EQ(rlen, 0);
	eph_pub[40] ^= 1;
	/* Malformed input */
	n = ecdh_input(in, eph_pub, 64);
	CHECK_EQ(decipher_as(SHORT, in, n), 0x6a80);
	n = ecdh_input(in, eph_pub, 65);
	CHECK_EQ(decipher_as(SHORT, in, n - 1), 0x6a80);
	in[0] = 0xa7;
	CHECK_EQ(decipher_as(SHORT, in, n), 0x6a80);
	in[0] = 0xa6;
	in[1]++;
	CHECK_EQ(decipher_as(SHORT, in, n), 0x6a80);
	CHECK_EQ(decipher_as(SHORT, in, 0), 0x6700);
	/* The signing slot has no key */
	CHECK_EQ(sign(in, 32), 0x6a88);
}

TEST(x25519_ecdh)
{
	uint8_t pub[32], in[80], eph[32], eph_pub[32], shared[32];
	br_ec_private_key sk = { BR_EC_curve25519, eph, 32 };
	size_t n;

	fresh();
	login();
	touch_off();
	CHECK_EQ(put(0xc2, attr_x25519, 11), SW_OK);

	/* The vector of RFC 7748 */
	CHECK_EQ(import_as(SHORT, 1, x25519_parts, 1), SW_OK);
	CHECK_EQ(genkey(0x81, 1), SW_OK);
	CHECK_EQ(rlen, 37);
	CHECK_MEM(rbuf, "\x7f\x49\x22\x86\x20", 5);
	CHECK_MEM(rbuf + 5, x25519_pub, 32);
	n = ecdh_input(in, x25519_peer, 32);
	CHECK_EQ(decipher_as(SHORT, in, n), SW_OK);
	CHECK(got(x25519_shared, 32));

	/* A key made on the card, against BearSSL on this side */
	CHECK_EQ(genkey(0x80, 1), SW_OK);
	CHECK(card_ec_pub(1, pub, 32));
	CHECK(memcmp(pub, x25519_pub, 32) != 0);
	for (int i = 0; i < 32; i++)
		eph[i] = 0x80 - i;
	CHECK_EQ(br_ec_compute_pub(&br_ec_c25519_m31, NULL, eph_pub, &sk), 32);
	memcpy(shared, pub, 32);
	CHECK(br_ec_c25519_m31.mul(shared, 32, eph, 32, BR_EC_curve25519));
	n = ecdh_input(in, eph_pub, 32);
	CHECK_EQ(decipher_as(SHORT, in, n), SW_OK);
	CHECK(got(shared, 32));

	/* A point of small order gives no secret */
	memset(eph_pub, 0, 32);
	n = ecdh_input(in, eph_pub, 32);
	CHECK_EQ(decipher_as(SHORT, in, n), 0x6a80);
	CHECK_EQ(rlen, 0);
	/* A P-256 point is not taken */
	n = ecdh_input(in, p256_pub, 65);
	CHECK_EQ(decipher_as(SHORT, in, n), 0x6a80);
}

/* Keys: RSA 2048 */

TEST(rsa_import_sign_decipher_authenticate)
{
	uint8_t hash[32], di[103], c[257], msg[245];
	uint32_t now;

	fresh();
	login();
	touch_off();
	CHECK_EQ(put(0xc4, "\x01", 1), SW_OK);

	/* The key arrives as GnuPG sends it, extended or chained */
	CHECK_EQ(import_as(EXTENDED, 0, rsa_parts, 6), SW_OK);
	CHECK_EQ(import_as(CHAINED, 1, rsa_parts, 6), SW_OK);
	CHECK_EQ(import_as(CHAINED, 2, rsa_parts, 6), SW_OK);
	CHECK_EQ(get(0xde), SW_OK);
	CHECK(got("\x01\x02\x02\x02\x03\x02", 6));

	/* The card computes the modulus itself */
	CHECK(card_rsa_pub(0));
	CHECK_EQ(rlen, 5 + 4 + 256 + 2 + 3);
	CHECK_MEM(card_n, rsa_n, 256);
	CHECK_EQ(card_rsa.elen, 3);
	CHECK_MEM(card_e, "\x01\x00\x01", 3);

	/* PKCS#1 v1.5 is deterministic: the signature OpenSSL made */
	sha256("sample", 6, hash);
	digest_info(hash, di);
	wtx_count = 0;
	now = millis();
	CHECK_EQ(sign(di, 51), SW_OK);
	CHECK(got(rsa_sig_sample, 256));
	CHECK(rsa_sig_ok(hash));
	/*
	 * The host was asked for two waiting times right before the long
	 * computation, without a wait for the request to be due
	 */
	CHECK_EQ(wtx_count, 1);
	CHECK_EQ(wtx_mult, 2);
	CHECK_EQ(millis(), now);

	/* Authentication signs the same way */
	CHECK_EQ(authenticate(di, 51), SW_OK);
	CHECK(got(rsa_sig_sample, 256));

	/* The longest input, and one byte more */
	memset(di, 0x5a, sizeof(di));
	CHECK_EQ(sign(di, 102), SW_OK);
	CHECK_EQ(rlen, 256);
	memcpy(c, rbuf, 256);
	CHECK(br_rsa_i31_public(c, 256, &card_rsa));
	CHECK_EQ(c[0], 0x00);
	CHECK_EQ(c[1], 0x01);
	CHECK_EQ(c[2], 0xff);
	CHECK_EQ(c[152], 0xff);
	CHECK_EQ(c[153], 0x00);
	CHECK_MEM(c + 154, di, 102);
	CHECK_EQ(sign(di, 103), 0x6700);
	CHECK_EQ(authenticate(di, 103), 0x6700);
	CHECK_EQ(sign(di, 0), 0x6700);

	/* Decryption, the cryptogram sent extended and chained */
	for (int i = 0; i < 245; i++)
		msg[i] = i ^ 0x5c;
	rsa_encrypt(msg, 32, c);
	CHECK_EQ(decipher_as(EXTENDED, c, 257), SW_OK);
	CHECK(got(msg, 32));
	CHECK_EQ(decipher_as(CHAINED, c, 257), SW_OK);
	CHECK(got(msg, 32));
	/* The longest message (8 bytes of padding) and the shortest */
	rsa_encrypt(msg, 245, c);
	CHECK_EQ(decipher_as(EXTENDED, c, 257), SW_OK);
	CHECK(got(msg, 245));
	rsa_encrypt(msg, 0, c);
	CHECK_EQ(decipher_as(EXTENDED, c, 257), SW_OK);
	CHECK_EQ(rlen, 0);
}

/* Encrypts a block as it is and expects the decryption to be refused */
static void check_bad_block(const uint8_t em[256])
{
	uint8_t c[257];

	c[0] = 0x00;
	memcpy(c + 1, em, 256);
	CHECK(br_rsa_i31_public(c + 1, 256, &card_rsa));
	CHECK_EQ(decipher_as(EXTENDED, c, 257), 0x6a80);
	CHECK_EQ(rlen, 0);
}

TEST(rsa_decipher_rejects_bad_input)
{
	uint8_t em[256], c[258];

	fresh();
	login();
	touch_off();
	CHECK_EQ(import(1, rsa_parts, 6), SW_OK);
	CHECK(card_rsa_pub(1));

	/* A good block first */
	memset(em, 0x77, sizeof(em));
	em[0] = 0x00;
	em[1] = 0x02;
	em[10] = 0x00;
	c[0] = 0x00;
	memcpy(c + 1, em, 256);
	CHECK(br_rsa_i31_public(c + 1, 256, &card_rsa));
	CHECK_EQ(decipher_as(EXTENDED, c, 257), SW_OK);
	CHECK_EQ(rlen, 245);

	/* Wrong padding: first byte, block type, short or endless padding */
	em[0] = 0x01;
	check_bad_block(em);
	em[0] = 0x00;
	em[1] = 0x01;
	check_bad_block(em);
	em[1] = 0x02;
	em[10] = 0x77;
	em[9] = 0x00;
	check_bad_block(em);
	em[9] = 0x77;
	em[2] = 0x00;
	check_bad_block(em);
	em[2] = 0x77;
	check_bad_block(em);
	em[255] = 0x00;
	c[0] = 0x00;
	memcpy(c + 1, em, 256);
	CHECK(br_rsa_i31_public(c + 1, 256, &card_rsa));
	CHECK_EQ(decipher_as(EXTENDED, c, 257), SW_OK);
	CHECK_EQ(rlen, 0);

	/* Not below the modulus */
	c[0] = 0x00;
	memcpy(c + 1, rsa_n, 256);
	CHECK_EQ(decipher_as(EXTENDED, c, 257), 0x6a80);
	memset(c + 1, 0xff, 256);
	CHECK_EQ(decipher_as(EXTENDED, c, 257), 0x6a80);
	/* Wrong padding indicator (02 would be AES) and wrong lengths */
	c[0] = 0x02;
	CHECK_EQ(decipher_as(EXTENDED, c, 257), 0x6a80);
	c[0] = 0x00;
	CHECK_EQ(decipher_as(EXTENDED, c, 256), 0x6700);
	CHECK_EQ(decipher_as(EXTENDED, c, 258), 0x6700);
	CHECK_EQ(decipher_as(SHORT, c, 1), 0x6700);
	/* An ECDH request to an RSA key */
	CHECK_EQ(decipher_as(SHORT, "\xa6\x03\x7f\x49\x00", 5), 0x6700);
	CHECK_EQ(cmd(0x2a, 0x86, 0x80, c, 16), 0x6a86);
}

TEST(rsa_import_rejects_bad_keys)
{
	static uint8_t big[512];
	uint8_t p_even[128], p_small[128];
	struct part parts[7];

	fresh();
	login();
	touch_off();
	memset(big, 0xc3, sizeof(big));

	/* Without the CRT values (the "standard" format) */
	CHECK_EQ(import(0, rsa_parts, 3), 0x6a80);
	/* One of them missing, one twice, an unknown one */
	memcpy(parts, rsa_parts, sizeof(rsa_parts));
	CHECK_EQ(import(0, parts, 5), 0x6a80);
	parts[5] = parts[4];
	CHECK_EQ(import(0, parts, 6), 0x6a80);
	parts[5] = (struct part){ 0x98, rsa_dq, 128 };
	CHECK_EQ(import(0, parts, 6), 0x6a80);
	/* All of them and one once more */
	memcpy(parts, rsa_parts, sizeof(rsa_parts));
	parts[6] = (struct part){ 0x92, rsa_q, 128 };
	CHECK_EQ(import(0, parts, 7), 0x6a80);
	/* A prime of 2048 bits, as of a 4096 bit key */
	memcpy(parts, rsa_parts, sizeof(rsa_parts));
	parts[1] = (struct part){ 0x92, big, 256 };
	CHECK_EQ(import(0, parts, 6), 0x6a80);
	/* Even, or too small */
	memcpy(p_even, rsa_p, 128);
	p_even[127] &= 0xfe;
	parts[1] = (struct part){ 0x92, p_even, 128 };
	CHECK_EQ(import(0, parts, 6), 0x6a80);
	memcpy(p_small, rsa_p, 128);
	p_small[0] = 0;
	parts[1] = (struct part){ 0x92, p_small, 128 };
	CHECK_EQ(import(0, parts, 6), 0x6a80);
	parts[1] = (struct part){ 0x92, rsa_p, 127 };
	CHECK_EQ(import(0, parts, 6), 0x6a80);
	/* Exponent: even, one, too long */
	memcpy(parts, rsa_parts, sizeof(rsa_parts));
	parts[0] = (struct part){ 0x91, (const uint8_t *)"\x01\x00\x00", 3 };
	CHECK_EQ(import(0, parts, 6), 0x6a80);
	parts[0] = (struct part){ 0x91, (const uint8_t *)"\x01", 1 };
	CHECK_EQ(import(0, parts, 6), 0x6a80);
	parts[0] = (struct part){ 0x91, big, 5 };
	CHECK_EQ(import(0, parts, 6), 0x6a80);
	/* Nothing was stored */
	CHECK_EQ(genkey(0x81, 0), 0x6a88);
	CHECK_EQ(get(0xde), SW_OK);
	CHECK(got("\x01\x00\x02\x00\x03\x00", 6));

	/* The modulus may come along; it is not what the card uses */
	memcpy(parts, rsa_parts, sizeof(rsa_parts));
	parts[6] = (struct part){ 0x97, big, 256 };
	CHECK_EQ(import(0, parts, 7), SW_OK);
	CHECK(card_rsa_pub(0));
	CHECK_MEM(card_n, rsa_n, 256);
}

/*
 * CRT values that do not belong to the key would produce a signature that
 * gives the key away. It must not leave the card.
 */
TEST(rsa_wrong_signature_is_held_back)
{
	uint8_t dp[128], di[51] = { 0x30 };
	struct part parts[6];

	fresh();
	login();
	touch_off();
	memcpy(parts, rsa_parts, sizeof(rsa_parts));
	memcpy(dp, rsa_dp, 128);
	dp[100] ^= 0x04;
	parts[4].data = dp;
	CHECK_EQ(import(0, parts, 6), SW_OK);
	CHECK_EQ(sign(di, 51), 0x6f00);
	CHECK_EQ(rlen, 0);
}

TEST(rsa_generate_on_card)
{
	uint8_t hash[32], di[51], c[257];
	int busy;

	if (getenv("OPENPGP_TEST_SKIP_RSA_KEYGEN")) {
		printf("  skipped: rsa_generate_on_card\n");
		return;
	}
	fresh();
	login();
	touch_off();
	wtx_count = 0;
	busy = mock_ui_busy_count();
	/* As GnuPG: extended, since the answer is longer than 256 bytes */
	CHECK_EQ(cmd_as(EXTENDED, 0, 0x47, 0x80, 0x00, "\xb6\x00", 2), SW_OK);
	CHECK_EQ(rlen, 5 + 4 + 256 + 2 + 3);
	CHECK_MEM(rbuf, "\x7f\x49\x82\x01\x09\x81\x82\x01\x00", 9);
	CHECK(rbuf[9] & 0x80);
	CHECK_MEM(rbuf + 265, "\x82\x03\x01\x00\x01", 5);
	/* The display showed that the badge is working, and is idle again */
	CHECK(mock_ui_busy_count() > busy);
	CHECK(ui_is_idle());
	CHECK_EQ(get(0xde), SW_OK);
	CHECK(got("\x01\x01\x02\x00\x03\x00", 6));

	CHECK(card_rsa_pub(0));
	sha256("made on the card", 16, hash);
	digest_info(hash, di);
	CHECK_EQ(sign(di, 51), SW_OK);
	CHECK(rsa_sig_ok(hash));

	/* The same key read with a short command: GET RESPONSE */
	memcpy(c, card_n, 256);
	CHECK_EQ(genkey(0x81, 0), SW_OK);
	CHECK_MEM(rbuf + 9, c, 256);
}

/* Touch */

TEST(touch_is_asked_by_default)
{
	uint8_t hash[64] = { 1 }, pub[3][65], in[80];
	size_t n;

	fresh();
	login();
	CHECK_EQ(put(0xc4, "\x01", 1), SW_OK);
	CHECK_EQ(put(0xc1, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(put(0xc2, attr_ecdh_p256, 9), SW_OK);
	CHECK_EQ(put(0xc3, attr_ecdsa_p256, 9), SW_OK);
	for (int slot = 0; slot < 3; slot++) {
		CHECK_EQ(genkey(0x80, slot), SW_OK);
		memcpy(pub[slot], rbuf + 5, 65);
	}
	/* Neither generating nor reading asks */
	CHECK_EQ(mock_ui_confirm_count(), 0);

	/* Yes */
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK(ecdsa_sig_ok(pub[0], hash, 32));
	CHECK_EQ(mock_ui_confirm_count(), 1);
	CHECK_STR(mock_ui_last_confirm(), "SIGN?");
	CHECK_EQ(sig_count(), 1);

	/* No: no signature, and none counted */
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(sign(hash, 32), 0x6985);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(mock_ui_confirm_count(), 2);
	CHECK_EQ(sig_count(), 1);

	/* Nobody there: the host is kept waiting, then told */
	wtx_count = 0;
	CHECK_EQ(sign(hash, 32), 0x6985);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(mock_ui_confirm_count(), 3);
	CHECK_EQ(sig_count(), 1);

	n = ecdh_input(in, pub[0], 65);
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(decipher_as(SHORT, in, n), SW_OK);
	CHECK_EQ(rlen, 32);
	CHECK_STR(mock_ui_last_confirm(), "DECRYPT?");
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(decipher_as(SHORT, in, n), 0x6985);
	CHECK_EQ(decipher_as(SHORT, in, n), 0x6985);
	CHECK_EQ(rlen, 0);

	mock_ui_push_answer(UI_YES);
	CHECK_EQ(authenticate(hash, 32), SW_OK);
	CHECK(ecdsa_sig_ok(pub[2], hash, 32));
	CHECK_STR(mock_ui_last_confirm(), "AUTH?");
	mock_ui_push_answer(UI_NO);
	CHECK_EQ(authenticate(hash, 32), 0x6985);
	CHECK_EQ(authenticate(hash, 32), 0x6985);
	CHECK_EQ(mock_ui_confirm_count(), 9);

	/* Nothing is asked when the request is refused anyway */
	CHECK_EQ(sign(hash, 33), 0x6700);
	CHECK_EQ(cmd(0x20, 0xff, 0x82, NULL, 0), SW_OK);
	CHECK_EQ(authenticate(hash, 32), 0x6982);
	CHECK_EQ(decipher_as(SHORT, in, n), 0x6982);
	CHECK_EQ(mock_ui_confirm_count(), 9);
}

TEST(touch_policy_can_be_changed)
{
	uint8_t hash[32] = { 2 };

	fresh();
	login();
	CHECK_EQ(put(0xc4, "\x01", 1), SW_OK);
	CHECK_EQ(put(0xc1, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(put(0xc3, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(genkey(0x80, 0), SW_OK);
	CHECK_EQ(genkey(0x80, 2), SW_OK);

	/* Off for signatures only */
	set_uif(0, 0);
	CHECK_EQ(get(0xd6), SW_OK);
	CHECK(got("\x00\x20", 2));
	CHECK_EQ(get(0xd8), SW_OK);
	CHECK(got("\x01\x20", 2));
	CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK_EQ(mock_ui_confirm_count(), 0);
	CHECK_EQ(authenticate(hash, 32), 0x6985);
	CHECK_EQ(mock_ui_confirm_count(), 1);

	/* On again */
	CHECK_EQ(put(0xd6, "\x01", 1), SW_OK);
	CHECK_EQ(sign(hash, 32), 0x6985);
	CHECK_EQ(mock_ui_confirm_count(), 2);

	/* Permanent: asked for, and cannot be changed any more */
	set_uif(2, 2);
	CHECK_EQ(put(0xd8, "\x00\x20", 2), 0x6985);
	CHECK_EQ(put(0xd8, "\x01\x20", 2), 0x6985);
	CHECK_EQ(get(0xd8), SW_OK);
	CHECK(got("\x02\x20", 2));
	mock_ui_push_answer(UI_YES);
	CHECK_EQ(authenticate(hash, 32), SW_OK);
	CHECK_EQ(mock_ui_confirm_count(), 3);

	/* Values that do not exist */
	CHECK_EQ(put(0xd7, "\x03\x20", 2), 0x6a80);
	CHECK_EQ(put(0xd7, NULL, 0), 0x6700);
	CHECK_EQ(put(0xd7, "\x00\x20\x00", 3), 0x6700);
	CHECK_EQ(get(0xd7), SW_OK);
	CHECK(got("\x01\x20", 2));

	/* The policy is kept over a power cycle */
	power_off();
	power_on();
	CHECK_EQ(select_app(), SW_OK);
	CHECK_EQ(get(0xd8), SW_OK);
	CHECK(got("\x02\x20", 2));
}

/* Signature counter and the PW1 mode */

TEST(signature_counter_and_single_signature_mode)
{
	uint8_t hash[32] = { 4 };

	fresh();
	login();
	touch_off();
	CHECK_EQ(put(0xc1, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(put(0xc3, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(genkey(0x80, 0), SW_OK);
	CHECK_EQ(genkey(0x80, 2), SW_OK);
	CHECK_EQ(sig_count(), 0);

	/* By default PW1 is good for one signature */
	CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK_EQ(sig_count(), 1);
	CHECK_EQ(sign(hash, 32), 0x6982);
	CHECK_EQ(sig_count(), 1);
	CHECK_EQ(cmd(0x20, 0x00, 0x81, NULL, 0), 0x63c3);
	/* Mode 82 is not used up */
	CHECK_EQ(authenticate(hash, 32), SW_OK);
	CHECK_EQ(authenticate(hash, 32), SW_OK);
	CHECK_EQ(sig_count(), 1);
	CHECK_EQ(verify(0x81, "123456"), SW_OK);
	CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK_EQ(sig_count(), 2);

	/* "Not forced" */
	CHECK_EQ(put(0xc4, "\x01", 1), SW_OK);
	CHECK_EQ(verify(0x81, "123456"), SW_OK);
	for (int i = 0; i < 5; i++)
		CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK_EQ(sig_count(), 7);

	/* Kept over a power cycle */
	power_off();
	power_on();
	CHECK_EQ(select_app(), SW_OK);
	CHECK_EQ(sig_count(), 7);
	CHECK_EQ(sign(hash, 32), 0x6982);

	/* The carry, and the end of the counter */
	CHECK_EQ(store_write(OPENPGP_REC_SIG_COUNT, "\x00\x01\xff", 3), 0);
	CHECK_EQ(verify(0x81, "123456"), SW_OK);
	CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK_EQ(sig_count(), 0x000200);
	CHECK_EQ(store_write(OPENPGP_REC_SIG_COUNT, "\xff\xff\xfe", 3), 0);
	CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK_EQ(sig_count(), 0xffffff);
	CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK_EQ(sig_count(), 0xffffff);

	/* A new signature key starts at 0; other slots do not matter */
	admin();
	CHECK_EQ(genkey(0x80, 2), SW_OK);
	CHECK_EQ(sig_count(), 0xffffff);
	CHECK_EQ(genkey(0x80, 0), SW_OK);
	CHECK_EQ(sig_count(), 0);
	CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK_EQ(sig_count(), 1);
	CHECK_EQ(import(0, p256_parts, 1), SW_OK);
	CHECK_EQ(sig_count(), 0);
}

/* Factory reset as "gpg --card-edit", "factory-reset" does it */

TEST(terminate_and_activate)
{
	uint8_t serial[4], fpr[20], hash[32] = { 5 };

	fresh();
	CHECK_EQ(get(0x4f), SW_OK);
	memcpy(serial, rbuf + 10, 4);
	login();
	touch_off();
	CHECK_EQ(put(0x5b, "Doe<<Jane", 9), SW_OK);
	CHECK_EQ(put(0x5f50, "https://example.org", 19), SW_OK);
	CHECK_EQ(put(0xd3, "resetcode", 9), SW_OK);
	CHECK_EQ(put(0xc4, "\x01", 1), SW_OK);
	CHECK_EQ(put(0x7f21, serial, 4), SW_OK);
	CHECK_EQ(put(0x0101, "private", 7), SW_OK);
	CHECK_EQ(put(0xc1, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(import(0, p256_parts, 1), SW_OK);
	memset(fpr, 0xee, 20);
	CHECK_EQ(put(0xc7, fpr, 20), SW_OK);
	CHECK_EQ(sign(hash, 32), SW_OK);
	CHECK_EQ(cmd(0x24, 0x00, 0x81, "123456secret", 12), SW_OK);
	CHECK_EQ(cmd(0x24, 0x00, 0x83, "12345678topsecret", 17), SW_OK);
	CHECK(mock_flash_contains(p256_d, 32));

	/* ACTIVATE FILE does nothing to a card in use */
	CHECK_EQ(cmd_as(SHORT, 0, 0x44, 0x00, 0x00, NULL, 0), SW_OK);
	CHECK_EQ(get(0x5b), SW_OK);
	CHECK(got("Doe<<Jane", 9));

	/* TERMINATE DF needs PW3, or PW3 blocked */
	CHECK_EQ(select_app(), SW_OK);
	CHECK_EQ(cmd(0xe6, 0x00, 0x00, NULL, 0), 0x6982);
	for (int i = 0; i < 4; i++)
		CHECK_EQ(verify(0x81, "@@@@@@@@"), i < 3 ? 0x6982 : 0x6983);
	CHECK_EQ(cmd(0xe6, 0x00, 0x00, NULL, 0), 0x6982);
	for (int i = 0; i < 4; i++)
		CHECK_EQ(verify(0x83, "@@@@@@@@"), i < 3 ? 0x6982 : 0x6983);
	CHECK_EQ(cmd(0xe6, 0x00, 0x00, NULL, 0), SW_OK);

	/* Terminated: nothing works, also after a reset */
	CHECK_EQ(get(0x4f), 0x6285);
	CHECK_EQ(verify(0x83, "12345678topsecret"), 0x6285);
	power_off();
	power_on();
	CHECK_EQ(select_app(), 0x6285);
	CHECK_EQ(get(0x6e), 0x6285);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(cmd(0xe6, 0x00, 0x00, NULL, 0), 0x6285);

	CHECK_EQ(cmd_as(SHORT, 0, 0x44, 0x00, 0x00, NULL, 0), SW_OK);

	/* As new, with the old serial number */
	CHECK_EQ(select_app(), SW_OK);
	CHECK_EQ(get(0x4f), SW_OK);
	CHECK_MEM(rbuf + 10, serial, 4);
	CHECK_EQ(get(0xc4), SW_OK);
	CHECK(got("\x00\x40\x40\x40\x03\x00\x03", 7));
	CHECK_EQ(get(0x65), SW_OK);
	CHECK(got("\x65\x08\x5b\x00\x5f\x2d\x00\x5f\x35\x00", 10));
	CHECK_EQ(get(0x5f50), SW_OK);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(get(0x7f21), SW_OK);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(get(0x0101), SW_OK);
	CHECK_EQ(rlen, 0);
	CHECK_EQ(get(0xc1), SW_OK);
	CHECK(got(attr_rsa2048, 6));
	CHECK_EQ(get(0xc5), SW_OK);
	CHECK_EQ(rbuf[0], 0x00);
	CHECK_EQ(get(0xd6), SW_OK);
	CHECK(got("\x01\x20", 2));
	CHECK_EQ(sig_count(), 0);
	CHECK_EQ(genkey(0x81, 0), 0x6a88);
	CHECK_EQ(verify(0x81, "secret"), 0x6982);
	CHECK_EQ(verify(0x81, "123456"), SW_OK);
	CHECK_EQ(verify(0x83, "12345678"), SW_OK);
	CHECK_EQ(put(0xc1, attr_ecdsa_p256, 9), SW_OK);
	CHECK_EQ(genkey(0x81, 0), 0x6a88);
	/* The private key is gone from the flash */
	CHECK(!mock_flash_contains(p256_d, 32));

	/* With PW3 verified the card can be terminated right away */
	CHECK_EQ(cmd(0xe6, 0x00, 0x00, NULL, 0), SW_OK);
	CHECK_EQ(get(0x4f), 0x6285);
	CHECK_EQ(cmd_as(SHORT, 0, 0x44, 0x00, 0x00, NULL, 0), SW_OK);
	CHECK_EQ(put(0x5b, "x", 1), 0x6982);
	CHECK_EQ(get(0x4f), SW_OK);
	CHECK_MEM(rbuf + 10, serial, 4);
}

/* Things a host should not send */

TEST(malformed_commands)
{
	uint8_t hash[32] = { 6 }, buf[64];

	fresh();

	/* Class and instruction */
	CHECK_EQ(cmd_as(SHORT, 0x80, 0xca, 0x00, 0x4f, NULL, 0), 0x6e00);
	CHECK_EQ(cmd_as(SHORT, 0x0c, 0xca, 0x00, 0x4f, NULL, 0), 0x6882);
	CHECK_EQ(cmd(0xcb, 0x00, 0x4f, NULL, 0), 0x6d00);
	CHECK_EQ(cmd(0xcc, 0x7f, 0x21, NULL, 0), 0x6d00);
	CHECK_EQ(cmd(0x22, 0x41, 0xb8, "\x83\x01\x02", 3), 0x6d00);
	CHECK_EQ(cmd(0xa4, 0x00, 0x00, "\x3f\x00", 2), 0x6a82);
	CHECK_EQ(rlen, 0);

	/* Using keys without PIN, then without key */
	CHECK_EQ(sign(hash, 32), 0x6982);
	CHECK_EQ(decipher_as(SHORT, hash, 32), 0x6982);
	CHECK_EQ(authenticate(hash, 32), 0x6982);
	login();
	CHECK_EQ(sign(hash, 32), 0x6a88);
	CHECK_EQ(decipher_as(SHORT, hash, 32), 0x6a88);
	CHECK_EQ(authenticate(hash, 32), 0x6a88);
	CHECK_EQ(cmd(0x2a, 0x9e, 0x9b, hash, 32), 0x6a86);
	CHECK_EQ(mock_ui_confirm_count(), 0);

	/* GET CHALLENGE */
	CHECK_EQ(cmd_as(SHORT, 0, 0x84, 0x00, 0x00, NULL, 0), SW_OK);
	CHECK_EQ(rlen, 256);
	memcpy(buf, rbuf, 32);
	CHECK_EQ(raw("\x00\x84\x00\x00\x20", 5), SW_OK);
	CHECK_EQ(rlen, 32);
	CHECK(memcmp(buf, rbuf, 32) != 0);
	CHECK_EQ(raw("\x00\x84\x00\x00\x00\x04\x00", 7), SW_OK);
	CHECK_EQ(rlen, 1024);
	CHECK_EQ(raw("\x00\x84\x00\x00\x00\x04\x01", 7), 0x6700);
	CHECK_EQ(raw("\x00\x84\x00\x00", 4), 0x6700);
	CHECK_EQ(raw("\x00\x84\x01\x00\x08", 5), 0x6a86);

	/* Import: broken templates */
	CHECK_EQ(cmd(0xdb, 0x3f, 0xfe, "\x4d\x02\xb6\x00", 4), 0x6a86);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, NULL, 0), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, "\x4d\x02\xb6\x00", 4), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, "\x4e\x02\xb6\x00", 4), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, "\x4d\x03\xb6\x00", 4), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff, "\x4d\x02\xb7\x00", 4), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff,
			"\x4d\x0a\xb6\x00\x7f\x48\x02\x92\x20\x5f\x48\x00", 12),
			0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff,
			"\x4d\x0b\xb6\x00\x7f\x48\x02\x92\x82\x5f\x48\x01\x01",
			13), 0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff,
			"\x4d\x0a\xb6\x00\x7f\x48\x01\x92\x5f\x48\x01\x01", 12),
			0x6a80);
	CHECK_EQ(cmd(0xdb, 0x3f, 0xff,
			"\x4d\x0b\xb6\x00\x5f\x48\x01\x01\x7f\x48\x02\x92\x01",
			13), 0x6a80);
	CHECK_EQ(get(0xde), SW_OK);
	CHECK(got("\x01\x00\x02\x00\x03\x00", 6));
}

/* The parser never looks or points behind the end of its input */
TEST(tlv_parser)
{
	static const uint8_t good[] = {
		0x5b, 0x01, 0xaa, 0x7f, 0x49, 0x81, 0x02, 0xbb, 0xcc,
		0xc1, 0x82, 0x00, 0x01, 0xdd, 0x93, 0x00,
	};
	static const struct {
		uint8_t len;
		uint8_t data[6];
	} bad[] = {
		{ 0, { 0 } },
		{ 1, { 0x5b } },
		{ 2, { 0x5b, 0x01 } },
		{ 3, { 0x5b, 0x02, 0xaa } },
		{ 2, { 0x7f, 0x49 } },
		{ 3, { 0x7f, 0x49, 0x01 } },
		{ 3, { 0x7f, 0x80, 0x00 } }, /* tag of three bytes */
		{ 2, { 0x5b, 0x81 } },
		{ 3, { 0x5b, 0x81, 0x01 } },
		{ 3, { 0x5b, 0x82, 0x00 } },
		{ 4, { 0x5b, 0x82, 0x00, 0x01 } },
		{ 4, { 0x5b, 0x82, 0xff, 0xff } },
		{ 6, { 0x5b, 0x83, 0x00, 0x00, 0x01, 0xaa } },
		{ 3, { 0x5b, 0x80, 0x00 } },
	};
	const uint8_t *p = good, *end = good + sizeof(good), *val;
	uint16_t tag, len;

	CHECK(openpgp_tlv(&p, end, &tag, &len, &val));
	CHECK(tag == 0x5b && len == 1 && val == good + 2 && p == good + 3);
	CHECK(openpgp_tlv(&p, end, &tag, &len, &val));
	CHECK(tag == 0x7f49 && len == 2 && val == good + 7 && p == good + 9);
	CHECK(openpgp_tlv(&p, end, &tag, &len, &val));
	CHECK(tag == 0xc1 && len == 1 && val == good + 13 && p == good + 14);
	CHECK(openpgp_tlv(&p, end, &tag, &len, &val));
	CHECK(tag == 0x93 && len == 0 && p == end);
	CHECK(!openpgp_tlv(&p, end, &tag, &len, &val));

	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		p = bad[i].data;
		CHECK(!openpgp_tlv(&p, p + bad[i].len, &tag, &len, &val));
		CHECK(p == bad[i].data);
	}
}

static uint32_t lcg_state;

static uint32_t lcg(void)
{
	lcg_state = lcg_state * 1664525 + 1013904223;
	return lcg_state >> 8;
}

/* Random commands: nothing may read or write out of bounds */
TEST(random_commands)
{
	static const uint8_t ins[] = {
		0x20, 0x24, 0x2c, 0x2a, 0x47, 0x84, 0x88, 0xa5, 0xca, 0xda,
		0xdb, 0xe6, 0x44, 0xa4, 0x00,
	};
	static const uint8_t p12[][2] = {
		{ 0x00, 0x81 }, { 0x00, 0x83 }, { 0x9e, 0x9a }, { 0x80, 0x86 },
		{ 0x3f, 0xff }, { 0x7f, 0x21 }, { 0x00, 0xc1 }, { 0x00, 0xc2 },
		{ 0x00, 0x6e }, { 0x80, 0x00 }, { 0x81, 0x00 }, { 0x00, 0xd3 },
		{ 0x02, 0x81 }, { 0x00, 0x04 }, { 0x00, 0xc4 }, { 0x00, 0xd6 },
	};
	static const uint8_t starts[][8] = {
		{ 0x4d, 0x82, 0x01, 0x00, 0xb6, 0x00, 0x7f, 0x48 },
		{ 0x4d, 0x30, 0xb8, 0x00, 0x7f, 0x48, 0x02, 0x92 },
		{ 0xa6, 0x46, 0x7f, 0x49, 0x43, 0x86, 0x41, 0x04 },
		{ 0x00, 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60 },
		{ 0x13, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01 },
		{ 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38 },
	};
	static uint8_t data[700];

	fresh();
	login();
	CHECK_EQ(put(0xc2, attr_ecdh_p256, 9), SW_OK);
	CHECK_EQ(import(1, p256_parts, 1), SW_OK);
	CHECK_EQ(import(2, rsa_parts, 6), SW_OK);
	lcg_state = 12345;

	for (int i = 0; i < 4000; i++) {
		uint8_t in = ins[lcg() % sizeof(ins)];
		const uint8_t *p = p12[lcg() % 16];
		size_t len = lcg() % 5 ? lcg() % 80 : lcg() % sizeof(data);
		uint16_t sw;
		int asked;

		/* Stay away from the slow generation of RSA keys */
		if (in == 0x47 && p[0] == 0x80)
			continue;
		if (in == 0x00)
			in = lcg();
		for (size_t k = 0; k < len; k++)
			data[k] = lcg();
		if (lcg() % 3)
			memcpy(data, starts[lcg() % 6], len < 8 ? len : 8);
		asked = mock_ui_confirm_count();
		if (lcg() % 2)
			mock_ui_push_answer(UI_YES);
		else
			mock_ui_push_answer(UI_NO);
		sw = cmd(in, p[0], p[1], data, len);
		CHECK(sw != 0);
		/* Takes the answer away if nobody asked */
		if (mock_ui_confirm_count() == asked)
			(void)ui_confirm("", 0, NULL);
		if (i % 500 == 499) {
			/* Get out of whatever state this led to */
			(void)cmd(0xe6, 0x00, 0x00, NULL, 0);
			(void)cmd(0x44, 0x00, 0x00, NULL, 0);
			CHECK_EQ(select_app(), SW_OK);
			(void)verify(0x83, "12345678");
			(void)verify(0x82, "123456");
			(void)verify(0x81, "123456");
		}
	}
}

TEST_MAIN()
