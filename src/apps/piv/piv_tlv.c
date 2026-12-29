/* BER-TLV with one-byte tags and lengths of up to two bytes. */
#include "piv_internal.h"

/*
 * Reads the object at *pos of buf[0..len) and moves *pos behind it.
 * Returns 0 if there is no complete object: a tag of more than one byte,
 * an indefinite length or one of more than two bytes, a value that
 * reaches beyond the buffer.
 */
int piv_tlv_next(const uint8_t *buf, size_t len, size_t *pos, uint8_t *tag,
		const uint8_t **val, size_t *vlen)
{
	size_t p = *pos, l;

	if (p > len || len - p < 2)
		return 0;
	*tag = buf[p++];
	if ((*tag & 0x1f) == 0x1f)
		return 0;
	l = buf[p++];
	if (l == 0x81) {
		if (len - p < 1)
			return 0;
		l = buf[p++];
	} else if (l == 0x82) {
		if (len - p < 2)
			return 0;
		l = ((size_t)buf[p] << 8) | buf[p + 1];
		p += 2;
	} else if (l >= 0x80) {
		return 0;
	}
	if (l > len - p)
		return 0;
	*val = buf + p;
	*vlen = l;
	*pos = p + l;
	return 1;
}

/* Writes tag and length (below 65536); returns how many bytes that took */
size_t piv_tlv_head(uint8_t *out, uint8_t tag, size_t len)
{
	size_t n = 0;

	out[n++] = tag;
	if (len >= 0x100) {
		out[n++] = 0x82;
		out[n++] = (uint8_t)(len >> 8);
	} else if (len >= 0x80) {
		out[n++] = 0x81;
	}
	out[n++] = (uint8_t)len;
	return n;
}
