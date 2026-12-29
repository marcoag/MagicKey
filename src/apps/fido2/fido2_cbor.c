/* CBOR reader and writer for CTAP2: see fido2_cbor.h. */
#include <string.h>

#include "fido2_cbor.h"

bool fido2_cbor_head(struct fido2_cbor_rd *r, uint8_t *major, uint32_t *val)
{
	const uint8_t *p = r->p;
	size_t left = (size_t)(r->end - p);
	uint8_t m, info;
	uint32_t v;

	if (left < 1)
		return false;
	m = p[0] >> 5;
	info = p[0] & 0x1f;
	p++;
	left--;
	if (info < 24) {
		v = info;
	} else if (info == 24) {
		if (left < 1 || p[0] < 24)
			return false;
		v = p[0];
		p += 1;
	} else if (info == 25) {
		if (left < 2 || p[0] == 0)
			return false;
		v = (uint32_t)p[0] << 8 | p[1];
		p += 2;
	} else if (info == 26) {
		if (left < 4 || (p[0] == 0 && p[1] == 0))
			return false;
		v = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
				(uint32_t)p[2] << 8 | p[3];
		p += 4;
	} else {
		/* 64-bit arguments, reserved values, indefinite lengths */
		return false;
	}
	left = (size_t)(r->end - p);

	switch (m) {
	case FIDO2_CBOR_UINT:
	case FIDO2_CBOR_NEGINT:
		break;
	case FIDO2_CBOR_BYTES:
	case FIDO2_CBOR_TEXT:
	case FIDO2_CBOR_ARRAY:
		/* Every element takes a byte at least */
		if (v > left)
			return false;
		break;
	case FIDO2_CBOR_MAP:
		if (v > left / 2)
			return false;
		break;
	case FIDO2_CBOR_SIMPLE:
		/* false, true, null; no floats, no other simple values */
		if (info < 20 || info > 22)
			return false;
		break;
	default:
		return false; /* tags */
	}
	*major = m;
	*val = v;
	r->p = p;
	return true;
}

int fido2_cbor_peek(const struct fido2_cbor_rd *r)
{
	struct fido2_cbor_rd t = *r;
	uint8_t major;
	uint32_t val;

	if (!fido2_cbor_head(&t, &major, &val))
		return -1;
	return major;
}

/* Reads a head if it has the wanted major type. */
static bool head_of(struct fido2_cbor_rd *r, uint8_t want, uint32_t *val)
{
	struct fido2_cbor_rd t = *r;
	uint8_t major;

	if (!fido2_cbor_head(&t, &major, val) || major != want)
		return false;
	*r = t;
	return true;
}

bool fido2_cbor_uint(struct fido2_cbor_rd *r, uint32_t *val)
{
	return head_of(r, FIDO2_CBOR_UINT, val);
}

bool fido2_cbor_int(struct fido2_cbor_rd *r, int32_t *val)
{
	struct fido2_cbor_rd t = *r;
	uint8_t major;
	uint32_t v;

	if (!fido2_cbor_head(&t, &major, &v) || v > 0x7fffffff)
		return false;
	if (major == FIDO2_CBOR_UINT)
		*val = (int32_t)v;
	else if (major == FIDO2_CBOR_NEGINT)
		*val = -1 - (int32_t)v;
	else
		return false;
	*r = t;
	return true;
}

bool fido2_cbor_bool(struct fido2_cbor_rd *r, bool *val)
{
	struct fido2_cbor_rd t = *r;
	uint32_t v;

	if (!head_of(&t, FIDO2_CBOR_SIMPLE, &v) || v > 21)
		return false;
	*val = v == 21;
	*r = t;
	return true;
}

static bool string_of(struct fido2_cbor_rd *r, uint8_t major,
		const uint8_t **p, uint16_t *len)
{
	uint32_t v;

	if (!head_of(r, major, &v))
		return false;
	/* v fits what is left, and the buffers here are far below 64K */
	*p = r->p;
	*len = (uint16_t)v;
	r->p += v;
	return true;
}

bool fido2_cbor_bytes(struct fido2_cbor_rd *r, const uint8_t **p,
		uint16_t *len)
{
	if ((size_t)(r->end - r->p) > 0xffff)
		return false;
	return string_of(r, FIDO2_CBOR_BYTES, p, len);
}

bool fido2_cbor_text(struct fido2_cbor_rd *r, const uint8_t **p,
		uint16_t *len)
{
	if ((size_t)(r->end - r->p) > 0xffff)
		return false;
	return string_of(r, FIDO2_CBOR_TEXT, p, len);
}

bool fido2_cbor_array(struct fido2_cbor_rd *r, uint32_t *n)
{
	return head_of(r, FIDO2_CBOR_ARRAY, n);
}

bool fido2_cbor_map(struct fido2_cbor_rd *r, uint32_t *n)
{
	return head_of(r, FIDO2_CBOR_MAP, n);
}

bool fido2_cbor_skip(struct fido2_cbor_rd *r)
{
	struct fido2_cbor_rd t = *r;
	/* Items still to read at each level of nesting */
	uint32_t todo[FIDO2_CBOR_MAX_DEPTH + 1];
	unsigned depth = 0;

	todo[0] = 1;
	for (;;) {
		uint8_t major;
		uint32_t val;

		while (todo[depth] == 0) {
			if (depth == 0) {
				*r = t;
				return true;
			}
			depth--;
		}
		todo[depth]--;
		if (!fido2_cbor_head(&t, &major, &val))
			return false;
		switch (major) {
		case FIDO2_CBOR_BYTES:
		case FIDO2_CBOR_TEXT:
			t.p += val;
			break;
		case FIDO2_CBOR_MAP:
			val *= 2;
			/* fall through */
		case FIDO2_CBOR_ARRAY:
			if (depth == FIDO2_CBOR_MAX_DEPTH)
				return false;
			todo[++depth] = val;
			break;
		default:
			break;
		}
	}
}

bool fido2_cbor_text_is(struct fido2_cbor_rd *r, const char *s)
{
	struct fido2_cbor_rd t = *r;
	const uint8_t *p;
	uint16_t len;

	if (!fido2_cbor_text(&t, &p, &len))
		return false;
	if (len != strlen(s) || memcmp(p, s, len) != 0)
		return false;
	*r = t;
	return true;
}

uint8_t *fido2_cbor_reserve(struct fido2_cbor_wr *w, size_t len)
{
	uint8_t *p = w->p;

	if (w->overflow || len > (size_t)(w->end - w->p)) {
		w->overflow = true;
		return NULL;
	}
	w->p += len;
	return p;
}

void fido2_cbor_put_raw(struct fido2_cbor_wr *w, const uint8_t *p, size_t len)
{
	uint8_t *dst = fido2_cbor_reserve(w, len);

	if (dst && len)
		memcpy(dst, p, len);
}

void fido2_cbor_put_head(struct fido2_cbor_wr *w, uint8_t major, uint32_t val)
{
	uint8_t b[5];
	size_t n;

	b[0] = (uint8_t)(major << 5);
	if (val < 24) {
		b[0] |= (uint8_t)val;
		n = 1;
	} else if (val < 0x100) {
		b[0] |= 24;
		b[1] = (uint8_t)val;
		n = 2;
	} else if (val < 0x10000) {
		b[0] |= 25;
		b[1] = (uint8_t)(val >> 8);
		b[2] = (uint8_t)val;
		n = 3;
	} else {
		b[0] |= 26;
		b[1] = (uint8_t)(val >> 24);
		b[2] = (uint8_t)(val >> 16);
		b[3] = (uint8_t)(val >> 8);
		b[4] = (uint8_t)val;
		n = 5;
	}
	fido2_cbor_put_raw(w, b, n);
}

void fido2_cbor_put_uint(struct fido2_cbor_wr *w, uint32_t val)
{
	fido2_cbor_put_head(w, FIDO2_CBOR_UINT, val);
}

void fido2_cbor_put_int(struct fido2_cbor_wr *w, int32_t val)
{
	if (val >= 0)
		fido2_cbor_put_head(w, FIDO2_CBOR_UINT, (uint32_t)val);
	else
		fido2_cbor_put_head(w, FIDO2_CBOR_NEGINT, (uint32_t)(-1 - val));
}

void fido2_cbor_put_bool(struct fido2_cbor_wr *w, bool val)
{
	fido2_cbor_put_head(w, FIDO2_CBOR_SIMPLE, val ? 21 : 20);
}

void fido2_cbor_put_bytes(struct fido2_cbor_wr *w, const uint8_t *p,
		size_t len)
{
	fido2_cbor_put_head(w, FIDO2_CBOR_BYTES, (uint32_t)len);
	fido2_cbor_put_raw(w, p, len);
}

void fido2_cbor_put_text(struct fido2_cbor_wr *w, const uint8_t *p,
		size_t len)
{
	fido2_cbor_put_head(w, FIDO2_CBOR_TEXT, (uint32_t)len);
	fido2_cbor_put_raw(w, p, len);
}

void fido2_cbor_put_str(struct fido2_cbor_wr *w, const char *s)
{
	fido2_cbor_put_text(w, (const uint8_t *)s, strlen(s));
}

void fido2_cbor_put_array(struct fido2_cbor_wr *w, uint32_t n)
{
	fido2_cbor_put_head(w, FIDO2_CBOR_ARRAY, n);
}

void fido2_cbor_put_map(struct fido2_cbor_wr *w, uint32_t n)
{
	fido2_cbor_put_head(w, FIDO2_CBOR_MAP, n);
}
