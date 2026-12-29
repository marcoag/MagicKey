#ifndef APPS_FIDO2_CBOR_H
#define APPS_FIDO2_CBOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * The part of CBOR (RFC 8949) that CTAP2 uses, see docs/fido2.md.
 *
 * Reading works on the request buffer in place, item by item; nothing is
 * allocated and nothing recurses. Accepted: unsigned and negative integers
 * of up to 32 bits, byte and text strings, arrays, maps, false, true and
 * null, all with definite lengths in their shortest encoding. Anything
 * else (tags, floats, indefinite lengths, longer encodings than needed,
 * nesting deeper than FIDO2_CBOR_MAX_DEPTH, items that run past the end)
 * is refused.
 *
 * Writing appends to a buffer and remembers an overflow instead of
 * writing past the end. The caller gives map entries in canonical order.
 */

#define FIDO2_CBOR_UINT 0
#define FIDO2_CBOR_NEGINT 1
#define FIDO2_CBOR_BYTES 2
#define FIDO2_CBOR_TEXT 3
#define FIDO2_CBOR_ARRAY 4
#define FIDO2_CBOR_MAP 5
#define FIDO2_CBOR_SIMPLE 7

/* Containers inside containers, the outermost counting as 1 */
#define FIDO2_CBOR_MAX_DEPTH 5

struct fido2_cbor_rd {
	const uint8_t *p, *end;
};

static inline void fido2_cbor_rd_init(struct fido2_cbor_rd *r,
		const uint8_t *buf, size_t len)
{
	r->p = buf;
	r->end = buf + len;
}

/*
 * Reads the head of the next item: its major type and argument. For
 * strings, arrays and maps the argument has been checked against what is
 * left in the buffer. Returns false, without moving, if the head is
 * missing or not acceptable.
 */
bool fido2_cbor_head(struct fido2_cbor_rd *r, uint8_t *major, uint32_t *val);

/* Major type of the next item, or -1 at the end or on a bad head. */
int fido2_cbor_peek(const struct fido2_cbor_rd *r);

/*
 * Each of these reads one item of the given kind and returns false,
 * without moving, if the next item is of another kind.
 */
bool fido2_cbor_uint(struct fido2_cbor_rd *r, uint32_t *val);
bool fido2_cbor_int(struct fido2_cbor_rd *r, int32_t *val);
bool fido2_cbor_bool(struct fido2_cbor_rd *r, bool *val);
bool fido2_cbor_bytes(struct fido2_cbor_rd *r, const uint8_t **p,
		uint16_t *len);
bool fido2_cbor_text(struct fido2_cbor_rd *r, const uint8_t **p,
		uint16_t *len);
/* The number of elements of an array, of pairs of a map */
bool fido2_cbor_array(struct fido2_cbor_rd *r, uint32_t *n);
bool fido2_cbor_map(struct fido2_cbor_rd *r, uint32_t *n);

/*
 * Skips one item with all it contains. This is also the check that an
 * item is well-formed: false if it is not, or nested too deeply.
 */
bool fido2_cbor_skip(struct fido2_cbor_rd *r);

/* True if the next item is the text string s; it is then consumed. */
bool fido2_cbor_text_is(struct fido2_cbor_rd *r, const char *s);

struct fido2_cbor_wr {
	uint8_t *p, *end;
	bool overflow;
};

static inline void fido2_cbor_wr_init(struct fido2_cbor_wr *w, uint8_t *buf,
		size_t max)
{
	w->p = buf;
	w->end = buf + max;
	w->overflow = false;
}

void fido2_cbor_put_head(struct fido2_cbor_wr *w, uint8_t major, uint32_t val);
void fido2_cbor_put_uint(struct fido2_cbor_wr *w, uint32_t val);
void fido2_cbor_put_int(struct fido2_cbor_wr *w, int32_t val);
void fido2_cbor_put_bool(struct fido2_cbor_wr *w, bool val);
void fido2_cbor_put_bytes(struct fido2_cbor_wr *w, const uint8_t *p,
		size_t len);
void fido2_cbor_put_text(struct fido2_cbor_wr *w, const uint8_t *p,
		size_t len);
void fido2_cbor_put_str(struct fido2_cbor_wr *w, const char *s);
void fido2_cbor_put_array(struct fido2_cbor_wr *w, uint32_t n);
void fido2_cbor_put_map(struct fido2_cbor_wr *w, uint32_t n);
/* Appends raw bytes */
void fido2_cbor_put_raw(struct fido2_cbor_wr *w, const uint8_t *p, size_t len);
/*
 * Makes room for len raw bytes and returns where they go, or NULL (and
 * sets the overflow mark) if they do not fit.
 */
uint8_t *fido2_cbor_reserve(struct fido2_cbor_wr *w, size_t len);

#endif /* APPS_FIDO2_CBOR_H */
