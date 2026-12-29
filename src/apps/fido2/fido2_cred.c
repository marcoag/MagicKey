/*
 * FIDO2: authenticatorMakeCredential, authenticatorGetAssertion,
 * authenticatorGetNextAssertion and authenticatorCredentialManagement.
 * See docs/fido2.md.
 *
 * A credential that is not discoverable is a key handle of core/fidokey
 * for the rpIdHash and nothing else, so it also works over U2F. A
 * discoverable one is a store record with a key handle that never leaves
 * the badge; its credential id is a random number.
 */
#include <string.h>

#include "bearssl.h"

#include "core/counter.h"
#include "core/fidokey.h"
#include "core/rng.h"
#include "core/time.h"
#include "core/wipe.h"
#include "transport/ctaphid.h"

#include "fido2_priv.h"

#define RK_VERSION 0x01
#define RK_ID_LEN 32
#define RK_TEXT_MAX 64

/* The four texts of a record, in the order they are stored */
#define RK_RP 0
#define RK_USER_ID 1
#define RK_NAME 2
#define RK_DISPLAY 3

/* Record of a discoverable credential; only the used part is stored */
struct rk_rec {
	uint8_t version;
	uint8_t cred_protect;
	uint8_t seq[4]; /* order of creation, little-endian */
	uint8_t rp_hash[32];
	uint8_t id[RK_ID_LEN];
	uint8_t handle[FIDOKEY_HANDLE_LEN];
	uint8_t len[4];
	uint8_t text[4 * RK_TEXT_MAX];
};

#define RK_HEAD offsetof(struct rk_rec, text)

/* Flags of the authenticator data */
#define AD_UP 0x01
#define AD_UV 0x04
#define AD_AT 0x40
#define AD_ED 0x80
#define AD_HEAD_LEN 37
#define COSE_KEY_LEN 77

/* authenticatorCredentialManagement subcommands */
#define CM_METADATA 0x01
#define CM_RPS_BEGIN 0x02
#define CM_RPS_NEXT 0x03
#define CM_CREDS_BEGIN 0x04
#define CM_CREDS_NEXT 0x05
#define CM_DELETE 0x06
#define CM_UPDATE_USER 0x07

/* What a getNextAssertion needs of the hmac-secret input */
struct hmac_in {
	uint8_t salts[64];
	uint8_t shared[FIDO2_SHARED_MAX];
	uint8_t proto; /* 0: extension not asked for */
	uint8_t salt_len; /* 32 or 64 */
};

#define SEQ_NONE 0
#define SEQ_ASSERT 1
#define SEQ_RPS 2
#define SEQ_CREDS 3

/* The one command sequence that may be in progress */
static struct {
	uint32_t mask; /* slots still to hand out */
	uint32_t started;
	struct hmac_in hm;
	uint8_t rp_hash[32];
	uint8_t cdh[32];
	uint8_t kind;
	bool up, uv;
} seq;

/* A credential picked for an assertion */
struct cred {
	const uint8_t *id;
	uint8_t id_len;
	const uint8_t *handle;
	const struct rk_rec *rec; /* NULL: not discoverable */
};

void fido2_cred_forget(void)
{
	wipe(&seq, sizeof(seq));
}

void fido2_cred_tick(void)
{
	if (seq.kind != SEQ_NONE &&
			(uint32_t)(millis() - seq.started) >= FIDO2_STATE_TIMEOUT_MS)
		fido2_cred_forget();
}

static void sha256(const uint8_t *p, size_t len, uint8_t out[32])
{
	br_sha256_context sc;

	br_sha256_init(&sc);
	br_sha256_update(&sc, p, len);
	br_sha256_out(&sc, out);
}

/* Shortens a text to max bytes without cutting a UTF-8 sequence. */
static size_t utf8_cut(const uint8_t *p, size_t len, size_t max)
{
	if (len <= max)
		return len;
	len = max;
	while (len && (p[len] & 0xc0) == 0x80)
		len--;
	return len;
}

/* Discoverable credentials */

static size_t rk_size(const struct rk_rec *rec)
{
	return RK_HEAD + rec->len[0] + rec->len[1] + rec->len[2] + rec->len[3];
}

static bool rk_load(unsigned slot, struct rk_rec *rec)
{
	int n = store_read(FIDO2_ID_RK(slot), rec, sizeof(*rec));

	if (n < (int)RK_HEAD || rec->version != RK_VERSION)
		return false;
	for (int i = 0; i < 4; i++) {
		if (rec->len[i] > RK_TEXT_MAX)
			return false;
	}
	return (size_t)n == rk_size(rec);
}

static const uint8_t *rk_text(const struct rk_rec *rec, int which)
{
	const uint8_t *p = rec->text;

	for (int i = 0; i < which; i++)
		p += rec->len[i];
	return p;
}

static void rk_append(struct rk_rec *rec, int which, const uint8_t *p,
		size_t len)
{
	rec->len[which] = (uint8_t)len;
	if (len)
		memcpy((uint8_t *)rk_text(rec, which), p, len);
}

static uint32_t rk_seq(const struct rk_rec *rec)
{
	return rec->seq[0] | (uint32_t)rec->seq[1] << 8 |
			(uint32_t)rec->seq[2] << 16 | (uint32_t)rec->seq[3] << 24;
}

unsigned fido2_cred_count(void)
{
	unsigned n = 0;

	for (unsigned slot = 0; slot < FIDO2_RK_MAX; slot++)
		n += store_read(FIDO2_ID_RK(slot), NULL, 0) != STORE_ERR_NOT_FOUND;
	return n;
}

int fido2_cred_wipe(void)
{
	int err = 0;

	for (unsigned slot = 0; slot < FIDO2_RK_MAX; slot++) {
		if (store_delete(FIDO2_ID_RK(slot)) == STORE_ERR_IO)
			err = -1;
	}
	fido2_cred_forget();
	return err;
}

/* The record with this credential id, of any RP. Returns the slot or -1. */
static int rk_find(const uint8_t *id, size_t len, struct rk_rec *rec)
{
	if (len != RK_ID_LEN)
		return -1;
	for (unsigned slot = 0; slot < FIDO2_RK_MAX; slot++) {
		if (rk_load(slot, rec) && equal_ct(rec->id, id, RK_ID_LEN))
			return (int)slot;
	}
	return -1;
}

/*
 * The slots of the credentials of an RP. Without user verification the
 * ones are left out that ask for it: level 3 always, level 2 as well when
 * the request names no credential (listed false).
 */
static uint32_t rk_match(const uint8_t *rp_hash, bool uv, bool all,
		struct rk_rec *rec)
{
	uint32_t mask = 0;

	for (unsigned slot = 0; slot < FIDO2_RK_MAX; slot++) {
		if (!rk_load(slot, rec) || !equal_ct(rec->rp_hash, rp_hash, 32))
			continue;
		if (!all && !uv && rec->cred_protect >= 2)
			continue;
		mask |= 1u << slot;
	}
	return mask;
}

/* Loads the newest record of the slots in mask. Returns its slot or -1. */
static int rk_newest(uint32_t mask, struct rk_rec *rec)
{
	int best = -1;
	uint32_t best_seq = 0;

	for (unsigned slot = 0; slot < FIDO2_RK_MAX; slot++) {
		if (!(mask & (1u << slot)) || !rk_load(slot, rec))
			continue;
		if (best < 0 || rk_seq(rec) > best_seq) {
			best = (int)slot;
			best_seq = rk_seq(rec);
		}
	}
	if (best >= 0 && !rk_load((unsigned)best, rec))
		best = -1;
	return best;
}

/* Loads the record in the lowest slot of mask. Returns its slot or -1. */
static int rk_first(uint32_t mask, struct rk_rec *rec)
{
	for (unsigned slot = 0; slot < FIDO2_RK_MAX; slot++) {
		if ((mask & (1u << slot)) && rk_load(slot, rec))
			return (int)slot;
	}
	return -1;
}

static unsigned bits(uint32_t mask)
{
	unsigned n = 0;

	for (; mask; mask &= mask - 1)
		n++;
	return n;
}

/* Request parts shared by the commands */

static uint8_t read_options(struct fido2_cbor_rd *r, int8_t *rk, int8_t *up,
		int8_t *uv)
{
	uint32_t n;

	if (!fido2_cbor_map(r, &n))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	while (n--) {
		int8_t *opt = NULL;
		bool val;

		if (fido2_cbor_text_is(r, "rk"))
			opt = rk;
		else if (fido2_cbor_text_is(r, "up"))
			opt = up;
		else if (fido2_cbor_text_is(r, "uv"))
			opt = uv;
		if (!opt) {
			if (!fido2_cbor_skip(r) || !fido2_cbor_skip(r))
				return CTAP2_ERR_INVALID_CBOR;
			continue;
		}
		if (!fido2_cbor_bool(r, &val))
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
		*opt = val;
	}
	return CTAP2_OK;
}

/* A PublicKeyCredentialDescriptor: its id, and whether it is a public key */
static uint8_t read_desc(struct fido2_cbor_rd *r, struct fido2_slice *id,
		bool *pk)
{
	uint32_t n;
	bool has_type = false;

	id->p = NULL;
	*pk = false;
	if (!fido2_cbor_map(r, &n))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	while (n--) {
		bool ok;

		if (fido2_cbor_text_is(r, "id")) {
			ok = fido2_cbor_bytes(r, &id->p, &id->len);
		} else if (fido2_cbor_text_is(r, "type")) {
			has_type = true;
			*pk = fido2_cbor_text_is(r, "public-key");
			ok = *pk || (fido2_cbor_peek(r) == FIDO2_CBOR_TEXT &&
					fido2_cbor_skip(r));
		} else {
			ok = fido2_cbor_skip(r) && fido2_cbor_skip(r);
		}
		if (!ok)
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	}
	if (!id->p || !has_type)
		return CTAP2_ERR_MISSING_PARAMETER;
	return CTAP2_OK;
}

#define KIND_NONE 0
#define KIND_HANDLE 1
#define KIND_RK 2

/*
 * Goes through an allowList or excludeList for the first credential of
 * this badge and this RP that may be seen (one with credProtect level 3
 * only after user verification). kind tells what it is; for a
 * discoverable one rec is loaded.
 */
static uint8_t list_find(const struct fido2_slice *list,
		const uint8_t *rp_hash, bool uv, struct fido2_slice *id,
		struct rk_rec *rec, int *kind)
{
	struct fido2_cbor_rd r;
	uint32_t n;

	*kind = KIND_NONE;
	fido2_cbor_rd_init(&r, list->p, list->len);
	if (!fido2_cbor_array(&r, &n))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	while (n--) {
		bool pk;
		uint8_t st = read_desc(&r, id, &pk);

		if (st)
			return st;
		if (!pk)
			continue;
		if (id->len == FIDOKEY_HANDLE_LEN &&
				fidokey_check(rp_hash, id->p, id->len) == 0) {
			*kind = KIND_HANDLE;
			return CTAP2_OK;
		}
		if (rk_find(id->p, id->len, rec) >= 0 &&
				equal_ct(rec->rp_hash, rp_hash, 32) &&
				(uv || rec->cred_protect < 3)) {
			*kind = KIND_RK;
			return CTAP2_OK;
		}
	}
	return CTAP2_OK;
}

static bool list_empty(const struct fido2_slice *list)
{
	struct fido2_cbor_rd r;
	uint32_t n;

	if (!list->p)
		return true;
	fido2_cbor_rd_init(&r, list->p, list->len);
	return fido2_cbor_array(&r, &n) && n == 0;
}

/*
 * A pinUvAuthParam of length zero is how a platform asks which of several
 * authenticators the user means.
 */
static uint8_t touch_for_pin(void)
{
	uint8_t st = fido2_ask("SELECT", NULL, 0);

	if (st)
		return st;
	return fido2_pin_is_set() ? CTAP2_ERR_PIN_INVALID :
			CTAP2_ERR_PIN_NOT_SET;
}

/* Response parts */

static void put_desc(struct fido2_cbor_wr *w, const uint8_t *id, size_t len)
{
	fido2_cbor_put_map(w, 2);
	fido2_cbor_put_str(w, "id");
	fido2_cbor_put_bytes(w, id, len);
	fido2_cbor_put_str(w, "type");
	fido2_cbor_put_str(w, "public-key");
}

/* full: with the names, which are only for a verified user */
static void put_user(struct fido2_cbor_wr *w, const struct rk_rec *rec,
		bool full)
{
	bool name = full && rec->len[RK_NAME];
	bool display = full && rec->len[RK_DISPLAY];

	fido2_cbor_put_map(w, 1 + name + display);
	fido2_cbor_put_str(w, "id");
	fido2_cbor_put_bytes(w, rk_text(rec, RK_USER_ID), rec->len[RK_USER_ID]);
	if (name) {
		fido2_cbor_put_str(w, "name");
		fido2_cbor_put_text(w, rk_text(rec, RK_NAME), rec->len[RK_NAME]);
	}
	if (display) {
		fido2_cbor_put_str(w, "displayName");
		fido2_cbor_put_text(w, rk_text(rec, RK_DISPLAY),
				rec->len[RK_DISPLAY]);
	}
}

/* rpIdHash, flags and counter: the fixed start of the authenticator data */
static void put_ad_head(struct fido2_cbor_wr *w, const uint8_t *rp_hash,
		uint8_t flags, uint32_t count)
{
	uint8_t *ad = fido2_cbor_reserve(w, AD_HEAD_LEN);

	if (!ad)
		return;
	memcpy(ad, rp_hash, 32);
	ad[32] = flags;
	ad[33] = (uint8_t)(count >> 24);
	ad[34] = (uint8_t)(count >> 16);
	ad[35] = (uint8_t)(count >> 8);
	ad[36] = (uint8_t)count;
}

/*
 * Signs authenticator data | clientDataHash with the key of the handle
 * and appends the signature as a byte string.
 */
static uint8_t put_signature(struct fido2_cbor_wr *w, const uint8_t *rp_hash,
		const uint8_t *handle, const uint8_t *ad, size_t ad_len,
		const uint8_t *cdh)
{
	br_sha256_context sc;
	uint8_t hash[32];
	uint8_t sig[FIDOKEY_SIG_DER_MAX];
	int len;

	if (w->overflow)
		return CTAP1_ERR_OTHER;
	br_sha256_init(&sc);
	br_sha256_update(&sc, ad, ad_len);
	br_sha256_update(&sc, cdh, 32);
	br_sha256_out(&sc, hash);
	len = fidokey_sign_der(rp_hash, handle, FIDOKEY_HANDLE_LEN, hash, sig);
	if (len <= 0)
		return CTAP1_ERR_OTHER;
	fido2_cbor_put_bytes(w, sig, (size_t)len);
	return CTAP2_OK;
}

/* hmac-secret */

/* The secret all CredRandom values are derived from; made at first use. */
static bool hmac_secret(uint8_t secret[32])
{
	int n = store_read(FIDO2_ID_HMAC, secret, 32);

	if (n == 32)
		return true;
	if (n != STORE_ERR_NOT_FOUND)
		return false;
	rng_bytes(secret, 32);
	return store_write(FIDO2_ID_HMAC, secret, 32) == 0;
}

static void hmac_once(const uint8_t key[32], const uint8_t *m1, size_t l1,
		const uint8_t *m2, size_t l2, uint8_t out[32])
{
	br_hmac_key_context kc;
	br_hmac_context hc;

	br_hmac_key_init(&kc, &br_sha256_vtable, key, 32);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, m1, l1);
	br_hmac_update(&hc, m2, l2);
	br_hmac_out(&hc, out);
	wipe(&kc, sizeof(kc));
	wipe(&hc, sizeof(hc));
}

/* Reads the input of the extension: key agreement, salts, their MAC. */
static uint8_t hmac_open(struct fido2_cbor_rd *r, struct hmac_in *hm)
{
	struct fido2_slice ka = { 0 }, enc = { 0 }, auth = { 0 };
	uint32_t n, proto = 1;
	uint8_t st;
	int len;

	if (!fido2_cbor_map(r, &n))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	while (n--) {
		uint32_t key;
		bool ok;

		if (!fido2_cbor_uint(r, &key))
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
		switch (key) {
		case 0x01:
			ok = fido2_raw_item(r, FIDO2_CBOR_MAP, &ka);
			break;
		case 0x02:
			ok = fido2_cbor_bytes(r, &enc.p, &enc.len);
			break;
		case 0x03:
			ok = fido2_cbor_bytes(r, &auth.p, &auth.len);
			break;
		case 0x04:
			ok = fido2_cbor_uint(r, &proto);
			break;
		default:
			ok = fido2_cbor_skip(r);
			break;
		}
		if (!ok)
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	}
	if (!ka.p || !enc.p || !auth.p)
		return CTAP2_ERR_MISSING_PARAMETER;
	if (proto != 1 && proto != 2)
		return CTAP1_ERR_INVALID_PARAMETER;
	st = fido2_pp_shared(proto, &ka, hm->shared);
	if (st)
		return st;
	if (!fido2_pp_verify(proto, hm->shared, enc.p, enc.len, NULL, 0, &auth))
		return CTAP2_ERR_PIN_AUTH_INVALID;
	len = fido2_pp_decrypt(proto, hm->shared, enc.p, enc.len, hm->salts,
			sizeof(hm->salts));
	if (len != 32 && len != 64)
		return CTAP1_ERR_INVALID_PARAMETER;
	hm->salt_len = (uint8_t)len;
	hm->proto = (uint8_t)proto;
	return CTAP2_OK;
}

/*
 * The output of the extension for one credential, encrypted for the
 * platform: at most 80 bytes. Returns the length or -1.
 */
static int hmac_output(const struct hmac_in *hm, bool uv, const uint8_t *id,
		size_t id_len, uint8_t *out)
{
	uint8_t secret[32], cred_random[32], plain[64];
	uint8_t with_uv = uv;
	int len = -1;

	if (hmac_secret(secret)) {
		/* One CredRandom for use with user verification, one without */
		hmac_once(secret, &with_uv, 1, id, id_len, cred_random);
		for (unsigned i = 0; i < hm->salt_len; i += 32)
			hmac_once(cred_random, hm->salts + i, 32, NULL, 0,
					plain + i);
		len = fido2_pp_encrypt(hm->proto, hm->shared, plain, hm->salt_len,
				out);
	}
	wipe(secret, sizeof(secret));
	wipe(cred_random, sizeof(cred_random));
	wipe(plain, sizeof(plain));
	return len;
}

/* authenticatorMakeCredential */

struct mc_req {
	struct fido2_slice cdh, rp_id, user_id, name, display;
	struct fido2_slice params, exclude, ext, param, formats;
	uint32_t proto;
	bool has_proto, has_ea;
	int8_t rk, up, uv;
};

static uint8_t read_rp(struct fido2_cbor_rd *r, struct mc_req *q)
{
	uint32_t n;

	if (!fido2_cbor_map(r, &n))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	while (n--) {
		bool ok;

		if (fido2_cbor_text_is(r, "id"))
			ok = fido2_cbor_text(r, &q->rp_id.p, &q->rp_id.len);
		else
			ok = fido2_cbor_skip(r) && fido2_cbor_skip(r);
		if (!ok)
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	}
	return CTAP2_OK;
}

static uint8_t read_user(struct fido2_cbor_rd *r, struct fido2_slice *id,
		struct fido2_slice *name, struct fido2_slice *display)
{
	uint32_t n;

	if (!fido2_cbor_map(r, &n))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	while (n--) {
		bool ok;

		if (fido2_cbor_text_is(r, "id"))
			ok = fido2_cbor_bytes(r, &id->p, &id->len);
		else if (fido2_cbor_text_is(r, "name"))
			ok = fido2_cbor_text(r, &name->p, &name->len);
		else if (fido2_cbor_text_is(r, "displayName"))
			ok = fido2_cbor_text(r, &display->p, &display->len);
		else
			ok = fido2_cbor_skip(r) && fido2_cbor_skip(r);
		if (!ok)
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	}
	return CTAP2_OK;
}

static uint8_t mc_parse(struct mc_req *q, const uint8_t *req, size_t len)
{
	struct fido2_top t;
	uint32_t key;
	uint8_t st = fido2_top_begin(&t, req, len);

	if (st)
		return st;
	memset(q, 0, sizeof(*q));
	q->rk = q->up = q->uv = -1;
	while ((key = fido2_top_next(&t)) != 0) {
		struct fido2_cbor_rd *r = &t.rd;
		bool ok = true;

		st = CTAP2_OK;
		switch (key) {
		case 0x01:
			ok = fido2_cbor_bytes(r, &q->cdh.p, &q->cdh.len);
			break;
		case 0x02:
			st = read_rp(r, q);
			break;
		case 0x03:
			st = read_user(r, &q->user_id, &q->name, &q->display);
			break;
		case 0x04:
			ok = fido2_raw_item(r, FIDO2_CBOR_ARRAY, &q->params);
			break;
		case 0x05:
			ok = fido2_raw_item(r, FIDO2_CBOR_ARRAY, &q->exclude);
			break;
		case 0x06:
			ok = fido2_raw_item(r, FIDO2_CBOR_MAP, &q->ext);
			break;
		case 0x07:
			st = read_options(r, &q->rk, &q->up, &q->uv);
			break;
		case 0x08:
			ok = fido2_cbor_bytes(r, &q->param.p, &q->param.len);
			break;
		case 0x09:
			ok = q->has_proto = fido2_cbor_uint(r, &q->proto);
			break;
		case 0x0a:
			q->has_ea = true;
			ok = fido2_cbor_skip(r);
			break;
		case 0x0b:
			ok = fido2_raw_item(r, FIDO2_CBOR_ARRAY, &q->formats);
			break;
		default:
			ok = fido2_cbor_skip(r);
			break;
		}
		if (st)
			return st;
		if (!ok)
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	}
	return t.bad ? CTAP2_ERR_INVALID_CBOR : CTAP2_OK;
}

/* pubKeyCredParams: every entry must be sound, one must be ES256. */
static uint8_t check_params(const struct fido2_slice *params)
{
	struct fido2_cbor_rd r;
	uint32_t n;
	bool found = false;

	fido2_cbor_rd_init(&r, params->p, params->len);
	if (!fido2_cbor_array(&r, &n))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	while (n--) {
		uint32_t m;
		int32_t alg = 0;
		bool has_alg = false, has_type = false, pk = false;

		if (!fido2_cbor_map(&r, &m))
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
		while (m--) {
			bool ok;

			if (fido2_cbor_text_is(&r, "alg")) {
				ok = has_alg = fido2_cbor_int(&r, &alg);
			} else if (fido2_cbor_text_is(&r, "type")) {
				has_type = true;
				pk = fido2_cbor_text_is(&r, "public-key");
				ok = pk || (fido2_cbor_peek(&r) == FIDO2_CBOR_TEXT &&
						fido2_cbor_skip(&r));
			} else {
				ok = fido2_cbor_skip(&r) && fido2_cbor_skip(&r);
			}
			if (!ok)
				return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
		}
		if (!has_alg || !has_type)
			return CTAP2_ERR_MISSING_PARAMETER;
		if (pk && alg == -7)
			found = true;
	}
	return found ? CTAP2_OK : CTAP2_ERR_UNSUPPORTED_ALGORITHM;
}

/* The extensions of a makeCredential: credProtect and hmac-secret */
static uint8_t mc_extensions(const struct fido2_slice *ext,
		uint32_t *cred_protect, bool *hmac)
{
	struct fido2_cbor_rd r;
	uint32_t n;

	*cred_protect = 0;
	*hmac = false;
	if (!ext->p)
		return CTAP2_OK;
	fido2_cbor_rd_init(&r, ext->p, ext->len);
	if (!fido2_cbor_map(&r, &n))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	while (n--) {
		bool ok;

		if (fido2_cbor_text_is(&r, "credProtect")) {
			ok = fido2_cbor_uint(&r, cred_protect);
			if (ok && (*cred_protect < 1 || *cred_protect > 3))
				return CTAP2_ERR_INVALID_OPTION;
		} else if (fido2_cbor_text_is(&r, "hmac-secret")) {
			ok = fido2_cbor_bool(&r, hmac);
		} else {
			ok = fido2_cbor_skip(&r) && fido2_cbor_skip(&r);
		}
		if (!ok)
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	}
	return CTAP2_OK;
}

/*
 * attestationFormatsPreference: the first format in the list that the
 * badge knows wins. True if that is "none".
 */
static bool wants_no_attestation(const struct fido2_slice *formats)
{
	struct fido2_cbor_rd r;
	uint32_t n;

	if (!formats->p)
		return false;
	fido2_cbor_rd_init(&r, formats->p, formats->len);
	if (!fido2_cbor_array(&r, &n))
		return false;
	while (n--) {
		if (fido2_cbor_text_is(&r, "none"))
			return true;
		if (fido2_cbor_text_is(&r, "packed"))
			return false;
		if (!fido2_cbor_skip(&r))
			return false;
	}
	return false;
}

uint8_t fido2_make_credential(const uint8_t *req, size_t len,
		struct fido2_cbor_wr *w)
{
	struct mc_req q;
	struct rk_rec rec;
	struct fido2_slice id;
	uint8_t rp_hash[32];
	uint8_t handle[FIDOKEY_HANDLE_LEN], pub[FIDOKEY_PUBKEY_LEN];
	uint32_t cred_protect, count;
	const uint8_t *ad;
	size_t ad_len, ext_len = 0;
	bool rk, hmac, none, uv = false, cp_out;
	int kind, slot = -1;
	uint8_t st = mc_parse(&q, req, len);

	if (st)
		return st;
	if (q.param.p && q.param.len == 0)
		return touch_for_pin();
	st = fido2_proto_check(&q.param, q.has_proto, q.proto);
	if (st)
		return st;
	if (!q.cdh.p || !q.rp_id.p || !q.user_id.p || !q.params.p)
		return CTAP2_ERR_MISSING_PARAMETER;
	if (q.cdh.len != 32 || q.user_id.len > RK_TEXT_MAX)
		return CTAP1_ERR_INVALID_LENGTH;
	st = check_params(&q.params);
	if (st)
		return st;

	/* The badge verifies the user by PIN only, never by itself */
	if (!q.param.p && q.uv == 1)
		return CTAP2_ERR_INVALID_OPTION;
	if (q.up == 0)
		return CTAP2_ERR_INVALID_OPTION;
	rk = q.rk == 1;
	/* Without the PIN only credentials that are not discoverable */
	if (!q.param.p && rk && fido2_pin_is_set())
		return CTAP2_ERR_PUAT_REQUIRED;
	if (q.has_ea)
		return CTAP1_ERR_INVALID_PARAMETER;
	st = mc_extensions(&q.ext, &cred_protect, &hmac);
	if (st)
		return st;

	sha256(q.rp_id.p, q.rp_id.len, rp_hash);
	if (q.param.p) {
		st = fido2_token_verify(q.proto, &q.param, q.cdh.p, 32, NULL, 0,
				FIDO2_PERM_MC, rp_hash);
		if (st)
			return st;
		uv = true;
	}

	if (q.exclude.p) {
		st = list_find(&q.exclude, rp_hash, uv, &id, &rec, &kind);
		if (st)
			return st;
		if (kind != KIND_NONE) {
			/* The answer makes no difference, only a cancel does */
			st = fido2_ask("EXISTS", q.rp_id.p, q.rp_id.len);
			return st == CTAP2_ERR_KEEPALIVE_CANCEL ? st :
					CTAP2_ERR_CREDENTIAL_EXCLUDED;
		}
	}

	st = fido2_ask("REGISTER", q.rp_id.p, q.rp_id.len);
	if (st)
		return st;
	if (q.param.p)
		fido2_token_spent();
	ctaphid_keepalive(CTAPHID_STATUS_PROCESSING);

	if (rk) {
		/* A credential of the same user at the same RP is replaced */
		for (unsigned s = 0; s < FIDO2_RK_MAX; s++) {
			if (!rk_load(s, &rec)) {
				if (slot < 0)
					slot = (int)s;
				continue;
			}
			if (equal_ct(rec.rp_hash, rp_hash, 32) &&
					rec.len[RK_USER_ID] == q.user_id.len &&
					memcmp(rk_text(&rec, RK_USER_ID), q.user_id.p,
					q.user_id.len) == 0) {
				slot = (int)s;
				break;
			}
		}
		if (slot < 0)
			return CTAP2_ERR_KEY_STORE_FULL;
	}
	/* Makes sure the secret of hmac-secret exists; handle is scratch */
	if (hmac && !hmac_secret(handle))
		return CTAP1_ERR_OTHER;
	count = counter_next();
	if (count == 0 || fidokey_create(rp_hash, handle, pub) != 0)
		return CTAP1_ERR_OTHER;

	if (rk) {
		memset(&rec, 0, sizeof(rec));
		rec.version = RK_VERSION;
		rec.cred_protect = cred_protect ? (uint8_t)cred_protect : 1;
		rec.seq[0] = (uint8_t)count;
		rec.seq[1] = (uint8_t)(count >> 8);
		rec.seq[2] = (uint8_t)(count >> 16);
		rec.seq[3] = (uint8_t)(count >> 24);
		memcpy(rec.rp_hash, rp_hash, 32);
		rng_bytes(rec.id, sizeof(rec.id));
		memcpy(rec.handle, handle, sizeof(rec.handle));
		rk_append(&rec, RK_RP, q.rp_id.p,
				utf8_cut(q.rp_id.p, q.rp_id.len, RK_TEXT_MAX));
		rk_append(&rec, RK_USER_ID, q.user_id.p, q.user_id.len);
		rk_append(&rec, RK_NAME, q.name.p,
				utf8_cut(q.name.p, q.name.len, RK_TEXT_MAX));
		rk_append(&rec, RK_DISPLAY, q.display.p,
				utf8_cut(q.display.p, q.display.len, RK_TEXT_MAX));
		if (store_write(FIDO2_ID_RK(slot), &rec, rk_size(&rec)) != 0)
			return CTAP2_ERR_KEY_STORE_FULL;
		id.p = rec.id;
		id.len = sizeof(rec.id);
	} else {
		id.p = handle;
		id.len = sizeof(handle);
	}

	/*
	 * Level 3 cannot be kept for a credential that is only a key
	 * handle, so it is not confirmed; levels 1 and 2 hold by nature.
	 */
	cp_out = cred_protect && (rk || cred_protect < 3);
	if (cp_out || hmac)
		ext_len = 1 + (cp_out ? 13 : 0) + (hmac ? 13 : 0);
	ad_len = AD_HEAD_LEN + 16 + 2 + id.len + COSE_KEY_LEN + ext_len;
	none = wants_no_attestation(&q.formats);

	fido2_cbor_put_map(w, 3);
	fido2_cbor_put_uint(w, 0x01); /* fmt */
	fido2_cbor_put_str(w, none ? "none" : "packed");
	fido2_cbor_put_uint(w, 0x02); /* authData */
	fido2_cbor_put_head(w, FIDO2_CBOR_BYTES, (uint32_t)ad_len);
	ad = w->p;
	put_ad_head(w, rp_hash, (uint8_t)(AD_UP | AD_AT | (uv ? AD_UV : 0) |
			(ext_len ? AD_ED : 0)), count);
	fido2_cbor_put_raw(w, fido2_aaguid, 16);
	fido2_cbor_put_raw(w, (const uint8_t[]){ 0, (uint8_t)id.len }, 2);
	fido2_cbor_put_raw(w, id.p, id.len);
	fido2_put_cose_key(w, -7, pub);
	if (ext_len) {
		fido2_cbor_put_map(w, cp_out + hmac);
		if (cp_out) {
			fido2_cbor_put_str(w, "credProtect");
			fido2_cbor_put_uint(w, cred_protect);
		}
		if (hmac) {
			fido2_cbor_put_str(w, "hmac-secret");
			fido2_cbor_put_bool(w, true);
		}
	}
	fido2_cbor_put_uint(w, 0x03); /* attStmt */
	if (none) {
		fido2_cbor_put_map(w, 0);
		return CTAP2_OK;
	}
	/* Self attestation: signed with the key of the credential itself */
	fido2_cbor_put_map(w, 2);
	fido2_cbor_put_str(w, "alg");
	fido2_cbor_put_int(w, -7);
	fido2_cbor_put_str(w, "sig");
	return put_signature(w, rp_hash, handle, ad, ad_len, q.cdh.p);
}

/* authenticatorGetAssertion */

struct ga_req {
	struct fido2_slice rp_id, cdh, allow, ext, param;
	uint32_t proto;
	bool has_proto;
	int8_t rk, up, uv;
};

static uint8_t ga_parse(struct ga_req *q, const uint8_t *req, size_t len)
{
	struct fido2_top t;
	uint32_t key;
	uint8_t st = fido2_top_begin(&t, req, len);

	if (st)
		return st;
	memset(q, 0, sizeof(*q));
	q->rk = q->up = q->uv = -1;
	while ((key = fido2_top_next(&t)) != 0) {
		struct fido2_cbor_rd *r = &t.rd;
		bool ok = true;

		st = CTAP2_OK;
		switch (key) {
		case 0x01:
			ok = fido2_cbor_text(r, &q->rp_id.p, &q->rp_id.len);
			break;
		case 0x02:
			ok = fido2_cbor_bytes(r, &q->cdh.p, &q->cdh.len);
			break;
		case 0x03:
			ok = fido2_raw_item(r, FIDO2_CBOR_ARRAY, &q->allow);
			break;
		case 0x04:
			ok = fido2_raw_item(r, FIDO2_CBOR_MAP, &q->ext);
			break;
		case 0x05:
			st = read_options(r, &q->rk, &q->up, &q->uv);
			break;
		case 0x06:
			ok = fido2_cbor_bytes(r, &q->param.p, &q->param.len);
			break;
		case 0x07:
			ok = q->has_proto = fido2_cbor_uint(r, &q->proto);
			break;
		default:
			ok = fido2_cbor_skip(r);
			break;
		}
		if (st)
			return st;
		if (!ok)
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	}
	return t.bad ? CTAP2_ERR_INVALID_CBOR : CTAP2_OK;
}

/* Looks for hmac-secret among the extensions and reads its input. */
static uint8_t ga_extensions(const struct fido2_slice *ext, bool up,
		struct hmac_in *hm)
{
	struct fido2_cbor_rd r;
	uint32_t n;

	if (!ext->p)
		return CTAP2_OK;
	fido2_cbor_rd_init(&r, ext->p, ext->len);
	if (!fido2_cbor_map(&r, &n))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	while (n--) {
		if (fido2_cbor_text_is(&r, "hmac-secret")) {
			uint8_t st;

			if (!up)
				return CTAP2_ERR_UNSUPPORTED_OPTION;
			st = hmac_open(&r, hm);
			if (st)
				return st;
		} else if (!fido2_cbor_skip(&r) || !fido2_cbor_skip(&r)) {
			return CTAP2_ERR_INVALID_CBOR;
		}
	}
	return CTAP2_OK;
}

/* Writes the response for one credential. total: 0 to leave it out. */
static uint8_t put_assertion(struct fido2_cbor_wr *w, const uint8_t *rp_hash,
		const uint8_t *cdh, bool up, bool uv, const struct cred *c,
		const struct hmac_in *hm, unsigned total)
{
	uint8_t out[80];
	const uint8_t *ad;
	size_t ad_len = AD_HEAD_LEN;
	uint32_t count;
	int out_len = 0;
	uint8_t st;

	if (hm->proto) {
		out_len = hmac_output(hm, uv, c->id, c->id_len, out);
		if (out_len < 0)
			return CTAP1_ERR_OTHER;
		/* a map of one text key and a byte string of 32 to 80 bytes */
		ad_len += 1 + 12 + 2 + (size_t)out_len;
	}
	count = counter_next();
	if (count == 0)
		return CTAP1_ERR_OTHER;

	fido2_cbor_put_map(w, 3 + (c->rec != NULL) + (total > 1));
	fido2_cbor_put_uint(w, 0x01); /* credential */
	put_desc(w, c->id, c->id_len);
	fido2_cbor_put_uint(w, 0x02); /* authData */
	fido2_cbor_put_head(w, FIDO2_CBOR_BYTES, (uint32_t)ad_len);
	ad = w->p;
	put_ad_head(w, rp_hash, (uint8_t)((up ? AD_UP : 0) | (uv ? AD_UV : 0) |
			(out_len ? AD_ED : 0)), count);
	if (out_len) {
		fido2_cbor_put_map(w, 1);
		fido2_cbor_put_str(w, "hmac-secret");
		fido2_cbor_put_bytes(w, out, (size_t)out_len);
	}
	fido2_cbor_put_uint(w, 0x03); /* signature */
	st = put_signature(w, rp_hash, c->handle, ad, ad_len, cdh);
	if (st)
		return st;
	if (c->rec) {
		fido2_cbor_put_uint(w, 0x04); /* user */
		put_user(w, c->rec, uv);
	}
	if (total > 1) {
		fido2_cbor_put_uint(w, 0x05); /* numberOfCredentials */
		fido2_cbor_put_uint(w, total);
	}
	return CTAP2_OK;
}

static void cred_of_rec(struct cred *c, const struct rk_rec *rec)
{
	c->id = rec->id;
	c->id_len = RK_ID_LEN;
	c->handle = rec->handle;
	c->rec = rec;
}

uint8_t fido2_get_assertion(const uint8_t *req, size_t len,
		struct fido2_cbor_wr *w)
{
	struct ga_req q;
	struct rk_rec rec;
	struct fido2_slice id;
	struct cred c;
	uint8_t rp_hash[32];
	uint32_t mask = 0;
	bool up, uv = false;
	int kind;
	uint8_t st = ga_parse(&q, req, len);

	if (st)
		return st;
	if (q.param.p && q.param.len == 0)
		return touch_for_pin();
	st = fido2_proto_check(&q.param, q.has_proto, q.proto);
	if (st)
		return st;
	if (!q.rp_id.p || !q.cdh.p)
		return CTAP2_ERR_MISSING_PARAMETER;
	if (q.cdh.len != 32)
		return CTAP1_ERR_INVALID_LENGTH;
	if (!q.param.p && q.uv == 1)
		return CTAP2_ERR_INVALID_OPTION;
	if (q.rk != -1)
		return CTAP2_ERR_UNSUPPORTED_OPTION;
	up = q.up != 0;

	sha256(q.rp_id.p, q.rp_id.len, rp_hash);
	if (q.param.p) {
		st = fido2_token_verify(q.proto, &q.param, q.cdh.p, 32, NULL, 0,
				FIDO2_PERM_GA, rp_hash);
		if (st)
			return st;
		uv = true;
	}

	if (!list_empty(&q.allow)) {
		st = list_find(&q.allow, rp_hash, uv, &id, &rec, &kind);
		if (st)
			return st;
		if (kind == KIND_NONE)
			return CTAP2_ERR_NO_CREDENTIALS;
		if (kind == KIND_RK) {
			cred_of_rec(&c, &rec);
		} else {
			c.id = c.handle = id.p;
			c.id_len = (uint8_t)id.len;
			c.rec = NULL;
		}
	} else {
		int slot;

		mask = rk_match(rp_hash, uv, false, &rec);
		slot = rk_newest(mask, &rec);
		if (slot < 0)
			return CTAP2_ERR_NO_CREDENTIALS;
		cred_of_rec(&c, &rec);
		/* The others wait for getNextAssertion */
		seq.mask = mask & ~(1u << slot);
	}

	if (up) {
		st = fido2_ask("LOGIN", q.rp_id.p, q.rp_id.len);
		if (st)
			goto out;
		if (q.param.p)
			fido2_token_spent();
		ctaphid_keepalive(CTAPHID_STATUS_PROCESSING);
	}
	st = ga_extensions(&q.ext, up, &seq.hm);
	if (st)
		goto out;
	st = put_assertion(w, rp_hash, q.cdh.p, up, uv, &c, &seq.hm,
			bits(mask));
	if (st == CTAP2_OK && seq.mask) {
		seq.kind = SEQ_ASSERT;
		seq.up = up;
		seq.uv = uv;
		seq.started = millis();
		memcpy(seq.rp_hash, rp_hash, 32);
		memcpy(seq.cdh, q.cdh.p, 32);
		return CTAP2_OK;
	}
out:
	fido2_cred_forget();
	return st;
}

/* True, and the clock started again, if a sequence of this kind runs. */
static bool seq_running(uint8_t kind)
{
	if (seq.kind != kind || seq.mask == 0 ||
			(uint32_t)(millis() - seq.started) >= FIDO2_STATE_TIMEOUT_MS) {
		fido2_cred_forget();
		return false;
	}
	seq.started = millis();
	return true;
}

uint8_t fido2_get_next_assertion(struct fido2_cbor_wr *w)
{
	struct rk_rec rec;
	struct cred c;
	int slot;
	uint8_t st;

	if (!seq_running(SEQ_ASSERT))
		return CTAP2_ERR_NOT_ALLOWED;
	slot = rk_newest(seq.mask, &rec);
	if (slot < 0) {
		fido2_cred_forget();
		return CTAP2_ERR_NOT_ALLOWED;
	}
	seq.mask &= ~(1u << slot);
	cred_of_rec(&c, &rec);
	st = put_assertion(w, seq.rp_hash, seq.cdh, seq.up, seq.uv, &c, &seq.hm,
			0);
	if (st || seq.mask == 0)
		fido2_cred_forget();
	return st;
}

/* authenticatorCredentialManagement */

static void cm_put_rp(struct fido2_cbor_wr *w, const struct rk_rec *rec,
		unsigned total)
{
	fido2_cbor_put_map(w, total ? 3 : 2);
	fido2_cbor_put_uint(w, 0x03); /* rp */
	fido2_cbor_put_map(w, 1);
	fido2_cbor_put_str(w, "id");
	fido2_cbor_put_text(w, rk_text(rec, RK_RP), rec->len[RK_RP]);
	fido2_cbor_put_uint(w, 0x04); /* rpIDHash */
	fido2_cbor_put_bytes(w, rec->rp_hash, 32);
	if (total) {
		fido2_cbor_put_uint(w, 0x05); /* totalRPs */
		fido2_cbor_put_uint(w, total);
	}
}

static uint8_t cm_put_cred(struct fido2_cbor_wr *w, const struct rk_rec *rec,
		unsigned total)
{
	uint8_t pub[FIDOKEY_PUBKEY_LEN];

	if (fidokey_pubkey(rec->rp_hash, rec->handle, sizeof(rec->handle),
			pub) != 0)
		return CTAP1_ERR_OTHER;
	fido2_cbor_put_map(w, total ? 5 : 4);
	fido2_cbor_put_uint(w, 0x06); /* user */
	put_user(w, rec, true);
	fido2_cbor_put_uint(w, 0x07); /* credentialID */
	put_desc(w, rec->id, RK_ID_LEN);
	fido2_cbor_put_uint(w, 0x08); /* publicKey */
	fido2_put_cose_key(w, -7, pub);
	if (total) {
		fido2_cbor_put_uint(w, 0x09); /* totalCredentials */
		fido2_cbor_put_uint(w, total);
	}
	fido2_cbor_put_uint(w, 0x0a); /* credProtect */
	fido2_cbor_put_uint(w, rec->cred_protect);
	return CTAP2_OK;
}

/* One slot for each RP that has credentials: the lowest of its slots. */
static uint32_t cm_rp_slots(struct rk_rec *rec)
{
	uint32_t mask = 0;
	uint8_t hash[32];

	for (unsigned i = 0; i < FIDO2_RK_MAX; i++) {
		bool first = true;

		if (!rk_load(i, rec))
			continue;
		memcpy(hash, rec->rp_hash, 32);
		for (unsigned j = 0; j < i && first; j++) {
			if ((mask & (1u << j)) && rk_load(j, rec) &&
					memcmp(rec->rp_hash, hash, 32) == 0)
				first = false;
		}
		if (first)
			mask |= 1u << i;
	}
	return mask;
}

/* Hands out the next RP or credential of the sequence in progress. */
static uint8_t cm_next(struct fido2_cbor_wr *w, struct rk_rec *rec,
		unsigned total)
{
	int slot = rk_first(seq.mask, rec);
	uint8_t st = CTAP2_OK;

	if (slot < 0) {
		fido2_cred_forget();
		return CTAP2_ERR_NOT_ALLOWED;
	}
	seq.mask &= ~(1u << slot);
	if (seq.kind == SEQ_RPS)
		cm_put_rp(w, rec, total);
	else
		st = cm_put_cred(w, rec, total);
	if (st || seq.mask == 0)
		fido2_cred_forget();
	return st;
}

static uint8_t cm_begin(struct fido2_cbor_wr *w, struct rk_rec *rec,
		uint8_t kind, uint32_t mask)
{
	if (mask == 0)
		return CTAP2_ERR_NO_CREDENTIALS;
	seq.kind = kind;
	seq.mask = mask;
	seq.started = millis();
	return cm_next(w, rec, bits(mask));
}

/* The subCommandParams: an rpIDHash, a credential id, a user */
struct cm_params {
	struct fido2_slice rp_hash, id, user_id, name, display;
};

static uint8_t cm_read_params(const struct fido2_slice *raw,
		struct cm_params *p)
{
	struct fido2_cbor_rd r;
	uint32_t n;

	fido2_cbor_rd_init(&r, raw->p, raw->len);
	if (!fido2_cbor_map(&r, &n))
		return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	while (n--) {
		uint32_t key;
		uint8_t st = CTAP2_OK;
		bool ok = true, pk;

		if (!fido2_cbor_uint(&r, &key))
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
		switch (key) {
		case 0x01:
			ok = fido2_cbor_bytes(&r, &p->rp_hash.p, &p->rp_hash.len);
			break;
		case 0x02:
			st = read_desc(&r, &p->id, &pk);
			break;
		case 0x03:
			st = read_user(&r, &p->user_id, &p->name, &p->display);
			break;
		default:
			ok = fido2_cbor_skip(&r);
			break;
		}
		if (st)
			return st;
		if (!ok)
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	}
	return CTAP2_OK;
}

uint8_t fido2_cred_mgmt(const uint8_t *req, size_t len,
		struct fido2_cbor_wr *w)
{
	struct fido2_top t;
	struct fido2_slice raw = { 0 }, param = { 0 };
	struct cm_params p;
	struct rk_rec rec;
	uint32_t key, sub = 0, proto = 0;
	bool has_sub = false, has_proto = false, ok;
	uint8_t sub_byte;
	int slot;
	uint8_t st = fido2_top_begin(&t, req, len);

	if (st)
		return st;
	while ((key = fido2_top_next(&t)) != 0) {
		switch (key) {
		case 0x01:
			ok = has_sub = fido2_cbor_uint(&t.rd, &sub);
			break;
		case 0x02:
			ok = fido2_raw_item(&t.rd, FIDO2_CBOR_MAP, &raw);
			break;
		case 0x03:
			ok = has_proto = fido2_cbor_uint(&t.rd, &proto);
			break;
		case 0x04:
			ok = fido2_cbor_bytes(&t.rd, &param.p, &param.len);
			break;
		default:
			ok = fido2_cbor_skip(&t.rd);
			break;
		}
		if (!ok)
			return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
	}
	if (t.bad)
		return CTAP2_ERR_INVALID_CBOR;
	if (!has_sub)
		return CTAP2_ERR_MISSING_PARAMETER;

	/* The two that continue a sequence need no authorisation */
	if (sub == CM_RPS_NEXT || sub == CM_CREDS_NEXT) {
		if (!seq_running(sub == CM_RPS_NEXT ? SEQ_RPS : SEQ_CREDS))
			return CTAP2_ERR_NOT_ALLOWED;
		return cm_next(w, &rec, 0);
	}
	fido2_cred_forget();
	if (sub < CM_METADATA || sub > CM_UPDATE_USER)
		return CTAP2_ERR_INVALID_SUBCOMMAND;

	memset(&p, 0, sizeof(p));
	if (sub == CM_METADATA || sub == CM_RPS_BEGIN) {
		raw.len = 0;
	} else {
		if (!raw.p)
			return CTAP2_ERR_MISSING_PARAMETER;
		st = cm_read_params(&raw, &p);
		if (st)
			return st;
	}
	if (!param.p)
		return CTAP2_ERR_PUAT_REQUIRED;
	st = fido2_proto_check(&param, has_proto, proto);
	if (st)
		return st;
	sub_byte = (uint8_t)sub;
	st = fido2_token_verify(proto, &param, &sub_byte, 1, raw.p, raw.len,
			FIDO2_PERM_CM, NULL);
	if (st)
		return st;

	switch (sub) {
	case CM_METADATA:
		if (!fido2_token_rp_ok(NULL))
			return CTAP2_ERR_PIN_AUTH_INVALID;
		fido2_cbor_put_map(w, 2);
		fido2_cbor_put_uint(w, 0x01);
		fido2_cbor_put_uint(w, fido2_cred_count());
		fido2_cbor_put_uint(w, 0x02);
		fido2_cbor_put_uint(w, FIDO2_RK_MAX - fido2_cred_count());
		return CTAP2_OK;
	case CM_RPS_BEGIN:
		if (!fido2_token_rp_ok(NULL))
			return CTAP2_ERR_PIN_AUTH_INVALID;
		return cm_begin(w, &rec, SEQ_RPS, cm_rp_slots(&rec));
	case CM_CREDS_BEGIN:
		if (!p.rp_hash.p)
			return CTAP2_ERR_MISSING_PARAMETER;
		if (p.rp_hash.len != 32)
			return CTAP1_ERR_INVALID_LENGTH;
		if (!fido2_token_rp_ok(p.rp_hash.p))
			return CTAP2_ERR_PIN_AUTH_INVALID;
		return cm_begin(w, &rec, SEQ_CREDS,
				rk_match(p.rp_hash.p, true, true, &rec));
	default:
		break;
	}

	/* deleteCredential and updateUserInformation */
	if (!p.id.p)
		return CTAP2_ERR_MISSING_PARAMETER;
	slot = rk_find(p.id.p, p.id.len, &rec);
	if (slot < 0)
		return CTAP2_ERR_NO_CREDENTIALS;
	if (!fido2_token_rp_ok(rec.rp_hash))
		return CTAP2_ERR_PIN_AUTH_INVALID;
	if (sub == CM_DELETE)
		return store_delete(FIDO2_ID_RK(slot)) == 0 ? CTAP2_OK :
				CTAP1_ERR_OTHER;

	if (!p.user_id.p)
		return CTAP2_ERR_MISSING_PARAMETER;
	if (p.user_id.len != rec.len[RK_USER_ID] ||
			memcmp(p.user_id.p, rk_text(&rec, RK_USER_ID),
			p.user_id.len) != 0)
		return CTAP1_ERR_INVALID_PARAMETER;
	/* The names are the last two texts: put them in anew */
	rk_append(&rec, RK_NAME, p.name.p,
			utf8_cut(p.name.p, p.name.len, RK_TEXT_MAX));
	rk_append(&rec, RK_DISPLAY, p.display.p,
			utf8_cut(p.display.p, p.display.len, RK_TEXT_MAX));
	if (store_write(FIDO2_ID_RK(slot), &rec, rk_size(&rec)) != 0)
		return CTAP2_ERR_KEY_STORE_FULL;
	return CTAP2_OK;
}
