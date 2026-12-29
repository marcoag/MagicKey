#ifndef APPS_PIV_INTERNAL_H
#define APPS_PIV_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "core/store.h"
#include "transport/ccid.h"

/*
 * PIV applet, shared between its source files. docs/piv.md describes the
 * commands, the records and the limits.
 */

/* Compile-time options */

/* Retired key management slots 82.. that exist, 0 to 20 */
#ifndef PIV_RETIRED_SLOTS
#define PIV_RETIRED_SLOTS 4
#endif

/* Touch policy of a key that was made without one: PIV_TOUCH_* below */
#ifndef PIV_TOUCH_DEFAULT
#define PIV_TOUCH_DEFAULT PIV_TOUCH_ALWAYS
#endif

/* 1: every private key operation asks, whatever policy the key has */
#ifndef PIV_TOUCH_ENFORCE
#define PIV_TOUCH_ENFORCE 0
#endif

/* How long the user has to answer */
#define PIV_TOUCH_TIMEOUT_MS 30000
/* How long an answer counts for a key with the policy "cached" */
#define PIV_TOUCH_CACHE_MS 15000

/* Sum of the lengths of all stored data objects */
#ifndef PIV_OBJ_BUDGET
#define PIV_OBJ_BUDGET 16384
#endif

/*
 * Largest data object. PUT DATA carries the tag list (5 bytes) and the
 * header of tag 53 (4 bytes) in front of it in one command data field.
 */
#define PIV_OBJ_MAX (CCID_DATA_MAX - 9)
/* An object is kept in records of this size; four of them fit a block */
#define PIV_OBJ_CHUNK 1000
#define PIV_OBJ_CHUNKS ((PIV_OBJ_MAX + PIV_OBJ_CHUNK - 1) / PIV_OBJ_CHUNK)

#if PIV_RETIRED_SLOTS < 0 || PIV_RETIRED_SLOTS > 20
#error "PIV_RETIRED_SLOTS must be 0 to 20"
#endif
#if PIV_OBJ_CHUNKS > 4
#error "an object has room for four chunk records"
#endif

/* Status words beyond those of transport/ccid.h */
#define SW_MEMORY_FAILURE 0x6581
#define SW_AUTH_BLOCKED 0x6983
#define SW_FUNC_NOT_SUPPORTED 0x6a81
#define SW_FILE_FULL 0x6a84
#define SW_REF_NOT_FOUND 0x6a88
#define SW_PIN_TRIES 0x63c0 /* low nibble: tries left */

/* Records, low byte of the id */
#define PIV_REC_CFG 0x00
#define PIV_REC_PIN 0x01
#define PIV_REC_PUK 0x02
#define PIV_REC_DIR 0x03
#define PIV_REC_KEY 0x10 /* + slot index, room for 24 */
#define PIV_REC_OBJ 0x40 /* + 4 * object index + chunk, room for 30 */

#define PIV_ID(n) STORE_ID(STORE_OWNER_PIV, (n))

/* Key references */
#define PIV_REF_PIN 0x80
#define PIV_REF_PUK 0x81
#define PIV_REF_MGM 0x9b

/* Algorithm identifiers */
#define PIV_ALG_3DES 0x03
#define PIV_ALG_RSA2048 0x07
#define PIV_ALG_AES128 0x08
#define PIV_ALG_AES192 0x0a
#define PIV_ALG_AES256 0x0c
#define PIV_ALG_P256 0x11

/* Policies of a key, as in the generate and import extensions */
#define PIV_PIN_DEFAULT 0
#define PIV_PIN_NEVER 1
#define PIV_PIN_ONCE 2
#define PIV_PIN_ALWAYS 3

#define PIV_TOUCH_UNSET 0
#define PIV_TOUCH_NEVER 1
#define PIV_TOUCH_ALWAYS 2
#define PIV_TOUCH_CACHED 3

#define PIV_ORIGIN_GENERATED 1
#define PIV_ORIGIN_IMPORTED 2

/* Key slots: 9A 9C 9D 9E, then the retired ones */
#define PIV_KEY_SLOTS (4 + PIV_RETIRED_SLOTS)
/* Data objects, see piv_obj.c */
#define PIV_OBJ_FIXED 10
#define PIV_OBJ_COUNT (PIV_OBJ_FIXED + PIV_RETIRED_SLOTS)
#define PIV_OBJ_CHUID 0
#define PIV_OBJ_CCC 1

/* The configuration record. Bytes only, so the struct is the record. */
#define PIV_CFG_VERSION 1
#define PIV_FLAG_PIN_DEFAULT 0x01
#define PIV_FLAG_PUK_DEFAULT 0x02
#define PIV_FLAG_MGM_DEFAULT 0x04

struct piv_cfg {
	uint8_t version;
	uint8_t flags;
	uint8_t pin_tries; /* wrong attempts until blocked */
	uint8_t puk_tries;
	uint8_t mgm_alg;
	uint8_t mgm_touch; /* 1: authenticating with it asks the user */
	uint8_t mgm_key[32];
	uint8_t serial[4];
};

/* What is true since the applet was selected */
struct piv_session {
	uint8_t pin_ok; /* the PIN has been verified */
	uint8_t pin_fresh; /* ... by the command being handled */
	uint8_t pin_now; /* ... by the command just before this one */
	uint8_t mgm_ok; /* the management key has been proven */
	uint8_t chal_kind; /* challenge handed out by the previous command */
	uint8_t touch_valid; /* touch_slot and touch_ms are set */
	uint8_t touch_slot;
	uint8_t chal[16];
	uint32_t touch_ms;
	uint32_t wtx_ms; /* when the host last got a reason to wait */
};

extern struct piv_session piv_session;

/* The parts of a dynamic authentication template (tag 7C) */
enum {
	PIV_GA_WITNESS, /* 80 */
	PIV_GA_CHALLENGE, /* 81 */
	PIV_GA_RESPONSE, /* 82 */
	PIV_GA_EXP, /* 85 */
	PIV_GA_TAGS,
};

struct piv_ga {
	const uint8_t *val[PIV_GA_TAGS];
	uint16_t len[PIV_GA_TAGS];
	uint8_t has; /* bit n: part n is present */
};

/* piv_tlv.c */
int piv_tlv_next(const uint8_t *buf, size_t len, size_t *pos, uint8_t *tag,
		const uint8_t **val, size_t *vlen);
size_t piv_tlv_head(uint8_t *out, uint8_t tag, size_t len);

/* piv.c */
bool piv_touch(const char *verb, uint8_t slot, uint8_t policy);
void piv_keepalive(void);
void piv_keepalive_before(uint32_t fresh_ms);
void piv_wipe_stack(void);

/* piv_obj.c */
int piv_obj_index(const uint8_t *tag, size_t len);
bool piv_obj_needs_pin(int idx);
uint16_t piv_obj_read(int idx, uint8_t *out, uint16_t max, uint16_t *len);
uint16_t piv_obj_write(int idx, const uint8_t *data, size_t len);
void piv_obj_delete_all(void);
void piv_obj_cleanup(void);

/* piv_key.c */
int piv_key_index(uint8_t ref);
uint16_t piv_key_generate(int idx, uint8_t alg, uint8_t pin_policy,
		uint8_t touch_policy, uint8_t *resp, uint16_t *resp_len);
uint16_t piv_key_import(int idx, uint8_t alg, const uint8_t *data, size_t len);
uint16_t piv_key_auth(int idx, uint8_t ref, uint8_t alg,
		const struct piv_ga *ga, uint8_t *resp, uint16_t *resp_len);
uint16_t piv_key_metadata(int idx, uint8_t ref, uint8_t *resp,
		uint16_t *resp_len);
void piv_key_delete_all(void);

#endif /* APPS_PIV_INTERNAL_H */
