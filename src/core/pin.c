/* PIN objects in the store: see pin.h. */
#include <string.h>

#include "bearssl.h"

#include "core/pin.h"
#include "core/rng.h"
#include "core/store.h"
#include "core/wipe.h"

#define PIN_VERSION 1
#define SALT_LEN 16
#define HASH_LEN 32

#define OFF_VERSION 0
#define OFF_TRIES 1
#define OFF_SALT 2
#define OFF_HASH (OFF_SALT + SALT_LEN)
#define OBJ_LEN (OFF_HASH + HASH_LEN)

static void pin_hash(const uint8_t *salt, const uint8_t *pin, size_t len,
		uint8_t hash[HASH_LEN])
{
	br_hmac_key_context kc;
	br_hmac_context hc;

	br_hmac_key_init(&kc, &br_sha256_vtable, salt, SALT_LEN);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, pin, len);
	br_hmac_out(&hc, hash);
	wipe(&kc, sizeof(kc));
	wipe(&hc, sizeof(hc));
}

static int load(const struct pin_cfg *cfg, uint8_t obj[OBJ_LEN])
{
	int len = store_read(cfg->id, obj, OBJ_LEN);

	if (len == STORE_ERR_NOT_FOUND)
		return PIN_ERR_NOT_SET;
	if (len != OBJ_LEN || obj[OFF_VERSION] != PIN_VERSION)
		return PIN_ERR_STORE;
	return PIN_OK;
}

static int save(const struct pin_cfg *cfg, const uint8_t obj[OBJ_LEN])
{
	return store_write(cfg->id, obj, OBJ_LEN) == 0 ? PIN_OK : PIN_ERR_STORE;
}

static int length_ok(const struct pin_cfg *cfg, size_t len)
{
	return len >= cfg->min_len && len <= cfg->max_len && len <= PIN_MAX_LEN;
}

int pin_set(const struct pin_cfg *cfg, const uint8_t *pin, size_t len)
{
	uint8_t obj[OBJ_LEN];
	int err;

	if (!length_ok(cfg, len))
		return PIN_ERR_LENGTH;
	obj[OFF_VERSION] = PIN_VERSION;
	obj[OFF_TRIES] = cfg->tries;
	rng_bytes(obj + OFF_SALT, SALT_LEN);
	pin_hash(obj + OFF_SALT, pin, len, obj + OFF_HASH);
	err = save(cfg, obj);
	wipe(obj, sizeof(obj));
	return err;
}

int pin_verify(const struct pin_cfg *cfg, const uint8_t *pin, size_t len)
{
	uint8_t obj[OBJ_LEN];
	uint8_t hash[HASH_LEN];
	int err = load(cfg, obj);

	if (err)
		goto out;
	if (obj[OFF_TRIES] == 0) {
		err = PIN_ERR_BLOCKED;
		goto out;
	}
	if (!length_ok(cfg, len)) {
		err = PIN_ERR_LENGTH;
		goto out;
	}

	/* The try is spent before anything is compared */
	obj[OFF_TRIES]--;
	err = save(cfg, obj);
	if (err)
		goto out;

	pin_hash(obj + OFF_SALT, pin, len, hash);
	if (!equal_ct(hash, obj + OFF_HASH, HASH_LEN)) {
		err = PIN_ERR_WRONG;
		goto out;
	}
	if (obj[OFF_TRIES] != cfg->tries) {
		obj[OFF_TRIES] = cfg->tries;
		/* If this fails the PIN was right all the same */
		(void)save(cfg, obj);
	}
out:
	wipe(obj, sizeof(obj));
	wipe(hash, sizeof(hash));
	return err;
}

int pin_change(const struct pin_cfg *cfg, const uint8_t *old_pin,
		size_t old_len, const uint8_t *new_pin, size_t new_len)
{
	int err;

	if (!length_ok(cfg, new_len))
		return PIN_ERR_LENGTH;
	err = pin_verify(cfg, old_pin, old_len);
	return err ? err : pin_set(cfg, new_pin, new_len);
}

int pin_unblock(const struct pin_cfg *cfg, const struct pin_cfg *unblock_cfg,
		const uint8_t *unblock_pin, size_t unblock_len,
		const uint8_t *new_pin, size_t new_len)
{
	int err;

	if (!length_ok(cfg, new_len))
		return PIN_ERR_LENGTH;
	err = pin_verify(unblock_cfg, unblock_pin, unblock_len);
	return err ? err : pin_set(cfg, new_pin, new_len);
}

int pin_reset_tries(const struct pin_cfg *cfg)
{
	uint8_t obj[OBJ_LEN];
	int err = load(cfg, obj);

	if (!err && obj[OFF_TRIES] != cfg->tries) {
		obj[OFF_TRIES] = cfg->tries;
		err = save(cfg, obj);
	}
	wipe(obj, sizeof(obj));
	return err;
}

int pin_clear(const struct pin_cfg *cfg)
{
	int r = store_delete(cfg->id);

	return r == 0 || r == STORE_ERR_NOT_FOUND ? PIN_OK : PIN_ERR_STORE;
}

int pin_tries(const struct pin_cfg *cfg)
{
	uint8_t obj[OBJ_LEN] = { 0 };
	int err = load(cfg, obj);
	int tries = obj[OFF_TRIES];

	wipe(obj, sizeof(obj));
	return err ? err : tries;
}
