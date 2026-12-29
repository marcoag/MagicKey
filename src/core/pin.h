#ifndef CORE_PIN_H
#define CORE_PIN_H

#include <stddef.h>
#include <stdint.h>

/*
 * PINs for the features: OpenPGP, PIV and FIDO2 each keep theirs in
 * records of their own. A PIN object is one store record:
 *
 *   version (1) | tries left (1) | salt (16) | hash (32)
 *   hash = HMAC-SHA256(key = salt, PIN)
 *
 * The PIN itself is not stored. The hash keeps it from being read off a
 * flash dump at a glance, no more: PINs are short, and whoever has the
 * dump can try them all in no time.
 *
 * Verifying takes one try off the counter in the store before it compares,
 * and gives all tries back after a match. Cutting the power during a
 * check therefore costs a try and never wins one.
 *
 * What is being compared is up to the caller: the PIN as typed, or a
 * value derived from it (FIDO2 keeps the left half of its SHA-256).
 */

struct pin_cfg {
	uint16_t id; /* the store record */
	uint8_t min_len; /* shortest and longest PIN accepted by pin_set() */
	uint8_t max_len; /* at most PIN_MAX_LEN */
	uint8_t tries; /* wrong attempts until the PIN is blocked, 1 to 255 */
};

#define PIN_MAX_LEN 127

#define PIN_OK 0
#define PIN_ERR_WRONG (-1) /* wrong PIN; one try less */
#define PIN_ERR_BLOCKED (-2) /* no tries left */
#define PIN_ERR_NOT_SET (-3) /* there is no such PIN object */
#define PIN_ERR_LENGTH (-4) /* length outside the limits; no try used */
#define PIN_ERR_STORE (-5) /* the store failed; nothing was compared */

/* Sets the PIN, whatever it was, with all tries. PIN_OK or an error. */
int pin_set(const struct pin_cfg *cfg, const uint8_t *pin, size_t len);

/*
 * Compares. PIN_OK, or PIN_ERR_WRONG (and then pin_tries() tells how many
 * tries are left), PIN_ERR_BLOCKED, PIN_ERR_NOT_SET, PIN_ERR_LENGTH,
 * PIN_ERR_STORE.
 */
int pin_verify(const struct pin_cfg *cfg, const uint8_t *pin, size_t len);

/* pin_verify() with the old PIN, then pin_set() with the new one. */
int pin_change(const struct pin_cfg *cfg, const uint8_t *old_pin,
		size_t old_len, const uint8_t *new_pin, size_t new_len);

/*
 * Sets a new PIN with the help of another PIN object (a PUK, a resetting
 * code, an admin PIN): pin_verify() on unblock_cfg, then pin_set() on cfg.
 * A wrong unblocking PIN costs a try of the unblocking object.
 */
int pin_unblock(const struct pin_cfg *cfg, const struct pin_cfg *unblock_cfg,
		const uint8_t *unblock_pin, size_t unblock_len,
		const uint8_t *new_pin, size_t new_len);

/* Gives all tries back without changing the PIN. PIN_OK or an error. */
int pin_reset_tries(const struct pin_cfg *cfg);

/* Removes the PIN object. PIN_OK, also if there was none, or an error. */
int pin_clear(const struct pin_cfg *cfg);

/* Tries left (0: blocked), or PIN_ERR_NOT_SET, PIN_ERR_STORE. */
int pin_tries(const struct pin_cfg *cfg);

#endif /* CORE_PIN_H */
