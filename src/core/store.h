#ifndef CORE_STORE_H
#define CORE_STORE_H

#include <stddef.h>
#include <stdint.h>

/*
 * Persistent key-value records for secrets and settings.
 *
 * A record is identified by a 16-bit id. The high byte names the module
 * that owns the record, the low byte is chosen by that module. A module
 * only touches its own records.
 *
 * STATUS: this implementation keeps the records in RAM (STORE_RAM_SIZE
 * bytes) and loses them at reset. The flash-backed implementation will
 * replace store.c without changing this interface; it uses the regions
 * described in docs/ARCHITECTURE.md through src/board/flash.h.
 */

enum store_owner {
	STORE_OWNER_CORE = 0x00,
	STORE_OWNER_U2F = 0x01,
	STORE_OWNER_FIDO2 = 0x02,
	STORE_OWNER_OTP = 0x03,
	STORE_OWNER_OATH = 0x04,
	STORE_OWNER_OPENPGP = 0x05,
	STORE_OWNER_PIV = 0x06,
};

#define STORE_ID(owner, n) ((uint16_t)(((owner) << 8) | ((n) & 0xff)))
#define STORE_ID_OWNER(id) ((uint8_t)((id) >> 8))

/* Largest record. */
#define STORE_MAX_RECORD 2048

/* Records of the core module. */
#define STORE_ID_COUNTER STORE_ID(STORE_OWNER_CORE, 0x01)

/* Error codes, all negative. */
#define STORE_ERR_NOT_FOUND (-1) /* no record with this id */
#define STORE_ERR_SIZE (-2) /* record larger than the buffer or the limit */
#define STORE_ERR_FULL (-3) /* no space left */
#define STORE_ERR_IO (-4) /* the storage failed */

/* Called once at boot, before any other store function. */
void store_init(void);

/*
 * Reads record id into buf. Returns the length of the record (0 is a valid
 * length), or STORE_ERR_NOT_FOUND. If the record is longer than max,
 * nothing is copied and STORE_ERR_SIZE is returned. buf may be NULL when
 * max is 0, to test whether a record exists (0 or STORE_ERR_SIZE: yes).
 */
int store_read(uint16_t id, void *buf, size_t max);

/*
 * Creates or replaces record id. Returns 0, or STORE_ERR_SIZE if len is
 * larger than STORE_MAX_RECORD, STORE_ERR_FULL, STORE_ERR_IO. Replacing is
 * atomic: after a failure or a power loss the record has either the old
 * or the new content.
 */
int store_write(uint16_t id, const void *buf, size_t len);

/* Removes record id. Returns 0 or STORE_ERR_NOT_FOUND. */
int store_delete(uint16_t id);

/* Removes all records of all modules and overwrites their content. */
void store_wipe(void);

#endif /* CORE_STORE_H */
