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
 * The records live in the two flash areas described in
 * docs/ARCHITECTURE.md (96K in 4K blocks), through src/board/flash.h.
 * docs/core.md describes the format and what is guaranteed. In short:
 * - A write or delete that is interrupted by a power cut leaves the old
 *   or the new state, and so does garbage collection.
 * - What was replaced or deleted has been overwritten with zeros in flash
 *   by the time the call returns 0.
 * - A record does not cross a block, so a block holds one record of more
 *   than 2024 bytes; there can be STORE_MAX_RECORDS (256) records.
 * - The id 0xffff is reserved.
 * - Writing takes milliseconds, tens of milliseconds when a block has to
 *   be erased; interrupts are off for most of that time.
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

/*
 * Records of the core module. The others are defined where they are used:
 * 0x02 in core/drbg.h, 0x03 to 0x05 in core/fidokey.h.
 */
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

/*
 * Removes all records of all modules and erases every block. If power
 * fails on the way, store_init() finishes the job.
 */
void store_wipe(void);

#endif /* CORE_STORE_H */
