/*
 * PIV data objects. An object is kept in up to PIV_OBJ_CHUNKS records of
 * PIV_OBJ_CHUNK bytes. A directory record holds the length of every
 * object and is what makes an object exist: it is cleared before the
 * records of an object change and set when they are complete, so a power
 * cut leaves an object absent, never mixed.
 */
#include <string.h>

#include "piv_internal.h"

#define DIR_SIZE (2 * PIV_OBJ_COUNT)

#define NEEDS_PIN 0x01

/* The objects 5FC1xx with a fixed place, by their last tag byte */
static const struct {
	uint8_t tag;
	uint8_t flags;
} fixed[PIV_OBJ_FIXED - 1] = {
	{ 0x02, 0 }, /* card holder unique identifier */
	{ 0x07, 0 }, /* card capability container */
	{ 0x05, 0 }, /* certificate for 9A */
	{ 0x0a, 0 }, /* certificate for 9C */
	{ 0x0b, 0 }, /* certificate for 9D */
	{ 0x01, 0 }, /* certificate for 9E */
	{ 0x0c, 0 }, /* key history */
	{ 0x09, NEEDS_PIN }, /* printed information */
	{ 0x06, 0 }, /* security object */
};
/* Index PIV_OBJ_FIXED - 1 is 5FFF00; the retired certificates follow */
#define OBJ_VENDOR (PIV_OBJ_FIXED - 1)
#define TAG_RETIRED 0x0d

/* The index of the object with this tag, or -1 */
int piv_obj_index(const uint8_t *tag, size_t len)
{
	if (len != 3 || tag[0] != 0x5f)
		return -1;
	if (tag[1] == 0xff && tag[2] == 0x00)
		return OBJ_VENDOR;
	if (tag[1] != 0xc1)
		return -1;
	for (int i = 0; i < PIV_OBJ_FIXED - 1; i++) {
		if (fixed[i].tag == tag[2])
			return i;
	}
	if (tag[2] >= TAG_RETIRED && tag[2] < TAG_RETIRED + PIV_RETIRED_SLOTS)
		return PIV_OBJ_FIXED + (tag[2] - TAG_RETIRED);
	return -1;
}

bool piv_obj_needs_pin(int idx)
{
	return idx < PIV_OBJ_FIXED - 1 && (fixed[idx].flags & NEEDS_PIN);
}

static uint16_t chunk_id(int idx, unsigned chunk)
{
	return PIV_ID(PIV_REC_OBJ + 4 * idx + chunk);
}

static unsigned chunks_of(size_t len)
{
	return (len + PIV_OBJ_CHUNK - 1) / PIV_OBJ_CHUNK;
}

static int dir_load(uint8_t dir[DIR_SIZE])
{
	int n;

	memset(dir, 0, DIR_SIZE);
	n = store_read(PIV_ID(PIV_REC_DIR), dir, DIR_SIZE);
	return n >= 0 || n == STORE_ERR_NOT_FOUND ? 0 : -1;
}

static int dir_save(const uint8_t dir[DIR_SIZE])
{
	return store_write(PIV_ID(PIV_REC_DIR), dir, DIR_SIZE);
}

static size_t dir_get(const uint8_t *dir, int idx)
{
	size_t len = dir[2 * idx] | ((size_t)dir[2 * idx + 1] << 8);

	return len <= PIV_OBJ_MAX ? len : 0;
}

static void dir_set(uint8_t *dir, int idx, size_t len)
{
	dir[2 * idx] = len & 0xff;
	dir[2 * idx + 1] = len >> 8;
}

static void delete_chunks(int idx, unsigned from)
{
	for (unsigned c = from; c < PIV_OBJ_CHUNKS; c++)
		(void)store_delete(chunk_id(idx, c));
}

/* Copies the content of the object to out and sets *len */
uint16_t piv_obj_read(int idx, uint8_t *out, uint16_t max, uint16_t *len)
{
	uint8_t dir[DIR_SIZE];
	size_t total, off = 0;

	if (dir_load(dir))
		return SW_MEMORY_FAILURE;
	total = dir_get(dir, idx);
	if (total == 0)
		return SW_FILE_NOT_FOUND;
	if (total > max)
		return SW_UNKNOWN;
	for (unsigned c = 0; off < total; c++) {
		size_t n = total - off;

		if (n > PIV_OBJ_CHUNK)
			n = PIV_OBJ_CHUNK;
		if (store_read(chunk_id(idx, c), out + off, n) != (int)n)
			return SW_MEMORY_FAILURE;
		off += n;
	}
	*len = total;
	return SW_OK;
}

/* Replaces the content of the object; a length of 0 removes it */
uint16_t piv_obj_write(int idx, const uint8_t *data, size_t len)
{
	uint8_t dir[DIR_SIZE];
	size_t old, sum = 0, off = 0;
	uint16_t sw = SW_OK;

	if (len > PIV_OBJ_MAX)
		return SW_WRONG_LENGTH;
	if (dir_load(dir))
		return SW_MEMORY_FAILURE;
	old = dir_get(dir, idx);
	for (int i = 0; i < PIV_OBJ_COUNT; i++) {
		if (i != idx)
			sum += dir_get(dir, i);
	}
	if (sum + len > PIV_OBJ_BUDGET)
		return SW_FILE_FULL;

	if (old) {
		dir_set(dir, idx, 0);
		if (dir_save(dir))
			return SW_MEMORY_FAILURE;
	}
	for (unsigned c = 0; off < len && sw == SW_OK; c++) {
		size_t n = len - off;
		int r;

		if (n > PIV_OBJ_CHUNK)
			n = PIV_OBJ_CHUNK;
		r = store_write(chunk_id(idx, c), data + off, n);
		if (r == STORE_ERR_FULL)
			sw = SW_FILE_FULL;
		else if (r)
			sw = SW_MEMORY_FAILURE;
		off += n;
	}
	if (sw != SW_OK) {
		delete_chunks(idx, 0);
		return sw;
	}
	delete_chunks(idx, chunks_of(len));
	if (len) {
		dir_set(dir, idx, len);
		if (dir_save(dir)) {
			delete_chunks(idx, 0);
			return SW_MEMORY_FAILURE;
		}
	}
	return SW_OK;
}

void piv_obj_delete_all(void)
{
	for (int i = 0; i < PIV_OBJ_COUNT; i++)
		delete_chunks(i, 0);
	(void)store_delete(PIV_ID(PIV_REC_DIR));
}

/* Removes records that an interrupted write has left behind */
void piv_obj_cleanup(void)
{
	uint8_t dir[DIR_SIZE];

	if (dir_load(dir))
		return;
	for (int i = 0; i < PIV_OBJ_COUNT; i++)
		delete_chunks(i, chunks_of(dir_get(dir, i)));
}
