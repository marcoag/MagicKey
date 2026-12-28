/*
 * Store, RAM-only placeholder: records are lost at reset.
 *
 * The records are packed one after the other in an arena:
 *   id (2 bytes) | length (2 bytes) | data
 */
#include <string.h>

#include "core/store.h"

#ifndef STORE_RAM_SIZE
#define STORE_RAM_SIZE 4096
#endif

#define HDR 4

static uint8_t arena[STORE_RAM_SIZE];
static size_t used;

static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)(p[0] | (p[1] << 8));
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = v & 0xff;
	p[1] = v >> 8;
}

/* Returns the offset of record id, or -1. */
static int find(uint16_t id)
{
	size_t off = 0;

	while (off + HDR <= used) {
		if (get16(arena + off) == id)
			return (int)off;
		off += HDR + get16(arena + off + 2);
	}
	return -1;
}

static void remove_at(size_t off)
{
	size_t size = HDR + get16(arena + off + 2);

	memmove(arena + off, arena + off + size, used - off - size);
	used -= size;
	memset(arena + used, 0, size);
}

void store_init(void)
{
	used = 0;
	memset(arena, 0, sizeof(arena));
}

int store_read(uint16_t id, void *buf, size_t max)
{
	int off = find(id);
	size_t len;

	if (off < 0)
		return STORE_ERR_NOT_FOUND;
	len = get16(arena + off + 2);
	if (len > max)
		return STORE_ERR_SIZE;
	if (len)
		memcpy(buf, arena + off + HDR, len);
	return (int)len;
}

int store_write(uint16_t id, const void *buf, size_t len)
{
	int off = find(id);
	size_t old = 0;

	if (len > STORE_MAX_RECORD)
		return STORE_ERR_SIZE;
	if (off >= 0)
		old = HDR + get16(arena + off + 2);
	if (used - old + HDR + len > sizeof(arena))
		return STORE_ERR_FULL;
	if (off >= 0)
		remove_at((size_t)off);
	put16(arena + used, id);
	put16(arena + used + 2, (uint16_t)len);
	if (len)
		memcpy(arena + used + HDR, buf, len);
	used += HDR + len;
	return 0;
}

int store_delete(uint16_t id)
{
	int off = find(id);

	if (off < 0)
		return STORE_ERR_NOT_FOUND;
	remove_at((size_t)off);
	return 0;
}

void store_wipe(void)
{
	store_init();
}
