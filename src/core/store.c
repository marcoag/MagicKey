/*
 * Store on flash. See docs/core.md for the format and the guarantees.
 *
 * The two flash areas are used as one pool of 4K blocks. A block starts
 * with a header (magic, erase count, checksum) and is filled from the front
 * with records:
 *
 *   id (2) | length (2) | generation (1) | 0xff | header checksum (2)
 *   data checksum (4)
 *   state (4)
 *   data, padded to a multiple of 4
 *
 * A record never crosses a block. Its state word only ever loses bits:
 *
 *   0xffffffff  being written
 *   0xffff5aa5  valid
 *   0x00005aa5  being removed: the data is about to be overwritten
 *   0x00000000  removed, data overwritten with zeros
 *
 * Any other value is a torn write and is treated as "being removed".
 *
 * Replacing writes the new record, makes it valid, then removes the old
 * one. If power fails in between, both are valid and the generation tells
 * which is newer. Garbage collection copies the valid records of a block
 * elsewhere (with the next generation) and erases the block. One empty
 * block is always kept free for that. While it takes the copies it is
 * marked in its header; a block found with that mark at start is erased,
 * the originals being still in place.
 *
 * In RAM there is an index (id and place of every record) and three
 * numbers per block.
 */
#include <stdbool.h>
#include <string.h>

#include "board/flash.h"
#include "core/store.h"

#ifndef STORE_MAX_RECORDS
#define STORE_MAX_RECORDS 256
#endif

/* Erase count difference that makes the store move data that never changes */
#ifndef STORE_WEAR_SPREAD
#define STORE_WEAR_SPREAD 32
#endif

#define BLK_SIZE FLASH_BLOCK_SIZE
#define BLK_DATA (FLASH_AREA_DATA_SIZE / BLK_SIZE)
#define BLK_COUNT (BLK_DATA + FLASH_AREA_CODE_SIZE / BLK_SIZE)

#define BLK_MAGIC 0x31534742u /* "BGS1" */
#define BLK_HDR 16
#define BLK_MARK 12 /* offset of the mark word */

/* Mark word: MARK_NONE or MARK_DONE on an ordinary block */
#define MARK_NONE 0xffffffffu
#define MARK_TARGET 0x0000ffffu /* takes the copies of a collection */
#define MARK_DONE 0x00000000u
#define REC_HDR 16
#define REC_STATE 12 /* offset of the state word */

#define ST_NEW 0xffffffffu
#define ST_VALID 0xffff5aa5u
#define ST_DYING 0x00005aa5u
#define ST_DEAD 0x00000000u

/* Written first by store_wipe(), so that an interrupted wipe is finished */
#define ID_WIPE 0xffff

#define PAD4(n) (((n) + 3u) & ~3u)
#define REC_SIZE(len) (REC_HDR + PAD4(len))

#define LOC(b, off) ((uint16_t)(((b) << 10) | ((off) >> 2)))
#define LOC_BLK(loc) ((int)((loc) >> 10))
#define LOC_OFF(loc) ((uint32_t)((loc) & 0x3ff) << 2)

#define CHUNK 256

struct blk {
	uint32_t erases;
	uint16_t used; /* offset of the free space */
	uint16_t dead; /* bytes that erasing the block would win */
	bool ok;
};

struct rec {
	uint16_t id;
	uint16_t len;
	uint8_t gen;
	uint32_t dcrc;
	uint32_t state;
};

static struct blk blks[BLK_COUNT];
static uint16_t idx_id[STORE_MAX_RECORDS];
static uint16_t idx_loc[STORE_MAX_RECORDS];
static uint16_t idx_count;
static uint8_t chunk[CHUNK] __attribute__((aligned(4)));

/* Low level */

static uint32_t get32(const uint8_t *p)
{
	return p[0] | (p[1] << 8) | ((uint32_t)p[2] << 16) |
		((uint32_t)p[3] << 24);
}

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = v & 0xff;
	p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff;
	p[3] = (v >> 24) & 0xff;
}

static uint32_t crc32_update(uint32_t crc, const void *data, size_t len)
{
	static const uint32_t table[16] = {
		0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac,
		0x76dc4190, 0x6b6b51f4, 0x4db26158, 0x5005713c,
		0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
		0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c,
	};
	const uint8_t *p = data;

	while (len--) {
		crc ^= *p++;
		crc = table[crc & 15] ^ (crc >> 4);
		crc = table[crc & 15] ^ (crc >> 4);
	}
	return crc;
}

static uint32_t crc32(const void *data, size_t len)
{
	return ~crc32_update(~0u, data, len);
}

static flash_area_t area_of(int b)
{
	return b < BLK_DATA ? FLASH_AREA_DATA : FLASH_AREA_CODE;
}

static uint32_t base_of(int b)
{
	return (uint32_t)(b < BLK_DATA ? b : b - BLK_DATA) * BLK_SIZE;
}

static int rd(int b, uint32_t off, void *buf, size_t len)
{
	return flash_read(area_of(b), base_of(b) + off, buf, len);
}

static int wr(int b, uint32_t off, const void *buf, size_t len)
{
	return flash_write(area_of(b), base_of(b) + off, buf, len);
}

static int wr32(int b, uint32_t off, uint32_t v)
{
	uint8_t w[4] __attribute__((aligned(4)));

	put32(w, v);
	return wr(b, off, w, 4);
}

/* Is the block erased from off to its end? */
static bool is_blank(int b, uint32_t off)
{
	while (off < BLK_SIZE) {
		size_t n = BLK_SIZE - off < CHUNK ? BLK_SIZE - off : CHUNK;

		if (rd(b, off, chunk, n))
			return false;
		for (size_t i = 0; i < n; i++)
			if (chunk[i] != 0xff)
				return false;
		off += n;
	}
	return true;
}

/* Index */

static int idx_find(uint16_t id)
{
	for (int i = 0; i < idx_count; i++)
		if (idx_id[i] == id)
			return i;
	return -1;
}

static void idx_del(int i)
{
	idx_count--;
	idx_id[i] = idx_id[idx_count];
	idx_loc[i] = idx_loc[idx_count];
}

/* Blocks */

static int write_blk_hdr(int b)
{
	uint8_t hdr[BLK_HDR] __attribute__((aligned(4)));

	put32(hdr, BLK_MAGIC);
	put32(hdr + 4, blks[b].erases);
	put32(hdr + 8, crc32(hdr, 8));
	put32(hdr + BLK_MARK, MARK_NONE);
	blks[b].used = BLK_HDR;
	blks[b].dead = 0;
	blks[b].ok = wr(b, 0, hdr, BLK_HDR) == 0;
	return blks[b].ok ? 0 : -1;
}

/* Returns 1 for a block of the store, 0 for one to be erased. */
static int read_blk_hdr(int b, bool *counted)
{
	uint8_t hdr[BLK_HDR];
	uint32_t mark;

	*counted = false;
	if (rd(b, 0, hdr, BLK_HDR))
		return 0;
	if (get32(hdr) != BLK_MAGIC || get32(hdr + 8) != crc32(hdr, 8))
		return 0;
	blks[b].erases = get32(hdr + 4);
	*counted = true;
	mark = get32(hdr + BLK_MARK);
	return mark == MARK_NONE || mark == MARK_DONE;
}

/*
 * Erases the block and makes it an empty block of the store. The header is
 * destroyed first: a block whose erase was interrupted is then never taken
 * for a block with records.
 */
static int format_blk(int b)
{
	blks[b].ok = false;
	blks[b].used = BLK_SIZE;
	blks[b].dead = 0;
	(void)wr32(b, 0, 0);
	if (flash_erase(area_of(b), base_of(b), BLK_SIZE))
		return -1;
	if (blks[b].erases != UINT32_MAX)
		blks[b].erases++;
	return write_blk_hdr(b);
}

static bool is_empty(int b)
{
	return blks[b].ok && blks[b].used == BLK_HDR;
}

static int empty_count(void)
{
	int n = 0;

	for (int b = 0; b < BLK_COUNT; b++)
		n += is_empty(b);
	return n;
}

/* The empty block that was erased least often, or -1. */
static int pick_empty(void)
{
	int best = -1;

	for (int b = 0; b < BLK_COUNT; b++)
		if (is_empty(b) && (best < 0 ||
				blks[b].erases < blks[best].erases))
			best = b;
	return best;
}

/*
 * A block with size bytes free, or -1. Blocks in use are filled up before
 * an empty one is taken, and the last empty one only if reserve is set.
 */
static int alloc(size_t size, int exclude, bool reserve)
{
	int best = -1;

	for (int b = 0; b < BLK_COUNT; b++) {
		if (!blks[b].ok || b == exclude || is_empty(b))
			continue;
		if (blks[b].used + size > BLK_SIZE)
			continue;
		if (best < 0 || blks[b].used > blks[best].used)
			best = b;
	}
	if (best >= 0)
		return best;
	if (empty_count() >= (reserve ? 1 : 2))
		return pick_empty();
	return -1;
}

/* Records */

static void make_rec_hdr(uint8_t hdr[12], const struct rec *r)
{
	hdr[0] = r->id & 0xff;
	hdr[1] = r->id >> 8;
	hdr[2] = r->len & 0xff;
	hdr[3] = r->len >> 8;
	hdr[4] = r->gen;
	hdr[5] = 0xff;
	uint32_t crc = crc32(hdr, 6);
	hdr[6] = crc & 0xff;
	hdr[7] = (crc >> 8) & 0xff;
	put32(hdr + 8, r->dcrc);
}

/*
 * Reads the record header at off. Returns 1 for a record, 0 for free
 * space, -1 for anything else.
 */
static int read_rec(int b, uint32_t off, struct rec *r)
{
	uint8_t hdr[REC_HDR];
	uint32_t crc;
	bool blank = true;

	if (off + REC_HDR > BLK_SIZE || rd(b, off, hdr, REC_HDR))
		return -1;
	for (int i = 0; i < REC_HDR; i++)
		if (hdr[i] != 0xff)
			blank = false;
	if (blank)
		return 0;
	crc = crc32(hdr, 6);
	if (hdr[6] != (crc & 0xff) || hdr[7] != ((crc >> 8) & 0xff))
		return -1;
	r->id = (uint16_t)(hdr[0] | (hdr[1] << 8));
	r->len = (uint16_t)(hdr[2] | (hdr[3] << 8));
	r->gen = hdr[4];
	r->dcrc = get32(hdr + 8);
	r->state = get32(hdr + REC_STATE);
	if (r->len > STORE_MAX_RECORD || off + REC_SIZE(r->len) > BLK_SIZE)
		return -1;
	return 1;
}

/*
 * Removes the record at off: marks it, overwrites the data with zeros,
 * marks it again. Can be repeated after an interruption.
 */
static int kill_rec(int b, uint32_t off, uint16_t len)
{
	uint32_t size = PAD4(len);

	if (wr32(b, off + REC_STATE, ST_DYING))
		return -1;
	memset(chunk, 0, CHUNK);
	for (uint32_t done = 0; done < size; done += CHUNK) {
		uint32_t n = size - done < CHUNK ? size - done : CHUNK;

		if (wr(b, off + REC_HDR + done, chunk, n))
			return -1;
	}
	return wr32(b, off + REC_STATE, ST_DEAD);
}

/*
 * Appends a valid record to block b. The data comes from buf, or from the
 * record at src_off in block src when buf is NULL. Returns the offset of
 * the new record, or -1; then the rest of the block is given up.
 */
static int put_rec(int b, const struct rec *r, const uint8_t *buf, int src,
		uint32_t src_off)
{
	uint8_t hdr[12] __attribute__((aligned(4)));
	uint32_t off = blks[b].used;
	int err;

	make_rec_hdr(hdr, r);
	err = wr(b, off, hdr, sizeof(hdr));
	for (uint32_t done = 0; !err && done < r->len; done += CHUNK) {
		uint32_t n = r->len - done < CHUNK ? r->len - done : CHUNK;

		memset(chunk, 0xff, PAD4(n));
		if (buf)
			memcpy(chunk, buf + done, n);
		else
			err = rd(src, src_off + REC_HDR + done, chunk, n);
		if (!err)
			err = wr(b, off + REC_HDR + done, chunk, PAD4(n));
	}
	if (!err)
		err = wr32(b, off + REC_STATE, ST_VALID);
	if (err) {
		(void)kill_rec(b, off, r->len);
		blks[b].dead += BLK_SIZE - off;
		blks[b].used = BLK_SIZE;
		memset(chunk, 0, CHUNK);
		return -1;
	}
	memset(chunk, 0, CHUNK);
	blks[b].used = (uint16_t)(off + REC_SIZE(r->len));
	return (int)off;
}

/* Removes the valid records of block b that the index does not point to. */
static void sweep(int b)
{
	uint32_t off = BLK_HDR;
	struct rec r;

	while (read_rec(b, off, &r) == 1) {
		if (r.state == ST_VALID) {
			int i = idx_find(r.id);

			if (i < 0 || idx_loc[i] != LOC(b, off))
				(void)kill_rec(b, off, r.len);
		}
		off += REC_SIZE(r.len);
	}
}

/*
 * Garbage collection: moves the valid records of block v to other blocks
 * and erases it. Returns 0 or a store error. Whatever happens, every
 * record stays reachable, now and after a restart.
 */
static int gc(int v)
{
	uint32_t off = BLK_HDR;
	struct rec r;
	int target = -1;
	int err = 0;

	while (!err && read_rec(v, off, &r) == 1) {
		int i = r.state == ST_VALID ? idx_find(r.id) : -1;

		if (i >= 0 && idx_loc[i] == LOC(v, off)) {
			int b = alloc(REC_SIZE(r.len), v, true);
			int new_off;

			if (b < 0) {
				err = STORE_ERR_FULL;
				break;
			}
			if (is_empty(b)) {
				/* The reserve: taken back if this is interrupted */
				if (target >= 0) {
					/* Cannot happen: one block holds all */
					err = STORE_ERR_FULL;
					break;
				}
				if (wr32(b, BLK_MARK, MARK_TARGET)) {
					blks[b].ok = false;
					err = STORE_ERR_IO;
					break;
				}
				target = b;
			}
			r.gen++;
			new_off = put_rec(b, &r, NULL, v, off);
			if (new_off < 0) {
				err = STORE_ERR_IO;
				break;
			}
			idx_loc[i] = LOC(b, new_off);
			blks[v].dead += REC_SIZE(r.len);
		}
		off += REC_SIZE(r.len);
	}

	if (target >= 0 && wr32(target, BLK_MARK, MARK_DONE)) {
		/*
		 * The copies in the target will be gone after a restart:
		 * go back to the originals.
		 */
		err = STORE_ERR_IO;
		blks[target].ok = false;
		off = BLK_HDR;
		while (read_rec(v, off, &r) == 1) {
			int i = r.state == ST_VALID ? idx_find(r.id) : -1;

			if (i >= 0 && LOC_BLK(idx_loc[i]) == target) {
				idx_loc[i] = LOC(v, off);
				blks[v].dead -= REC_SIZE(r.len);
			}
			off += REC_SIZE(r.len);
		}
	}
	if (!err && format_blk(v))
		err = STORE_ERR_IO;
	if (err)
		sweep(v);
	return err;
}

/*
 * Moves the data of the least erased block when the erase counts have
 * drifted apart, so that blocks with data that never changes take their
 * share of the wear.
 */
static void level_wear(void)
{
	uint32_t max = 0;
	int cold = -1;

	for (int b = 0; b < BLK_COUNT; b++) {
		if (!blks[b].ok)
			continue;
		if (blks[b].erases > max)
			max = blks[b].erases;
		if (!is_empty(b) && (cold < 0 ||
				blks[b].erases < blks[cold].erases))
			cold = b;
	}
	if (cold >= 0 && max - blks[cold].erases >= STORE_WEAR_SPREAD &&
			empty_count() >= 1)
		(void)gc(cold);
}

/* Collects garbage once. Returns 0 if a block was won. */
static int reclaim(void)
{
	uint32_t tried = 0;
	int err = STORE_ERR_FULL;

	for (;;) {
		int v = -1;

		for (int b = 0; b < BLK_COUNT; b++) {
			if (!blks[b].ok || !blks[b].dead || (tried & (1u << b)))
				continue;
			if (v < 0 || blks[b].dead > blks[v].dead)
				v = b;
		}
		if (v < 0)
			return err;
		tried |= 1u << v;
		err = gc(v);
		if (!err)
			return 0;
	}
}

/* A block with size bytes free, collecting garbage if needed. */
static int make_room(size_t size, bool *collected)
{
	for (int tries = 0; tries < 2 * BLK_COUNT; tries++) {
		int b = alloc(size, -1, false);
		int err;

		if (b >= 0)
			return b;
		err = reclaim();
		if (err)
			return err;
		*collected = true;
	}
	return STORE_ERR_FULL;
}

static void wipe(int marker)
{
	for (int b = 0; b < BLK_COUNT; b++)
		if (b != marker)
			(void)format_blk(b);
	if (marker >= 0)
		(void)format_blk(marker);
	idx_count = 0;
}

/* Init */

/*
 * A record in block b wins over an older copy. If b took the copies of a
 * collection, its mark was written shortly before power failed: write it
 * again, so that the block is not taken for unfinished at a later start.
 */
static void affirm_mark(int b)
{
	uint8_t mark[4];

	if (rd(b, BLK_MARK, mark, 4) == 0 && get32(mark) == MARK_DONE)
		(void)wr32(b, BLK_MARK, MARK_DONE);
}

static void found_valid(int b, uint32_t off, const struct rec *r)
{
	int i = idx_find(r->id);
	struct rec old;
	int ob;
	uint32_t ooff;

	if (i < 0) {
		if (idx_count < STORE_MAX_RECORDS) {
			idx_id[idx_count] = r->id;
			idx_loc[idx_count] = LOC(b, off);
			idx_count++;
		}
		return;
	}

	/* Two valid records: an interrupted replace or collection */
	ob = LOC_BLK(idx_loc[i]);
	ooff = LOC_OFF(idx_loc[i]);
	if (read_rec(ob, ooff, &old) != 1) {
		idx_loc[i] = LOC(b, off);
	} else if ((int8_t)(r->gen - old.gen) > 0) {
		affirm_mark(b);
		(void)kill_rec(ob, ooff, old.len);
		blks[ob].dead += REC_SIZE(old.len);
		idx_loc[i] = LOC(b, off);
	} else {
		affirm_mark(ob);
		(void)kill_rec(b, off, r->len);
		blks[b].dead += REC_SIZE(r->len);
	}
}

static void scan_blk(int b)
{
	uint32_t off = BLK_HDR;
	uint32_t last = 0;
	struct rec r;
	int kind;

	blks[b].ok = true;
	blks[b].dead = 0;
	while ((kind = read_rec(b, off, &r)) == 1) {
		uint32_t size = REC_SIZE(r.len);

		if (r.state == ST_VALID) {
			found_valid(b, off, &r);
			last = off;
		} else {
			if (r.state != ST_DEAD)
				(void)kill_rec(b, off, r.len);
			blks[b].dead += size;
			last = 0;
		}
		off += size;
	}
	if (off + REC_HDR > BLK_SIZE)
		off = BLK_SIZE;
	if (kind < 0 || !is_blank(b, off)) {
		/* Not usable from here on */
		blks[b].dead += BLK_SIZE - off;
		off = BLK_SIZE;
	}
	blks[b].used = (uint16_t)off;

	/*
	 * The last record may have been made valid just as power failed.
	 * Write the mark again so that it does not depend on weak bits.
	 */
	if (last && read_rec(b, last, &r) == 1 && r.state == ST_VALID)
		(void)wr32(b, last + REC_STATE, ST_VALID);
}

void store_init(void)
{
	uint32_t without = 0, uncounted = 0;
	uint64_t sum = 0;
	uint32_t avg, n = 0;
	int marker;

	idx_count = 0;
	memset(blks, 0, sizeof(blks));

	for (int b = 0; b < BLK_COUNT; b++) {
		bool counted;

		if (read_blk_hdr(b, &counted))
			scan_blk(b);
		else
			without |= 1u << b;
		if (counted) {
			sum += blks[b].erases;
			n++;
		} else {
			uncounted |= 1u << b;
		}
	}

	/*
	 * Blocks that are not part of the store: new, foreign, interrupted
	 * while being erased, or the target of an interrupted collection.
	 */
	avg = n ? (uint32_t)(sum / n) : 0;
	for (int b = 0; b < BLK_COUNT; b++) {
		if (!(without & (1u << b)))
			continue;
		if (uncounted & (1u << b))
			blks[b].erases = avg;
		if (is_blank(b, 0))
			(void)write_blk_hdr(b);
		else
			(void)format_blk(b);
	}

	marker = idx_find(ID_WIPE);
	if (marker >= 0) {
		wipe(LOC_BLK(idx_loc[marker]));
		return;
	}

	/* An interrupted collection can leave no empty block: finish it */
	for (int i = 0; i < BLK_COUNT && empty_count() == 0; i++)
		if (reclaim())
			break;
}

/* Interface */

int store_read(uint16_t id, void *buf, size_t max)
{
	int i = id == ID_WIPE ? -1 : idx_find(id);
	struct rec r;
	int b;
	uint32_t off;

	if (i < 0)
		return STORE_ERR_NOT_FOUND;
	b = LOC_BLK(idx_loc[i]);
	off = LOC_OFF(idx_loc[i]);
	if (read_rec(b, off, &r) != 1 || r.id != id)
		return STORE_ERR_IO;
	if (r.len > max)
		return STORE_ERR_SIZE;
	if (r.len == 0)
		return 0;
	if (rd(b, off + REC_HDR, buf, r.len))
		return STORE_ERR_IO;
	if (crc32(buf, r.len) != r.dcrc) {
		memset(buf, 0, r.len);
		return STORE_ERR_IO;
	}
	return r.len;
}

int store_write(uint16_t id, const void *buf, size_t len)
{
	struct rec r, old;
	bool collected = false;
	int i, b, off, err = 0;

	if (len > STORE_MAX_RECORD)
		return STORE_ERR_SIZE;
	if (id == ID_WIPE)
		return STORE_ERR_FULL;
	if (idx_find(id) < 0 && idx_count >= STORE_MAX_RECORDS)
		return STORE_ERR_FULL;

	b = make_room(REC_SIZE(len), &collected);
	if (b < 0)
		return b;

	/* Looked up only now: collecting garbage moves records */
	i = idx_find(id);
	r.id = id;
	r.len = (uint16_t)len;
	r.gen = 0;
	r.dcrc = crc32(buf, len);
	if (i >= 0) {
		if (read_rec(LOC_BLK(idx_loc[i]), LOC_OFF(idx_loc[i]),
				&old) != 1)
			return STORE_ERR_IO;
		r.gen = (uint8_t)(old.gen + 1);
	}

	off = put_rec(b, &r, buf, 0, 0);
	if (off < 0)
		return STORE_ERR_IO;

	if (i >= 0) {
		int ob = LOC_BLK(idx_loc[i]);

		if (kill_rec(ob, LOC_OFF(idx_loc[i]), old.len))
			err = STORE_ERR_IO;
		blks[ob].dead += REC_SIZE(old.len);
		idx_loc[i] = LOC(b, off);
	} else {
		idx_id[idx_count] = id;
		idx_loc[idx_count] = LOC(b, off);
		idx_count++;
	}
	if (collected)
		level_wear();
	return err;
}

int store_delete(uint16_t id)
{
	int i = id == ID_WIPE ? -1 : idx_find(id);
	struct rec r;
	int b;
	uint32_t off;

	if (i < 0)
		return STORE_ERR_NOT_FOUND;
	b = LOC_BLK(idx_loc[i]);
	off = LOC_OFF(idx_loc[i]);
	if (read_rec(b, off, &r) != 1)
		return STORE_ERR_IO;
	if (kill_rec(b, off, r.len)) {
		/* Gone unless not even the first mark was written */
		if (read_rec(b, off, &r) == 1 && r.state != ST_VALID) {
			blks[b].dead += REC_SIZE(r.len);
			idx_del(i);
		}
		return STORE_ERR_IO;
	}
	blks[b].dead += REC_SIZE(r.len);
	idx_del(i);
	return 0;
}

void store_wipe(void)
{
	struct rec r = { .id = ID_WIPE, .dcrc = crc32(NULL, 0) };
	int b = alloc(REC_SIZE(0), -1, true);

	if (b >= 0 && put_rec(b, &r, NULL, 0, 0) < 0)
		b = -1;
	wipe(b);
}
