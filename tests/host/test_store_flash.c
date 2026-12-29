/* The store on flash: persistence, garbage collection, wear, power cuts. */
#include <stdlib.h>

#include "core/store.h"
#include "test.h"

#define BLOCKS ((FLASH_AREA_DATA_SIZE + FLASH_AREA_CODE_SIZE) / FLASH_BLOCK_SIZE)

#define ID(n) STORE_ID(STORE_OWNER_OATH, n)
#define ID_HOT STORE_ID(STORE_OWNER_U2F, 1)
#define ID_NEW STORE_ID(STORE_OWNER_U2F, 2)

static uint8_t buf[STORE_MAX_RECORD], back[STORE_MAX_RECORD];

/* Content of record n in version v: every byte depends on both. */
static void fill(uint8_t *p, size_t len, unsigned n, unsigned v)
{
	uint32_t x = 0x9e3779b9u * (n + 1) + 0x85ebca6bu * (v + 1);

	for (size_t i = 0; i < len; i++) {
		x = x * 1664525u + 1013904223u;
		p[i] = (uint8_t)(x >> 24);
	}
}

static size_t len_of(unsigned n)
{
	return 5 + (n * 37) % 300;
}

static int put(unsigned n, unsigned v)
{
	fill(buf, len_of(n), n, v);
	return store_write(ID(n), buf, len_of(n));
}

/* Which version of record n is stored: v, or -1 none, -2 damaged. */
static int version(unsigned n, unsigned vmax)
{
	int len = store_read(ID(n), back, sizeof(back));

	if (len == STORE_ERR_NOT_FOUND)
		return -1;
	if (len != (int)len_of(n))
		return -2;
	for (unsigned v = 0; v <= vmax; v++) {
		fill(buf, len_of(n), n, v);
		if (memcmp(buf, back, len_of(n)) == 0)
			return (int)v;
	}
	return -2;
}

static uint32_t erases(int block)
{
	return block < FLASH_AREA_DATA_SIZE / FLASH_BLOCK_SIZE ?
		mock_flash_erase_count(FLASH_AREA_DATA, block) :
		mock_flash_erase_count(FLASH_AREA_CODE,
			block - FLASH_AREA_DATA_SIZE / FLASH_BLOCK_SIZE);
}

TEST(survives_reset)
{
	for (unsigned n = 0; n < 40; n++)
		CHECK_EQ(put(n, 0), 0);
	for (unsigned n = 0; n < 40; n += 3)
		CHECK_EQ(put(n, 1), 0);
	CHECK_EQ(store_delete(ID(7)), 0);
	CHECK_EQ(store_write(ID_HOT, NULL, 0), 0);

	store_init();
	for (unsigned n = 0; n < 40; n++)
		CHECK_EQ(version(n, 1), n == 7 ? -1 : n % 3 == 0 ? 1 : 0);
	CHECK_EQ(store_read(ID_HOT, back, sizeof(back)), 0);
	CHECK_EQ(store_read(ID_NEW, back, sizeof(back)), STORE_ERR_NOT_FOUND);
}

TEST(first_boot_erases_foreign_data)
{
	/* The data flash holds what the previous firmware left there */
	memset(mock_flash_raw(FLASH_AREA_DATA), 0x42, FLASH_AREA_DATA_SIZE);
	memset(mock_flash_raw(FLASH_AREA_CODE) + 5000, 0, 100);
	store_init();
	CHECK(!mock_flash_contains("\x42\x42\x42\x42", 4));
	CHECK_EQ(put(1, 0), 0);
	store_init();
	CHECK_EQ(version(1, 0), 0);
}

TEST(rewriting_collects_garbage_and_keeps_everything)
{
	for (unsigned n = 0; n < 60; n++)
		CHECK_EQ(put(n, 0), 0);
	for (unsigned round = 1; round <= 40; round++) {
		for (unsigned n = 0; n < 60; n += 2)
			CHECK_EQ(put(n, round), 0);
		if (round % 10 == 0)
			store_init();
	}
	for (unsigned n = 0; n < 60; n++)
		CHECK_EQ(version(n, 40), n % 2 ? 0 : 40);
	CHECK(erases(0) + erases(8) + erases(23) > 0);
}

TEST(wear_is_spread)
{
	uint32_t min = UINT32_MAX, max = 0, total = 0;
	uint8_t v[4];

	/* A lot of data that never changes, and one record that does */
	for (unsigned n = 0; n < 200; n++)
		CHECK_EQ(put(n, 0), 0);
	for (uint32_t i = 0; i < 200000; i++) {
		memcpy(v, &i, 4);
		if (store_write(ID_HOT, v, 4) != 0) {
			CHECK(0);
			break;
		}
	}
	for (int b = 0; b < BLOCKS; b++) {
		uint32_t e = erases(b);

		min = e < min ? e : min;
		max = e > max ? e : max;
		total += e;
	}
	printf("     erases per block after 200000 writes: %u to %u, sum %u\n",
		min, max, total);
	CHECK(min > 0);
	CHECK(max - min <= 80);
	for (unsigned n = 0; n < 200; n++)
		CHECK_EQ(version(n, 0), 0);
	store_init();
	for (unsigned n = 0; n < 200; n++)
		CHECK_EQ(version(n, 0), 0);
	CHECK_EQ(store_read(ID_HOT, v, 4), 4);
}

TEST(full_then_delete_then_room)
{
	int n = 0, m;

	memset(buf, 0x33, 500);
	while (n < 250 && store_write(ID(n), buf, 500) == 0)
		n++;
	CHECK(n > 150 && n < 250);
	CHECK_EQ(store_write(ID_NEW, buf, 500), STORE_ERR_FULL);
	/* Small records still fit into what is left of the blocks */
	CHECK_EQ(store_write(ID_HOT, buf, 4), 0);
	for (int i = 0; i < n; i += 2)
		CHECK_EQ(store_delete(ID(i)), 0);
	m = 0;
	for (int i = 0; i < n; i += 2)
		if (store_write(ID(i), buf, 500) == 0)
			m++;
	CHECK(m >= n / 2 - 8);
	store_init();
	CHECK_EQ(store_read(ID(1), back, sizeof(back)), 500);
	CHECK_EQ(store_read(ID_HOT, back, sizeof(back)), 4);
}

TEST(record_limit)
{
	int n = 0;

	while (n < 400 && store_write(STORE_ID(n >> 8, n), NULL, 0) == 0)
		n++;
	CHECK_EQ(n, 256);
	CHECK_EQ(store_write(STORE_ID(5, 5), "x", 1), STORE_ERR_FULL);
	CHECK_EQ(store_write(STORE_ID(0, 5), "x", 1), 0);
	CHECK_EQ(store_delete(STORE_ID(0, 6)), 0);
	CHECK_EQ(store_write(STORE_ID(5, 5), "x", 1), 0);
}

TEST(reserved_id)
{
	CHECK_EQ(store_write(0xffff, "x", 1), STORE_ERR_FULL);
	CHECK_EQ(store_read(0xffff, back, 4), STORE_ERR_NOT_FOUND);
	CHECK_EQ(store_delete(0xffff), STORE_ERR_NOT_FOUND);
}

TEST(old_content_is_overwritten)
{
	static const char secret1[] = "correct horse battery staple";
	static const char secret2[] = "another secret of some length";
	static const char secret3[] = "third";

	CHECK_EQ(store_write(ID_HOT, secret1, sizeof(secret1)), 0);
	CHECK(mock_flash_contains(secret1, sizeof(secret1)));
	CHECK_EQ(store_write(ID_HOT, secret2, sizeof(secret2)), 0);
	CHECK(!mock_flash_contains(secret1, 8));
	CHECK(mock_flash_contains(secret2, sizeof(secret2)));
	CHECK_EQ(store_delete(ID_HOT), 0);
	CHECK(!mock_flash_contains(secret2, 8));

	CHECK_EQ(store_write(ID_HOT, secret3, sizeof(secret3)), 0);
	CHECK_EQ(put(1, 0), 0);
	store_wipe();
	CHECK(!mock_flash_contains(secret3, sizeof(secret3)));
	fill(buf, len_of(1), 1, 0);
	CHECK(!mock_flash_contains(buf, 5));
	CHECK_EQ(store_read(ID(1), back, sizeof(back)), STORE_ERR_NOT_FOUND);
	store_init();
	CHECK_EQ(store_read(ID_HOT, back, sizeof(back)), STORE_ERR_NOT_FOUND);
}

TEST(moved_records_leave_nothing_behind)
{
	/* After garbage collection there is exactly one copy of each record */
	for (unsigned n = 0; n < 100; n++)
		CHECK_EQ(put(n, 0), 0);
	for (unsigned round = 1; round <= 30; round++)
		for (unsigned n = 0; n < 100; n += 2)
			CHECK_EQ(put(n, round), 0);
	for (unsigned n = 0; n < 100; n++) {
		int count = 0;
		size_t len = len_of(n);

		fill(buf, len, n, n % 2 ? 0 : 30);
		for (int area = 0; area < FLASH_AREA_COUNT; area++) {
			const uint8_t *mem = mock_flash_raw(area);

			for (size_t i = 0; i + len <= flash_area_size(area); i += 4)
				count += memcmp(mem + i, buf, len) == 0;
		}
		CHECK_EQ(count, 1);
		for (unsigned v = 0; v < 30; v++) {
			if (n % 2 && v == 0)
				continue;
			fill(buf, len, n, v);
			CHECK(!mock_flash_contains(buf, len));
		}
	}
}

TEST(io_errors_keep_the_old_content)
{
	CHECK_EQ(put(1, 0), 0);
	for (int fail = 1; fail <= 6; fail++) {
		int r;

		mock_flash_fail_next(fail);
		r = put(1, 1);
		mock_flash_fail_next(0);
		CHECK(r == STORE_ERR_IO || r == 0);
		CHECK(version(1, 1) == 0 || version(1, 1) == 1);
		store_init();
		CHECK(version(1, 1) == 0 || version(1, 1) == 1);
		CHECK_EQ(put(1, 0), 0);
	}
}

TEST(damaged_record_is_reported)
{
	static const char text[] = "some content to damage";
	uint8_t *mem;

	CHECK_EQ(store_write(ID_HOT, text, sizeof(text)), 0);
	for (int area = 0; area < FLASH_AREA_COUNT; area++) {
		mem = mock_flash_raw(area);
		for (size_t i = 0; i + sizeof(text) <= flash_area_size(area); i++)
			if (memcmp(mem + i, text, sizeof(text)) == 0)
				mem[i + 3] ^= 0x10;
	}
	CHECK_EQ(store_read(ID_HOT, back, sizeof(back)), STORE_ERR_IO);
	store_init();
	CHECK_EQ(store_read(ID_HOT, back, sizeof(back)), STORE_ERR_IO);
	CHECK_EQ(store_write(ID_HOT, text, sizeof(text)), 0);
	CHECK_EQ(store_read(ID_HOT, back, sizeof(back)), (int)sizeof(text));
}

/*
 * Power cuts. The state before the operation is saved; the operation is
 * then run again and again, each time with the power failing one flash
 * operation later, until it gets through. After every cut the store is
 * started again and checked.
 */

#define N_BASE 70

static unsigned base_version[N_BASE];

/* Everything but the records the operation touches must be untouched */
static void check_base(int skip1, int skip2)
{
	for (unsigned n = 0; n < N_BASE; n++) {
		if ((int)n == skip1 || (int)n == skip2)
			continue;
		if (version(n, 60) != (int)base_version[n]) {
			printf("  record %u: version %d, expected %u\n", n,
				version(n, 60), base_version[n]);
			CHECK(0);
			return;
		}
	}
}

/* The store must still take writes, and keep them over a restart */
static void check_usable(void)
{
	static const char text[] = "written after the power cut";

	CHECK_EQ(store_write(ID_NEW, text, sizeof(text)), 0);
	store_init();
	CHECK_EQ(store_read(ID_NEW, back, sizeof(back)), (int)sizeof(text));
	CHECK_MEM(back, text, sizeof(text));
}

/* A store with history: most blocks in use, garbage in many of them */
static void build_base(unsigned rounds)
{
	for (unsigned n = 0; n < N_BASE; n++) {
		CHECK_EQ(put(n, 0), 0);
		base_version[n] = 0;
	}
	for (unsigned round = 1; round <= rounds; round++)
		for (unsigned n = round % 3; n < N_BASE; n += 3) {
			CHECK_EQ(put(n, round), 0);
			base_version[n] = round;
		}
}

typedef int (*op_fn)(void);
typedef void (*check_fn)(int result, bool completed);

static int sweep(op_fn op, check_fn check)
{
	uint32_t cut;

	mock_flash_save();
	for (cut = 0; cut < 5000; cut++) {
		for (unsigned tear = 0; tear < 3; tear++) {
			bool completed;
			int result;

			mock_flash_restore();
			store_init();
			mock_flash_cut_after(cut, tear * 7 + cut);
			result = op();
			completed = !mock_flash_is_off();
			mock_flash_power_on();
			store_init();
			check(result, completed);
			check_usable();
			if (test_failures) {
				printf("  at cut %u, tear %u\n", cut, tear);
				return -1;
			}
			if (completed)
				return (int)cut;
		}
	}
	CHECK(0);
	return -1;
}

static int op_replace(void)
{
	return put(5, 61);
}

static void check_replace(int result, bool completed)
{
	int v = version(5, 61);

	CHECK(v == (int)base_version[5] || v == 61);
	if (result == 0 || completed)
		CHECK_EQ(v, 61);
	check_base(5, -1);
}

TEST(power_cut_while_replacing)
{
	int ops;

	build_base(20);
	ops = sweep(op_replace, check_replace);
	printf("     replace: %d flash operations\n", ops);
	CHECK(ops >= 4);
}

static int op_create(void)
{
	fill(buf, 2048, 999, 0);
	return store_write(ID_HOT, buf, 2048);
}

static void check_create(int result, bool completed)
{
	int len = store_read(ID_HOT, back, sizeof(back));

	CHECK(len == STORE_ERR_NOT_FOUND || len == 2048);
	if (len == 2048) {
		fill(buf, 2048, 999, 0);
		CHECK_MEM(back, buf, 2048);
	} else {
		/* Nothing of an unfinished record stays in flash */
		fill(buf, 2048, 999, 0);
		CHECK(!mock_flash_contains(buf, 8));
	}
	if (result == 0 || completed)
		CHECK_EQ(len, 2048);
	check_base(-1, -1);
}

TEST(power_cut_while_creating)
{
	build_base(20);
	CHECK(sweep(op_create, check_create) > 8);
}

static int op_delete(void)
{
	return store_delete(ID(6));
}

static void check_delete(int result, bool completed)
{
	int v = version(6, 60);

	CHECK(v == (int)base_version[6] || v == -1);
	if (result == 0 || completed)
		CHECK_EQ(v, -1);
	if (v == -1) {
		fill(buf, len_of(6), 6, base_version[6]);
		CHECK(!mock_flash_contains(buf, len_of(6)));
	}
	check_base(6, -1);
}

TEST(power_cut_while_deleting)
{
	build_base(20);
	CHECK(sweep(op_delete, check_delete) >= 3);
}

/* Writes until garbage has been collected at least twice */
static int op_churn(void)
{
	uint32_t before = 0, now;
	int r = 0;

	for (int b = 0; b < BLOCKS; b++)
		before += erases(b);
	for (unsigned i = 0; i < 400 && r == 0; i++) {
		r = put(i % 2 ? 8 : 9, 30 + i / 2);
		now = 0;
		for (int b = 0; b < BLOCKS; b++)
			now += erases(b);
		if (now >= before + 2)
			break;
	}
	return r;
}

static void check_churn(int result, bool completed)
{
	int v8 = version(8, 300), v9 = version(9, 300);

	(void)result;
	(void)completed;
	CHECK(v8 >= 0);
	CHECK(v9 >= 0);
	check_base(8, 9);
	/* Garbage collection still works */
	for (unsigned i = 0; i < 40; i++)
		CHECK_EQ(put(8, 300 - i), 0);
	CHECK_EQ(version(8, 300), 261);
}

TEST(power_cut_while_collecting_garbage)
{
	int ops;

	/* Fill up, so that every further write needs garbage collection */
	build_base(20);
	memset(buf, 0x77, 1500);
	for (int n = 100; n < 250; n++)
		if (store_write(ID(n), buf, 1500) != 0)
			break;
	ops = sweep(op_churn, check_churn);
	printf("     two garbage collections: %d flash operations\n", ops);
	CHECK(ops > 20);
}

static int op_wipe(void)
{
	store_wipe();
	return 0;
}

static void check_wipe(int result, bool completed)
{
	int found = 0;

	(void)result;
	/* An interrupted wipe is finished at the next start */
	for (unsigned n = 0; n < N_BASE; n++)
		found += store_read(ID(n), NULL, 0) != STORE_ERR_NOT_FOUND;
	if (found != 0 && found != N_BASE)
		CHECK_EQ(found, 0);
	if (completed)
		CHECK_EQ(found, 0);
	if (found == 0) {
		fill(buf, len_of(3), 3, base_version[3]);
		CHECK(!mock_flash_contains(buf, len_of(3)));
	}
}

TEST(power_cut_while_wiping)
{
	build_base(5);
	CHECK(sweep(op_wipe, check_wipe) > BLOCKS);
}

TEST(power_cuts_at_random)
{
	/* A long run with a power cut every few operations */
	static int ver[40];
	unsigned seed = 12345;

	for (unsigned n = 0; n < 40; n++)
		ver[n] = -1;
	for (int i = 0; i < 6000; i++) {
		unsigned n, what;
		int r, v, old;

		seed = seed * 1103515245u + 12345u;
		n = (seed >> 16) % 40;
		what = (seed >> 8) % 8;
		if ((seed >> 24) % 5 == 0)
			mock_flash_cut_after((seed >> 3) % 40, seed >> 5);
		old = ver[n];
		if (what == 0)
			r = store_delete(ID(n));
		else
			r = put(n, (unsigned)i % 200);
		if (mock_flash_is_off() || r == STORE_ERR_IO) {
			mock_flash_power_on();
			store_init();
			v = version(n, 200);
			CHECK(v == old || v == (what ? i % 200 : -1));
			ver[n] = v;
		} else if (what == 0) {
			CHECK(r == 0 || (r == STORE_ERR_NOT_FOUND && old == -1));
			ver[n] = -1;
		} else {
			CHECK_EQ(r, 0);
			ver[n] = i % 200;
		}
		mock_flash_power_on();
		if (i % 500 == 0 || test_failures) {
			for (unsigned k = 0; k < 40; k++)
				CHECK_EQ(version(k, 200), ver[k]);
			if (test_failures) {
				printf("  at step %d\n", i);
				return;
			}
		}
	}
	store_init();
	for (unsigned k = 0; k < 40; k++)
		CHECK_EQ(version(k, 200), ver[k]);
}

TEST(io_errors_at_random)
{
	/* Writes and erases that fail now and then, without a restart */
	static int ver[60];
	unsigned seed = 777;

	for (unsigned n = 0; n < 60; n++)
		ver[n] = -1;
	/* Nearly full, so that garbage is collected all the time */
	memset(buf, 0x55, 1900);
	for (int n = 100; n < 150; n++)
		if (store_write(ID(n), buf, 1900) != 0)
			break;
	for (int i = 0; i < 20000; i++) {
		unsigned n, what;
		int r, v, old;

		seed = seed * 1103515245u + 12345u;
		n = (seed >> 16) % 60;
		what = (seed >> 8) % 8;
		if ((seed >> 24) % 7 == 0) {
			/* Skip a few operations, then fail one or two */
			mock_flash_cut_after((seed >> 3) % 30, seed >> 5);
		}
		old = ver[n];
		if (what == 0)
			r = store_delete(ID(n));
		else
			r = put(n, (unsigned)i % 200);
		if (mock_flash_is_off()) {
			/* Only that one operation failed, power stays on */
			mock_flash_power_on();
		}
		v = version(n, 200);
		if (r == 0)
			CHECK_EQ(v, what ? i % 200 : -1);
		else if (r == STORE_ERR_NOT_FOUND)
			CHECK(what == 0 && old == -1 && v == -1);
		else
			CHECK(v == old || v == (what ? i % 200 : -1));
		ver[n] = v;
		if (i % 1000 == 999)
			store_init();
		if (i % 1000 == 999 || test_failures) {
			for (unsigned k = 0; k < 60; k++)
				CHECK_EQ(version(k, 200), ver[k]);
			if (test_failures) {
				printf("  at step %d\n", i);
				return;
			}
		}
	}
}

TEST_MAIN()
