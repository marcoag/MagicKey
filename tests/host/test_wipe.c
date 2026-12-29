/*
 * core/wipe.h: wiping memory, comparing in constant time, and wiping the
 * stack below the caller.
 * TEST_NO_APPS: needs no feature.
 */
#include "core/wipe.h"
#include "test.h"

#define NOINLINE __attribute__((noinline))
/* These look at the stack below themselves, which is nobody's object */
#define PEEK NOINLINE __attribute__((no_sanitize("address", "undefined")))

#define DIRT 2048
/* The top of the dirt is where the frames of the next calls go */
#define FRAMES 512

static uintptr_t dirt_lo;
static volatile uint8_t sink;

/*
 * Leaves DIRT bytes of 0xa5 on the stack below the caller. Without the
 * sanitizer, which may keep local variables elsewhere.
 */
static PEEK void dirty(void)
{
	volatile uint8_t area[DIRT];

	for (size_t i = 0; i < sizeof(area); i++)
		area[i] = 0xa5;
	dirt_lo = (uintptr_t)area;
	sink = area[sizeof(area) / 2];
}

/* How many of the n bytes from the lowest byte of the dirt on are 0xa5 */
static PEEK size_t dirt_left(size_t n)
{
	const volatile uint8_t *p = (const volatile uint8_t *)dirt_lo;
	size_t left = 0;

	for (size_t i = 0; i < n; i++)
		left += p[i] == 0xa5;
	return left;
}

/* False if local variables do not live on the stack here (a sanitizer) */
static PEEK bool on_the_stack(void)
{
	volatile uint8_t here;
	uintptr_t a = (uintptr_t)&here;
	uintptr_t d = a > dirt_lo ? a - dirt_lo : dirt_lo - a;

	return d < 16 * DIRT;
}

static NOINLINE void dirty_then_wipe(size_t n)
{
	dirty();
	wipe_stack_bytes(n);
}

TEST(wipe_zeroes)
{
	uint8_t buf[64];

	memset(buf, 0x5a, sizeof(buf));
	wipe(buf + 8, 40);
	for (int i = 0; i < 64; i++)
		CHECK_EQ(buf[i], i >= 8 && i < 48 ? 0 : 0x5a);
	wipe(buf, 0);
	CHECK_EQ(buf[0], 0x5a);
}

TEST(equal_ct_compares)
{
	uint8_t a[32], b[32];

	memset(a, 7, sizeof(a));
	memset(b, 7, sizeof(b));
	CHECK(equal_ct(a, b, sizeof(a)));
	CHECK(equal_ct(a, b, 0));
	for (size_t i = 0; i < sizeof(a); i++) {
		b[i] ^= 0x80;
		CHECK(!equal_ct(a, b, sizeof(a)));
		b[i] ^= 0x80;
	}
}

TEST(default_covers_p256)
{
	/* ECDSA with its hash: 2.8K, see docs/piv.md and docs/u2f.md */
	CHECK(WIPE_STACK_BYTES >= 2868 + 1024);
	/* And the stack can afford it: see the header */
	CHECK(WIPE_STACK_BYTES <= 5120);
}

TEST(stack_below_the_caller_is_wiped)
{
	dirty();
	if (!on_the_stack()) {
		printf("     stack_below_the_caller_is_wiped: skipped\n");
		return;
	}
	/* The test sees what a function has left behind */
	CHECK_EQ(dirt_left(DIRT - FRAMES), DIRT - FRAMES);

	dirty_then_wipe(DIRT + FRAMES);
	CHECK_EQ(dirt_left(DIRT - FRAMES), 0);

	/* No more than asked for: the deep half stays */
	dirty_then_wipe(DIRT / 4);
	CHECK_EQ(dirt_left(DIRT / 2), DIRT / 2);

	/* Nothing asked for, nothing done */
	dirty_then_wipe(0);
	CHECK_EQ(dirt_left(DIRT - FRAMES), DIRT - FRAMES);
}

static NOINLINE void dirty_then_wipe_default(void)
{
	dirty();
	wipe_stack();
}

TEST(wipe_stack_is_the_default_amount)
{
	uint8_t canary[32];

	memset(canary, 0x3c, sizeof(canary));
	dirty();
	if (!on_the_stack()) {
		printf("     wipe_stack_is_the_default_amount: skipped\n");
		return;
	}
	dirty_then_wipe_default();
	CHECK_EQ(dirt_left(DIRT - FRAMES), 0);
	/* What belongs to the caller is not touched */
	for (size_t i = 0; i < sizeof(canary); i++)
		CHECK_EQ(canary[i], 0x3c);
}

TEST_MAIN()
