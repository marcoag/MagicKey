#ifndef TEST_H
#define TEST_H

/*
 * Minimal test framework. A test program is one tests/host/test_*.c:
 *
 *   #include "test.h"
 *
 *   TEST(store_roundtrip)
 *   {
 *           CHECK(store_write(id, "x", 1) == 0);
 *           CHECK_EQ(store_read(id, buf, sizeof(buf)), 1);
 *   }
 *
 *   TEST_MAIN()
 *
 * Every TEST() registers itself and runs in the order of definition.
 * Before each one the mocks are reset (mock_reset()). A failed CHECK is
 * reported with file and line and the test continues; the program exits
 * with 1 if any check failed.
 */

#include <stdio.h>
#include <string.h>

#include "mock.h"

struct test_case {
	const char *name;
	void (*fn)(void);
	struct test_case *next;
};

extern struct test_case *test_list, **test_tail;
extern int test_failures;

#define TEST(name) \
	static void test_##name(void); \
	static struct test_case test_case_##name = { #name, test_##name, NULL }; \
	__attribute__((constructor)) static void test_register_##name(void) \
	{ \
		*test_tail = &test_case_##name; \
		test_tail = &test_case_##name.next; \
	} \
	static void test_##name(void)

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			test_failures++; \
		} \
	} while (0)

#define CHECK_EQ(a, b) \
	do { \
		long long test_a = (long long)(a), test_b = (long long)(b); \
		if (test_a != test_b) { \
			printf("  FAIL %s:%d: %s == %s (%lld != %lld)\n", \
				__FILE__, __LINE__, #a, #b, test_a, test_b); \
			test_failures++; \
		} \
	} while (0)

#define CHECK_MEM(a, b, len) \
	do { \
		if (memcmp((a), (b), (len)) != 0) { \
			printf("  FAIL %s:%d: %s and %s differ\n", \
				__FILE__, __LINE__, #a, #b); \
			test_failures++; \
		} \
	} while (0)

#define CHECK_STR(a, b) \
	do { \
		if (strcmp((a), (b)) != 0) { \
			printf("  FAIL %s:%d: \"%s\" != \"%s\"\n", \
				__FILE__, __LINE__, (a), (b)); \
			test_failures++; \
		} \
	} while (0)

#define TEST_MAIN() \
	struct test_case *test_list, **test_tail = &test_list; \
	int test_failures; \
	int main(void) \
	{ \
		int count = 0; \
		for (struct test_case *t = test_list; t; t = t->next) { \
			int before = test_failures; \
			mock_reset(); \
			t->fn(); \
			count++; \
			if (test_failures != before) \
				printf("  failed: %s\n", t->name); \
		} \
		printf("%s %s: %d tests, %d failed checks\n", \
			test_failures ? "FAIL" : "ok  ", __FILE__, count, \
			test_failures); \
		return test_failures ? 1 : 0; \
	}

#endif /* TEST_H */
