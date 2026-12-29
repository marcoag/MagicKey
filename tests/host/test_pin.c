#include "core/pin.h"
#include "core/store.h"
#include "test.h"

static const struct pin_cfg user = {
	.id = STORE_ID(STORE_OWNER_OPENPGP, 0x81),
	.min_len = 6,
	.max_len = 32,
	.tries = 3,
};

static const struct pin_cfg puk = {
	.id = STORE_ID(STORE_OWNER_OPENPGP, 0x83),
	.min_len = 8,
	.max_len = 8,
	.tries = 5,
};

#define P(s) ((const uint8_t *)(s)), (sizeof(s) - 1)

TEST(not_set)
{
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_ERR_NOT_SET);
	CHECK_EQ(pin_tries(&user), PIN_ERR_NOT_SET);
	CHECK_EQ(pin_reset_tries(&user), PIN_ERR_NOT_SET);
	CHECK_EQ(pin_change(&user, P("123456"), P("654321")), PIN_ERR_NOT_SET);
	CHECK_EQ(pin_clear(&user), PIN_OK);
}

TEST(set_and_verify)
{
	CHECK_EQ(pin_set(&user, P("123456")), PIN_OK);
	CHECK_EQ(pin_tries(&user), 3);
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_OK);
	CHECK_EQ(pin_tries(&user), 3);
	CHECK_EQ(pin_verify(&user, P("123457")), PIN_ERR_WRONG);
	CHECK_EQ(pin_tries(&user), 2);
	/* A prefix or an extension of the PIN is wrong too */
	CHECK_EQ(pin_verify(&user, P("1234567")), PIN_ERR_WRONG);
	CHECK_EQ(pin_tries(&user), 1);
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_OK);
	CHECK_EQ(pin_tries(&user), 3);
}

TEST(length_limits)
{
	CHECK_EQ(pin_set(&user, P("12345")), PIN_ERR_LENGTH);
	CHECK_EQ(pin_set(&user, P("123456789012345678901234567890123")),
		PIN_ERR_LENGTH);
	CHECK_EQ(pin_tries(&user), PIN_ERR_NOT_SET);
	CHECK_EQ(pin_set(&user, P("12345678901234567890123456789012")), PIN_OK);
	CHECK_EQ(pin_verify(&user, P("12345678901234567890123456789012")),
		PIN_OK);
	/* Outside the limits it cannot be right: no try is used */
	CHECK_EQ(pin_verify(&user, P("12345")), PIN_ERR_LENGTH);
	CHECK_EQ(pin_verify(&user, NULL, 0), PIN_ERR_LENGTH);
	CHECK_EQ(pin_tries(&user), 3);
}

TEST(blocks_after_the_last_try)
{
	CHECK_EQ(pin_set(&user, P("123456")), PIN_OK);
	CHECK_EQ(pin_verify(&user, P("000000")), PIN_ERR_WRONG);
	CHECK_EQ(pin_verify(&user, P("000001")), PIN_ERR_WRONG);
	CHECK_EQ(pin_tries(&user), 1);
	CHECK_EQ(pin_verify(&user, P("000002")), PIN_ERR_WRONG);
	CHECK_EQ(pin_tries(&user), 0);
	/* Now not even the right one is looked at */
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_ERR_BLOCKED);
	CHECK_EQ(pin_change(&user, P("123456"), P("111111")), PIN_ERR_BLOCKED);
	store_init();
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_ERR_BLOCKED);
	CHECK_EQ(pin_tries(&user), 0);

	CHECK_EQ(pin_reset_tries(&user), PIN_OK);
	CHECK_EQ(pin_tries(&user), 3);
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_OK);
}

TEST(tries_survive_a_reset)
{
	CHECK_EQ(pin_set(&user, P("123456")), PIN_OK);
	CHECK_EQ(pin_verify(&user, P("000000")), PIN_ERR_WRONG);
	store_init();
	CHECK_EQ(pin_tries(&user), 2);
	CHECK_EQ(pin_verify(&user, P("000000")), PIN_ERR_WRONG);
	store_init();
	CHECK_EQ(pin_tries(&user), 1);
}

TEST(change)
{
	CHECK_EQ(pin_set(&user, P("123456")), PIN_OK);
	CHECK_EQ(pin_change(&user, P("999999"), P("654321")), PIN_ERR_WRONG);
	CHECK_EQ(pin_tries(&user), 2);
	CHECK_EQ(pin_verify(&user, P("654321")), PIN_ERR_WRONG);
	/* A new PIN that is too short costs no try and changes nothing */
	CHECK_EQ(pin_change(&user, P("123456"), P("1")), PIN_ERR_LENGTH);
	CHECK_EQ(pin_tries(&user), 1);
	CHECK_EQ(pin_change(&user, P("123456"), P("654321")), PIN_OK);
	CHECK_EQ(pin_tries(&user), 3);
	CHECK_EQ(pin_verify(&user, P("654321")), PIN_OK);
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_ERR_WRONG);
}

TEST(unblock)
{
	CHECK_EQ(pin_set(&user, P("123456")), PIN_OK);
	CHECK_EQ(pin_set(&puk, P("12345678")), PIN_OK);
	for (int i = 0; i < 3; i++)
		CHECK_EQ(pin_verify(&user, P("000000")), PIN_ERR_WRONG);
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_ERR_BLOCKED);

	CHECK_EQ(pin_unblock(&user, &puk, P("00000000"), P("222222")),
		PIN_ERR_WRONG);
	CHECK_EQ(pin_tries(&puk), 4);
	CHECK_EQ(pin_tries(&user), 0);
	CHECK_EQ(pin_unblock(&user, &puk, P("12345678"), P("22")),
		PIN_ERR_LENGTH);
	CHECK_EQ(pin_tries(&puk), 4);
	CHECK_EQ(pin_unblock(&user, &puk, P("12345678"), P("222222")), PIN_OK);
	CHECK_EQ(pin_tries(&puk), 5);
	CHECK_EQ(pin_tries(&user), 3);
	CHECK_EQ(pin_verify(&user, P("222222")), PIN_OK);

	/* The unblocking PIN blocks too */
	for (int i = 0; i < 5; i++)
		CHECK_EQ(pin_unblock(&user, &puk, P("00000000"), P("333333")),
			PIN_ERR_WRONG);
	CHECK_EQ(pin_unblock(&user, &puk, P("12345678"), P("333333")),
		PIN_ERR_BLOCKED);
	CHECK_EQ(pin_verify(&user, P("222222")), PIN_OK);
}

TEST(clear)
{
	CHECK_EQ(pin_set(&user, P("123456")), PIN_OK);
	CHECK_EQ(pin_set(&puk, P("12345678")), PIN_OK);
	CHECK_EQ(pin_clear(&user), PIN_OK);
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_ERR_NOT_SET);
	CHECK_EQ(pin_verify(&puk, P("12345678")), PIN_OK);
}

TEST(stored_salted_and_not_in_clear)
{
	static const char pin[] = "correct horse";
	uint8_t a[64], b[64];
	int len;

	CHECK_EQ(pin_set(&user, P(pin)), PIN_OK);
	CHECK(!mock_flash_contains(pin, sizeof(pin) - 1));
	len = store_read(user.id, a, sizeof(a));
	CHECK(len > 32);
	CHECK_EQ(pin_set(&user, P(pin)), PIN_OK);
	CHECK_EQ(store_read(user.id, b, sizeof(b)), len);
	/* Same PIN, different salt, different hash */
	CHECK(memcmp(a + 2, b + 2, 16) != 0);
	CHECK(memcmp(a + 18, b + 18, 32) != 0);

	/* The same PIN in two objects does not show */
	CHECK_EQ(pin_set(&puk, P("12345678")), PIN_OK);
	CHECK_EQ(pin_set(&user, P("12345678")), PIN_OK);
	CHECK_EQ(store_read(user.id, a, sizeof(a)), len);
	CHECK_EQ(store_read(puk.id, b, sizeof(b)), len);
	CHECK(memcmp(a + 18, b + 18, 32) != 0);
}

TEST(damaged_object)
{
	CHECK_EQ(store_write(user.id, "short", 5), 0);
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_ERR_STORE);
	CHECK_EQ(pin_tries(&user), PIN_ERR_STORE);
	CHECK_EQ(pin_set(&user, P("123456")), PIN_OK);
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_OK);
}

TEST(no_compare_if_the_try_cannot_be_stored)
{
	CHECK_EQ(pin_set(&user, P("123456")), PIN_OK);
	mock_flash_fail_next(1);
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_ERR_STORE);
	mock_flash_fail_next(1);
	CHECK_EQ(pin_verify(&user, P("000000")), PIN_ERR_STORE);
	mock_flash_fail_next(0);
	CHECK_EQ(pin_verify(&user, P("123456")), PIN_OK);
}

TEST(power_cut_never_wins_a_try)
{
	/*
	 * Cut the power at every point of a verification. If the caller
	 * got to know whether the PIN was right, the try is used up in the
	 * store, unless it was right.
	 */
	for (int right = 0; right < 2; right++) {
		for (uint32_t cut = 0; cut < 30; cut++) {
			int r, tries;

			mock_reset();
			CHECK_EQ(pin_set(&user, P("123456")), PIN_OK);
			CHECK_EQ(pin_verify(&user, P("000000")), PIN_ERR_WRONG);
			CHECK_EQ(pin_tries(&user), 2);

			mock_flash_cut_after(cut, cut * 3);
			r = right ? pin_verify(&user, P("123456")) :
				pin_verify(&user, P("111111"));
			mock_flash_power_on();
			store_init();
			tries = pin_tries(&user);

			if (r == PIN_ERR_WRONG)
				CHECK_EQ(tries, 1);
			else if (r == PIN_OK)
				CHECK(tries == 1 || tries == 3);
			else
				CHECK(r == PIN_ERR_STORE && (tries == 1 || tries == 2));
			CHECK(right || r != PIN_OK);
			CHECK_EQ(pin_verify(&user, P("123456")), PIN_OK);
			CHECK_EQ(pin_tries(&user), 3);
		}
	}
}

TEST(single_try)
{
	static const struct pin_cfg once = {
		.id = STORE_ID(STORE_OWNER_PIV, 1),
		.min_len = 1,
		.max_len = PIN_MAX_LEN,
		.tries = 1,
	};

	CHECK_EQ(pin_set(&once, P("x")), PIN_OK);
	CHECK_EQ(pin_verify(&once, P("x")), PIN_OK);
	CHECK_EQ(pin_verify(&once, P("x")), PIN_OK);
	CHECK_EQ(pin_tries(&once), 1);
	CHECK_EQ(pin_verify(&once, P("y")), PIN_ERR_WRONG);
	CHECK_EQ(pin_verify(&once, P("x")), PIN_ERR_BLOCKED);
}

TEST_MAIN()
