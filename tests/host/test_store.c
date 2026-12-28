#include "core/store.h"
#include "test.h"

#define ID_A STORE_ID(STORE_OWNER_U2F, 1)
#define ID_B STORE_ID(STORE_OWNER_PIV, 1)
#define ID_C STORE_ID(STORE_OWNER_OATH, 0xff)

TEST(ids)
{
	CHECK_EQ(STORE_ID(STORE_OWNER_PIV, 0x12), 0x0612);
	CHECK_EQ(STORE_ID_OWNER(0x0612), STORE_OWNER_PIV);
	CHECK(ID_A != ID_B);
}

TEST(read_missing)
{
	uint8_t buf[8];

	CHECK_EQ(store_read(ID_A, buf, sizeof(buf)), STORE_ERR_NOT_FOUND);
	CHECK_EQ(store_delete(ID_A), STORE_ERR_NOT_FOUND);
}

TEST(write_read_delete)
{
	uint8_t buf[16];

	CHECK_EQ(store_write(ID_A, "hello", 5), 0);
	CHECK_EQ(store_write(ID_B, "world!", 6), 0);
	memset(buf, 0, sizeof(buf));
	CHECK_EQ(store_read(ID_A, buf, sizeof(buf)), 5);
	CHECK_MEM(buf, "hello", 5);
	CHECK_EQ(store_read(ID_B, buf, sizeof(buf)), 6);
	CHECK_MEM(buf, "world!", 6);

	CHECK_EQ(store_delete(ID_A), 0);
	CHECK_EQ(store_read(ID_A, buf, sizeof(buf)), STORE_ERR_NOT_FOUND);
	CHECK_EQ(store_read(ID_B, buf, sizeof(buf)), 6);
	CHECK_MEM(buf, "world!", 6);
}

TEST(replace)
{
	uint8_t buf[16];

	CHECK_EQ(store_write(ID_A, "first", 5), 0);
	CHECK_EQ(store_write(ID_B, "other", 5), 0);
	CHECK_EQ(store_write(ID_A, "second!", 7), 0);
	CHECK_EQ(store_read(ID_A, buf, sizeof(buf)), 7);
	CHECK_MEM(buf, "second!", 7);
	CHECK_EQ(store_write(ID_A, "3", 1), 0);
	CHECK_EQ(store_read(ID_A, buf, sizeof(buf)), 1);
	CHECK_MEM(buf, "3", 1);
	CHECK_EQ(store_read(ID_B, buf, sizeof(buf)), 5);
	CHECK_MEM(buf, "other", 5);
}

TEST(buffer_too_small)
{
	uint8_t buf[4] = { 0xee, 0xee, 0xee, 0xee };

	CHECK_EQ(store_write(ID_A, "hello", 5), 0);
	CHECK_EQ(store_read(ID_A, buf, 4), STORE_ERR_SIZE);
	CHECK_EQ(buf[0], 0xee);
	/* Existence test without a buffer */
	CHECK_EQ(store_read(ID_A, NULL, 0), STORE_ERR_SIZE);
	CHECK_EQ(store_read(ID_B, NULL, 0), STORE_ERR_NOT_FOUND);
}

TEST(empty_record)
{
	uint8_t buf[4];

	CHECK_EQ(store_write(ID_A, NULL, 0), 0);
	CHECK_EQ(store_read(ID_A, buf, sizeof(buf)), 0);
	CHECK_EQ(store_read(ID_A, NULL, 0), 0);
	CHECK_EQ(store_delete(ID_A), 0);
	CHECK_EQ(store_read(ID_A, buf, sizeof(buf)), STORE_ERR_NOT_FOUND);
}

TEST(max_record)
{
	static uint8_t big[STORE_MAX_RECORD + 1], back[STORE_MAX_RECORD];

	for (size_t i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)(i * 7);
	CHECK_EQ(store_write(ID_A, big, STORE_MAX_RECORD + 1), STORE_ERR_SIZE);
	CHECK_EQ(store_read(ID_A, back, sizeof(back)), STORE_ERR_NOT_FOUND);
	CHECK_EQ(store_write(ID_A, big, STORE_MAX_RECORD), 0);
	CHECK_EQ(store_read(ID_A, back, sizeof(back)), STORE_MAX_RECORD);
	CHECK_MEM(back, big, STORE_MAX_RECORD);
}

TEST(full_keeps_old_content)
{
	static uint8_t big[STORE_MAX_RECORD];
	uint8_t buf[8];
	int n = 0;

	CHECK_EQ(store_write(ID_C, "keep", 4), 0);
	memset(big, 0x11, sizeof(big));
	while (n < 250 && store_write(STORE_ID(STORE_OWNER_FIDO2, n), big,
			sizeof(big)) == 0)
		n++;
	CHECK(n > 0 && n < 250);
	CHECK_EQ(store_write(STORE_ID(STORE_OWNER_FIDO2, n), big, sizeof(big)),
		STORE_ERR_FULL);
	CHECK_EQ(store_read(ID_C, buf, sizeof(buf)), 4);
	CHECK_MEM(buf, "keep", 4);
	/* Room again after a delete */
	CHECK_EQ(store_delete(STORE_ID(STORE_OWNER_FIDO2, 0)), 0);
	CHECK_EQ(store_write(STORE_ID(STORE_OWNER_FIDO2, n), big, sizeof(big)), 0);
}

TEST(wipe)
{
	uint8_t buf[8];

	CHECK_EQ(store_write(ID_A, "a", 1), 0);
	CHECK_EQ(store_write(ID_B, "b", 1), 0);
	store_wipe();
	CHECK_EQ(store_read(ID_A, buf, sizeof(buf)), STORE_ERR_NOT_FOUND);
	CHECK_EQ(store_read(ID_B, buf, sizeof(buf)), STORE_ERR_NOT_FOUND);
	CHECK_EQ(store_write(ID_A, "again", 5), 0);
	CHECK_EQ(store_read(ID_A, buf, sizeof(buf)), 5);
}

TEST_MAIN()
