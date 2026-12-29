/*
 * The two flash areas of the store, on top of the flash routines of the
 * WCH library (libISP583.a).
 *
 * What these routines do, as far as their code shows (nothing of it has
 * been tried on a badge yet):
 * - They run from RAM and switch all interrupts off for the length of one
 *   call, so no interrupt handler can run code from flash in between. An
 *   erase of 4K takes tens of milliseconds, during which the display is
 *   not refreshed, the millisecond count stands still and USB waits.
 * - Code flash (FLASH_ROM_*): written in words of 4 bytes from a buffer
 *   that must be word-aligned and in RAM; erased in blocks of 4K. The
 *   range check lets a program write everything below the boot loader.
 * - Data flash (EEPROM_*): addresses count from the start of the data
 *   flash; written byte by byte; erased in units of 256 bytes or 4K.
 * - Both are the same NOR flash: programming only clears bits and can be
 *   repeated on a location.
 *
 * Every write and erase is read back here, so that a chip that refuses
 * (write protection, worn out cells) is reported and not believed.
 */
#include <string.h>

#include "CH58x_common.h"

#include "flash.h"

#define PAGE 256

static uint8_t bounce[PAGE] __attribute__((aligned(4)));

uint32_t flash_area_size(flash_area_t area)
{
	switch (area) {
	case FLASH_AREA_DATA:
		return FLASH_AREA_DATA_SIZE;
	case FLASH_AREA_CODE:
		return FLASH_AREA_CODE_SIZE;
	default:
		return 0;
	}
}

static int in_range(flash_area_t area, uint32_t off, size_t len)
{
	uint32_t size = flash_area_size(area);

	return off <= size && len <= size - off;
}

int flash_read(flash_area_t area, uint32_t off, void *buf, size_t len)
{
	if (!in_range(area, off, len))
		return -1;
	if (len == 0)
		return 0;
	if (area == FLASH_AREA_DATA)
		return EEPROM_READ(off, buf, len) ? -1 : 0;
	/* The code flash is mapped at its address */
	memcpy(buf, (const void *)(uintptr_t)(FLASH_AREA_CODE_BASE + off), len);
	return 0;
}

/* Is the content at off equal to data (or, with data NULL, erased)? */
static int verify(flash_area_t area, uint32_t off, const uint8_t *data,
		size_t len)
{
	uint8_t back[32];

	while (len) {
		size_t n = len < sizeof(back) ? len : sizeof(back);

		if (flash_read(area, off, back, n))
			return -1;
		for (size_t i = 0; i < n; i++)
			if (back[i] != (data ? data[i] : 0xff))
				return -1;
		if (data)
			data += n;
		off += n;
		len -= n;
	}
	return 0;
}

int flash_write(flash_area_t area, uint32_t off, const void *buf, size_t len)
{
	const uint8_t *src = buf;

	if (!in_range(area, off, len))
		return -1;
	if ((off | len) % FLASH_WRITE_ALIGN)
		return -1;

	/* Page by page, from a buffer in RAM */
	while (len) {
		size_t n = PAGE - off % PAGE;
		uint32_t failed;

		if (n > len)
			n = len;
		memcpy(bounce, src, n);
		if (area == FLASH_AREA_DATA)
			failed = EEPROM_WRITE(off, bounce, n);
		else
			failed = FLASH_ROM_WRITE(FLASH_AREA_CODE_BASE + off,
				bounce, n);
		if (!failed && verify(area, off, bounce, n))
			failed = 1;
		memset(bounce, 0, n);
		if (failed)
			return -1;
		src += n;
		off += n;
		len -= n;
	}
	return 0;
}

int flash_erase(flash_area_t area, uint32_t off, size_t len)
{
	if (!in_range(area, off, len))
		return -1;
	if ((off | len) % FLASH_BLOCK_SIZE)
		return -1;

	while (len) {
		uint32_t failed;

		if (area == FLASH_AREA_DATA)
			failed = EEPROM_ERASE(off, FLASH_BLOCK_SIZE);
		else
			failed = FLASH_ROM_ERASE(FLASH_AREA_CODE_BASE + off,
				FLASH_BLOCK_SIZE);
		if (failed || verify(area, off, NULL, FLASH_BLOCK_SIZE))
			return -1;
		off += FLASH_BLOCK_SIZE;
		len -= FLASH_BLOCK_SIZE;
	}
	return 0;
}
