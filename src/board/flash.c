#include "CH58x_common.h"

#include "flash.h"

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
	FLASH_ROM_READ(FLASH_AREA_CODE_BASE + off, buf, len);
	return 0;
}

int flash_write(flash_area_t area, uint32_t off, const void *buf, size_t len)
{
	if (!in_range(area, off, len))
		return -1;
	if ((off | len) % FLASH_WRITE_ALIGN)
		return -1;
	if (len == 0)
		return 0;
	if (area == FLASH_AREA_DATA)
		return EEPROM_WRITE(off, (void *)buf, len) ? -1 : 0;
	return FLASH_ROM_WRITE(FLASH_AREA_CODE_BASE + off, (void *)buf, len) ?
		-1 : 0;
}

int flash_erase(flash_area_t area, uint32_t off, size_t len)
{
	if (!in_range(area, off, len))
		return -1;
	if ((off | len) % FLASH_BLOCK_SIZE)
		return -1;
	if (len == 0)
		return 0;
	if (area == FLASH_AREA_DATA)
		return EEPROM_ERASE(off, len) ? -1 : 0;
	return FLASH_ROM_ERASE(FLASH_AREA_CODE_BASE + off, len) ? -1 : 0;
}
