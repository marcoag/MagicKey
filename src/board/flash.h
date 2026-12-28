#ifndef BOARD_FLASH_H
#define BOARD_FLASH_H

#include <stddef.h>
#include <stdint.h>

/*
 * Access to the two flash regions reserved for the store. This header is
 * portable: the target implementation is flash.c, host tests use a RAM
 * mock with the same semantics (tests/host/mock_board.c).
 *
 *   FLASH_AREA_DATA  the data flash of the chip, 32K
 *   FLASH_AREA_CODE  the last 64K of the code flash, 0x60000..0x6FFFF,
 *                    which the linker script keeps free of firmware
 *
 * Offsets are relative to the start of the area. Erased flash reads 0xff;
 * writing can only clear bits, so a location is written once per erase.
 */
typedef enum {
	FLASH_AREA_DATA,
	FLASH_AREA_CODE,
	FLASH_AREA_COUNT,
} flash_area_t;

#define FLASH_AREA_DATA_SIZE 0x8000
#define FLASH_AREA_CODE_SIZE 0x10000
#define FLASH_AREA_CODE_BASE 0x60000 /* address in the code flash */

/* Erase unit. flash_erase() takes multiples of it. */
#define FLASH_BLOCK_SIZE 4096
/* flash_write() takes offsets and lengths that are multiples of it. */
#define FLASH_WRITE_ALIGN 4

uint32_t flash_area_size(flash_area_t area);

/* All return 0, or -1 for a range outside the area, bad alignment or a
 * failure reported by the chip. */
int flash_read(flash_area_t area, uint32_t off, void *buf, size_t len);
int flash_write(flash_area_t area, uint32_t off, const void *buf, size_t len);
int flash_erase(flash_area_t area, uint32_t off, size_t len);

#endif /* BOARD_FLASH_H */
