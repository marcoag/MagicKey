#include "CH58x_common.h"

#include "board.h"
#include "button.h"
#include "fb.h"
#include "leddrv.h"
#include "tick.h"

void board_init(void)
{
	SetSysClock(CLK_SOURCE_PLL_60MHz);

	led_init();
	fb_clear();
	btn_init();
	tick_init();
}
