# WCH CH58x peripheral library

Unmodified copy of `StdPeriphDriver/` and `RVMSIS/` of the WCH CH583 EVT
package, as shipped in the Badge Magic firmware
(https://github.com/fossasia/badgemagic-firmware, directory
`CH5xx_ble_firmware_library/`).

Copyright (c) Nanjing Qinheng Microelectronics Co., Ltd. The file headers
state the terms: the software and the binary are for use with
microcontrollers made by Nanjing Qinheng Microelectronics.

- `StdPeriphDriver/libISP583.a` is a precompiled library from WCH with the
  flash access routines.
- The Bluetooth library of the package (`BLE/`, with the TMOS scheduler) is
  deliberately not included.
- The Makefile compiles only the files listed there in `WCH_SOURCES`.

The startup code and the linker script of the package are in `src/board/`,
because they are modified.
