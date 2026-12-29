######################################
# magickey: security key firmware for the CH582M LED name badge
######################################
TARGET = magickey

# Cross build:   PREFIX=/path/to/riscv-none-embed- make
# Host tests:    make test
# Tool tests:    make test-tools (needs python3; not part of "make test")
# See README.md for the board flags.

######################################
# board flags (same meaning as in the Badge Magic firmware)
######################################
# HARDWARE_REV1 = 1    first-gen (Micro USB) board
# HARDWARE_REV3 = 1    third-gen (USB-C) board; neither flag: second-gen
# KEY_COUNT = 2        number of buttons, 4 (default) or 2
# LED_T_PB6 = 1        second-gen board with LED pin T on PB6 instead of PB23
# KEY1_ACTIVE_LOW = 1  KEY1 connects PA1 to GND when pressed, not to VCC
# SWAP_KEYS = 1        exchange the roles of KEY1 and KEY2
KEY_COUNT ?= 4

BOARD_DEFS = -DHW_KEY_COUNT=$(KEY_COUNT)
ifeq ($(HARDWARE_REV1), 1)
BOARD_DEFS += -DHARDWARE_REV1=1
endif
ifeq ($(HARDWARE_REV3), 1)
BOARD_DEFS += -DHARDWARE_REV3=1
endif
ifeq ($(LED_T_PB6), 1)
BOARD_DEFS += -DLED_T_PB6=1
endif
ifeq ($(KEY1_ACTIVE_LOW), 1)
BOARD_DEFS += -DKEY1_ACTIVE_LOW=1
endif
ifeq ($(SWAP_KEYS), 1)
BOARD_DEFS += -DSWAP_KEYS=1
endif
ifeq ($(filter $(KEY_COUNT),2 4),)
$(error KEY_COUNT must be 2 or 4)
endif

OPT = -Os
BUILD_DIR ?= build

# Added to the compiler flags of everything, firmware and host tests:
#   make EXTRA_CFLAGS=-DRNG_STRICT=1
#   make test EXTRA_CFLAGS=--coverage
EXTRA_CFLAGS ?=

# V=1 shows the full command lines
ifeq ($(V), 1)
Q =
else
Q = @
endif

######################################
# version
######################################
# The version ends up in a C string and in shell command lines, so everything
# but letters, digits, '.', '_' and '-' is dropped from it.
VERSION := $(shell (git describe --tags --always --dirty 2>/dev/null || echo unknown) | tr -cd 'A-Za-z0-9._-' | cut -c1-30)
ifeq ($(VERSION),)
VERSION := unknown
endif

######################################
# sources
######################################
# Every .c below src/ is compiled. A feature adds files in its own directory
# under src/apps and needs no change here.
SRC_SOURCES := $(sort $(shell find src -name '*.c'))

WCH_DIR = third_party/wch
WCH_SOURCES = \
$(WCH_DIR)/StdPeriphDriver/CH58x_adc.c \
$(WCH_DIR)/StdPeriphDriver/CH58x_clk.c \
$(WCH_DIR)/StdPeriphDriver/CH58x_flash.c \
$(WCH_DIR)/StdPeriphDriver/CH58x_gpio.c \
$(WCH_DIR)/StdPeriphDriver/CH58x_pwr.c \
$(WCH_DIR)/StdPeriphDriver/CH58x_sys.c \
$(WCH_DIR)/StdPeriphDriver/CH58x_timer0.c \
$(WCH_DIR)/StdPeriphDriver/CH58x_uart1.c \
$(WCH_DIR)/RVMSIS/core_riscv.c

# BearSSL: everything except TLS and X.509. Unused functions are dropped by
# the linker (--gc-sections), so the whole set costs nothing by itself.
BEARSSL_DIR = third_party/bearssl
BEARSSL_PARTS = aead codec ec hash int kdf mac rand rsa symcipher
BEARSSL_SOURCES := $(BEARSSL_DIR)/src/settings.c \
	$(sort $(foreach d,$(BEARSSL_PARTS),$(wildcard $(BEARSSL_DIR)/src/$(d)/*.c)))

ASM_SOURCES = src/board/startup_CH583.S

LDSCRIPT = src/board/link.ld

######################################
# cross toolchain
######################################
PREFIX ?= riscv-none-embed-

CC = $(PREFIX)gcc
AS = $(PREFIX)gcc -x assembler-with-cpp
CP = $(PREFIX)objcopy
SZ = $(PREFIX)size

MCU = -march=rv32imac -mabi=ilp32 -msmall-data-limit=8

GEN_DIR = $(BUILD_DIR)/gen

COMMON_FLAGS = $(MCU) $(OPT) -ffunction-sections -fdata-sections -MMD -MP
ifeq ($(DEBUG), 1)
COMMON_FLAGS += -g -gdwarf-2
endif
COMMON_FLAGS += $(EXTRA_CFLAGS)

SRC_INCLUDES = -Isrc -I$(GEN_DIR) -I$(BEARSSL_DIR)/inc
WCH_INCLUDES = -I$(WCH_DIR)/StdPeriphDriver/inc -I$(WCH_DIR)/RVMSIS

SRC_CFLAGS = $(COMMON_FLAGS) -std=gnu11 -Wall -Wextra -Wno-unused-parameter \
	-Werror=implicit-function-declaration \
	$(SRC_INCLUDES) $(WCH_INCLUDES) $(BOARD_DEFS)
WCH_CFLAGS = $(COMMON_FLAGS) -Wall $(WCH_INCLUDES)
BEARSSL_CFLAGS = $(COMMON_FLAGS) -W -Wall -I$(BEARSSL_DIR)/inc -I$(BEARSSL_DIR)/src

LIBS = -lc -lnosys $(WCH_DIR)/StdPeriphDriver/libISP583.a
LDFLAGS = $(MCU) -mno-save-restore -fmessage-length=0 -fsigned-char \
	-ffunction-sections -fdata-sections -T $(LDSCRIPT) -nostartfiles \
	-Wl,--gc-sections -Wl,-Map=$(BUILD_DIR)/$(TARGET).map \
	-Wl,--print-memory-usage --specs=nano.specs $(LIBS)

SRC_OBJECTS = $(addprefix $(BUILD_DIR)/, $(SRC_SOURCES:.c=.o))
OBJECTS = $(SRC_OBJECTS)
OBJECTS += $(addprefix $(BUILD_DIR)/, $(WCH_SOURCES:.c=.o))
OBJECTS += $(addprefix $(BUILD_DIR)/, $(BEARSSL_SOURCES:.c=.o))
OBJECTS += $(addprefix $(BUILD_DIR)/, $(ASM_SOURCES:.S=.o))

all: $(BUILD_DIR)/$(TARGET).elf $(BUILD_DIR)/$(TARGET).hex $(BUILD_DIR)/$(TARGET).bin

# Rebuild our sources when the board flags change, everything when
# EXTRA_CFLAGS changes, and the one file that shows the version when the
# version changes. The flags are kept in files that are only rewritten
# when their content would differ.
FLAGS_FILE = $(BUILD_DIR)/.board-flags
EXTRA_FLAGS_FILE = $(BUILD_DIR)/.extra-flags
VERSION_FILE = $(GEN_DIR)/version.h

# Writes FLAGS_TEXT of the target to it, quoted for the shell
keep-flags = printf '%s\n' '$(subst ','\'',$(FLAGS_TEXT))' | cmp -s - $@ || \
	printf '%s\n' '$(subst ','\'',$(FLAGS_TEXT))' > $@

$(FLAGS_FILE): FLAGS_TEXT = $(BOARD_DEFS) $(OPT) $(DEBUG)
$(FLAGS_FILE): FORCE
	@mkdir -p $(dir $@)
	@$(keep-flags)

$(EXTRA_FLAGS_FILE): FLAGS_TEXT = $(EXTRA_CFLAGS)
$(EXTRA_FLAGS_FILE): FORCE
	@mkdir -p $(dir $@)
	@$(keep-flags)

$(VERSION_FILE): FORCE
	@mkdir -p $(dir $@)
	@echo '#define VERSION "$(VERSION)"' | cmp -s - $@ || echo '#define VERSION "$(VERSION)"' > $@

$(BUILD_DIR)/src/%.o: src/%.c Makefile $(FLAGS_FILE) $(EXTRA_FLAGS_FILE) | $(VERSION_FILE)
	@mkdir -p $(dir $@)
	@echo "  CC      $<"
	$(Q)$(CC) -c $(SRC_CFLAGS) $< -o $@

$(BUILD_DIR)/$(WCH_DIR)/%.o: $(WCH_DIR)/%.c Makefile $(EXTRA_FLAGS_FILE)
	@mkdir -p $(dir $@)
	@echo "  CC      $<"
	$(Q)$(CC) -c $(WCH_CFLAGS) $< -o $@

$(BUILD_DIR)/$(BEARSSL_DIR)/%.o: $(BEARSSL_DIR)/%.c Makefile $(EXTRA_FLAGS_FILE)
	@mkdir -p $(dir $@)
	@echo "  CC      $<"
	$(Q)$(CC) -c $(BEARSSL_CFLAGS) $< -o $@

$(BUILD_DIR)/%.o: %.S Makefile
	@mkdir -p $(dir $@)
	@echo "  AS      $<"
	$(Q)$(AS) -c $(MCU) $< -o $@

# The linker script limits the firmware to the part of the code flash that
# is not reserved for the store; linking fails when it grows beyond that.
$(BUILD_DIR)/$(TARGET).elf: $(OBJECTS) $(LDSCRIPT) Makefile
	@echo "  LD      $@"
	$(Q)$(CC) $(OBJECTS) $(LDFLAGS) -o $@
	$(Q)$(SZ) $@

$(BUILD_DIR)/%.hex: $(BUILD_DIR)/%.elf
	$(Q)$(CP) -O ihex $< $@

$(BUILD_DIR)/%.bin: $(BUILD_DIR)/%.elf
	$(Q)$(CP) -O binary -S $< $@
	@echo "  BIN     $@ ($$(wc -c < $@) bytes)"

print-version:
	@echo $(VERSION)

######################################
# host tests
######################################
# The portable code (src/core, src/transport, src/apps, the USB descriptors
# and BearSSL) is built with the host compiler against the mocks in
# tests/host. Every tests/host/test_*.c becomes one test program.
HOSTCC ?= cc
HOST_DIR = $(BUILD_DIR)/host

HOST_SAN := $(shell echo 'int main(void){return 0;}' | \
	$(HOSTCC) -fsanitize=address,undefined -x c - -o /dev/null 2>/dev/null \
	&& echo -fsanitize=address,undefined)

HOST_CFLAGS = -std=gnu11 -O1 -g -Wall -Wextra -Wno-unused-parameter \
	-Werror=implicit-function-declaration -fno-omit-frame-pointer \
	$(HOST_SAN) -DHOST_TEST=1 -DSTORE_RAM_SIZE=65536 \
	-Isrc -I$(HOST_DIR)/gen -Itests/host -I$(BEARSSL_DIR)/inc -MMD -MP \
	$(EXTRA_CFLAGS)
HOST_BEARSSL_CFLAGS = -O2 -g -W -Wall $(HOST_SAN) \
	-I$(BEARSSL_DIR)/inc -I$(BEARSSL_DIR)/src $(EXTRA_CFLAGS)

HOST_BASE_SOURCES := $(sort $(shell find src/core src/transport -name '*.c')) \
	src/usb/desc.c $(sort $(wildcard tests/host/mock_*.c))
HOST_APP_SOURCES := $(sort $(shell find src/apps -name '*.c'))
HOST_TEST_SOURCES := $(sort $(wildcard tests/host/test_*.c))

HOST_BASE_OBJECTS = $(addprefix $(HOST_DIR)/, $(HOST_BASE_SOURCES:.c=.o))
HOST_APP_OBJECTS = $(addprefix $(HOST_DIR)/, $(HOST_APP_SOURCES:.c=.o))
HOST_BEARSSL_OBJECTS = $(addprefix $(HOST_DIR)/, $(BEARSSL_SOURCES:.c=.o))
HOST_BEARSSL_LIB = $(HOST_DIR)/libbearssl.a
HOST_TESTS = $(patsubst tests/host/%.c,$(HOST_DIR)/%,$(HOST_TEST_SOURCES))

HOST_VERSION_FILE = $(HOST_DIR)/gen/version.h

$(HOST_VERSION_FILE):
	@mkdir -p $(dir $@)
	@echo '#define VERSION "host-test"' > $@

# A change of EXTRA_CFLAGS rebuilds the host objects too
HOST_FLAGS_FILE = $(HOST_DIR)/.extra-flags

$(HOST_FLAGS_FILE): FLAGS_TEXT = $(EXTRA_CFLAGS)
$(HOST_FLAGS_FILE): FORCE
	@mkdir -p $(dir $@)
	@$(keep-flags)

$(HOST_DIR)/$(BEARSSL_DIR)/%.o: $(BEARSSL_DIR)/%.c Makefile $(HOST_FLAGS_FILE)
	@mkdir -p $(dir $@)
	@echo "  HOSTCC  $<"
	$(Q)$(HOSTCC) -c $(HOST_BEARSSL_CFLAGS) $< -o $@

$(HOST_DIR)/%.o: %.c Makefile $(HOST_FLAGS_FILE) | $(HOST_VERSION_FILE)
	@mkdir -p $(dir $@)
	@echo "  HOSTCC  $<"
	$(Q)$(HOSTCC) -c $(HOST_CFLAGS) $< -o $@

$(HOST_BEARSSL_LIB): $(HOST_BEARSSL_OBJECTS)
	@rm -f $@
	@echo "  HOSTAR  $@"
	$(Q)$(AR) rcs $@ $^

# A test that contains the word TEST_NO_APPS is linked without src/apps, so
# that it can provide its own definitions of the feature hooks.
$(HOST_DIR)/test_%: $(HOST_DIR)/tests/host/test_%.o $(HOST_BASE_OBJECTS) \
		$(HOST_APP_OBJECTS) $(HOST_BEARSSL_LIB)
	@echo "  HOSTLD  $@"
	$(Q)$(HOSTCC) $(HOST_CFLAGS) $< $(HOST_BASE_OBJECTS) \
		$(if $(shell grep -l TEST_NO_APPS tests/host/test_$*.c),,$(HOST_APP_OBJECTS)) \
		$(HOST_BEARSSL_LIB) -o $@

test: $(HOST_TESTS)
	@fail=0; for t in $(abspath $(HOST_TESTS)); do \
		if $$t; then :; else fail=1; echo "FAILED: $$t"; fi; \
	done; \
	if [ $$fail -ne 0 ]; then echo "host tests: FAILED"; exit 1; fi; \
	echo "host tests: all passed ($(words $(HOST_TESTS)) programs)"

.PRECIOUS: $(HOST_DIR)/%.o $(HOST_DIR)/tests/host/test_%.o

######################################
# tests of the host tools (optional)
######################################
# Every tools/*/test_*.py is run with Python, in its own directory. They
# are unit tests of the scripts and talk to no device. "make test" does
# not depend on this, and without Python it is skipped.
PYTHON ?= python3
TOOL_TESTS := $(sort $(wildcard tools/*/test_*.py))

test-tools:
	@if ! command -v $(PYTHON) > /dev/null 2>&1; then \
		echo "tool tests: skipped, no $(PYTHON)"; exit 0; \
	fi; \
	fail=0; for t in $(TOOL_TESTS); do \
		echo "  PYTHON  $$t"; \
		if (cd $$(dirname $$t) && PYTHONDONTWRITEBYTECODE=1 \
				$(PYTHON) $$(basename $$t)); then :; \
		else fail=1; echo "FAILED: $$t"; fi; \
	done; \
	if [ $$fail -ne 0 ]; then echo "tool tests: FAILED"; exit 1; fi; \
	echo "tool tests: all passed ($(words $(TOOL_TESTS)) programs)"

clean:
	rm -rf $(BUILD_DIR)

FORCE:

.PHONY: all test test-tools clean print-version FORCE

-include $(OBJECTS:%.o=%.d)
-include $(HOST_BASE_OBJECTS:%.o=%.d) $(HOST_APP_OBJECTS:%.o=%.d)
-include $(patsubst %,%.d,$(basename $(addprefix $(HOST_DIR)/, $(HOST_TEST_SOURCES))))
