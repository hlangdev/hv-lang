HLC ?= $(shell command -v hlc 2>/dev/null || echo $(HOME)/.local/bin/hlc)
CC ?= cc
BUILD_DIR ?= build
PREFIX ?= $(HOME)/.local

.PHONY: all build runtime test install clean

all: build

runtime:
	mkdir -p $(BUILD_DIR)/bin $(BUILD_DIR)/lib
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -fPIC -c runtime/hv_os.c -o $(BUILD_DIR)/lib/hv_os.o

build: runtime
	$(HLC) -O2 -I . compiler/main.hln -o $(BUILD_DIR)/bin/hvc

test: build
	$(HLC) test -I . tests/hvbc_test.hln $(BUILD_DIR)/lib/hv_os.o
	$(HLC) test -I . tests/flow_test.hln
	$(HLC) test -I . tests/runtime_test.hln $(BUILD_DIR)/lib/hv_os.o
	./tests/e2e_dual_plane.sh "$(BUILD_DIR)/bin/hvc" "$(HLC)"

install: build
	mkdir -p $(PREFIX)/bin $(PREFIX)/share/hlvigil/runtime $(PREFIX)/share/hlvigil/std
	cp $(BUILD_DIR)/bin/hvc $(PREFIX)/bin/hvc
	cp runtime/*.hln runtime/*.c $(PREFIX)/share/hlvigil/runtime/
	cp std/*.hln $(PREFIX)/share/hlvigil/std/

clean:
	rm -rf $(BUILD_DIR)
