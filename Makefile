HLC ?= $(shell command -v hlc 2>/dev/null || echo $(HOME)/.local/bin/hlc)
CC ?= cc
BUILD_DIR ?= build
PREFIX ?= $(HOME)/.local

.PHONY: all build runtime test install clean

all: build

runtime:
	mkdir -p $(BUILD_DIR)/bin $(BUILD_DIR)/lib
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -fPIC -c runtime/hv_os.c -o $(BUILD_DIR)/lib/hv_os.o
	$(HLC) --static-lib --no-gc --pic --symbol-prefix _hvrt_ -O2 -I . runtime/hv_broker.hln -o $(BUILD_DIR)/lib/libhv_runtime.a

build: runtime
	$(HLC) -O2 -I . compiler/main.hln $(BUILD_DIR)/lib/hv_os.o -o $(BUILD_DIR)/bin/hvc

test: build
	$(HLC) test -I . tests/hvbc_test.hln $(BUILD_DIR)/lib/hv_os.o
	$(HLC) test -I . tests/flow_test.hln
	$(HLC) test -I . tests/runtime_test.hln $(BUILD_DIR)/lib/hv_os.o
	$(HLC) test -I . tests/guest_vm_test.hln
	$(HLC) test -I . tests/fuzz_tcb_test.hln $(BUILD_DIR)/lib/hv_os.o
	./tests/e2e_dual_plane.sh "$(BUILD_DIR)/bin/hvc" "$(HLC)"
	./tests/adversarial_sandbox.sh "$(BUILD_DIR)/bin/hvc" "$(BUILD_DIR)/lib/hv_os.o"
	./tests/hybrid_sandbox_test.sh "$(BUILD_DIR)/bin/hvc" "$(HLC)"
	./tests/cnsa2_e2e.sh "$(BUILD_DIR)/bin/hvc" "$(HLC)" "$(BUILD_DIR)/lib/hv_os.o"
	./tests/hv_crypto_openssl_interop.sh "$(HLC)" .

install: build
	mkdir -p $(PREFIX)/bin $(PREFIX)/share/hv-lang/runtime $(PREFIX)/share/hv-lang/std $(PREFIX)/share/hv-lang/lib
	cp $(BUILD_DIR)/bin/hvc $(PREFIX)/bin/hvc
	cp runtime/*.hln runtime/*.c runtime/*.h $(PREFIX)/share/hv-lang/runtime/
	cp std/*.hln $(PREFIX)/share/hv-lang/std/
	cp $(BUILD_DIR)/lib/hv_os.o $(PREFIX)/share/hv-lang/lib/hv_os.o
	cp $(BUILD_DIR)/lib/libhv_runtime.a $(PREFIX)/share/hv-lang/lib/libhv_runtime.a

clean:
	rm -rf $(BUILD_DIR)
