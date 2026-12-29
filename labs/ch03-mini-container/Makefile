UNAME_S := $(shell uname -s)
CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
ROOTFS ?= /dev/shm/miniroot

ifeq ($(UNAME_S),Linux)
.PHONY: all clean test test-privileged rootfs

all: miniso

miniso: miniso.c
	$(CC) $(CFLAGS) -o miniso miniso.c

clean:
	rm -f miniso

# 非特权冒烟测试：不创建命名空间、不碰 cgroup，只验证用法提示与退出码。
test: miniso
	@tmp=$$(mktemp); \
	./miniso >"$$tmp" 2>&1; rc=$$?; \
	if [ $$rc -ne 2 ]; then \
		echo "FAIL: ./miniso with no args exited $$rc (expected 2)"; cat "$$tmp"; rm -f "$$tmp"; exit 1; \
	fi; \
	if ! grep -q '用法' "$$tmp"; then \
		echo "FAIL: ./miniso with no args did not print usage"; cat "$$tmp"; rm -f "$$tmp"; exit 1; \
	fi; \
	rm -f "$$tmp"; \
	echo "PASS: no-arg invocation prints usage and exits 2"

# 需要 root + Linux + 已准备的 busybox rootfs：运行真实的隔离演示并做基本断言。
test-privileged: miniso
	@if [ "$$(id -u)" -ne 0 ]; then \
		echo "ERROR: test-privileged requires root (need to create /sys/fs/cgroup/miniso-* and write uid/gid maps)."; \
		echo "       Run: sudo make test-privileged"; exit 1; \
	fi
	@if [ ! -x "$(ROOTFS)/bin/sh" ]; then \
		echo "ERROR: rootfs $(ROOTFS) is missing or has no executable /bin/sh."; \
		echo "       Run: ./setup-rootfs.sh $(ROOTFS)"; exit 1; \
	fi
	@out=$$(./miniso "$(ROOTFS)" -- /bin/sh -c 'echo inside; id -u; ls /proc | grep -E "^[0-9]+$$"'); rc=$$?; \
	echo "--- miniso output ---"; echo "$$out"; echo "---------------------"; \
	if [ $$rc -ne 0 ]; then echo "ERROR: miniso exited $$rc"; exit 1; fi; \
	echo "$$out" | grep -qx inside || { echo "ERROR: missing 'inside' output"; exit 1; }; \
	echo "$$out" | grep -qx 0 || { echo "ERROR: expected uid 0 inside user namespace"; exit 1; }; \
	echo "$$out" | grep -qx 1 || { echo "ERROR: expected PID 1 visible inside PID namespace"; exit 1; }; \
	echo "PASS: privileged isolation demo ran in user/mount/pid/... namespaces"

rootfs:
	./setup-rootfs.sh "$(ROOTFS)"

else
.PHONY: all clean test test-privileged rootfs
all test test-privileged rootfs:
	@echo "ERROR: miniso requires Linux (>= 5.6) with cgroup v2; detected host '$(UNAME_S)'."
	@echo "       This lab cannot build or run on non-Linux hosts (no Linux headers/syscalls)."
	@echo "       Build and run it inside a Linux x86_64/ARM64 VM, container, or CI runner:"
	@echo "         cd labs/ch03-mini-container && ./setup-rootfs.sh && make"
	@echo "         make test              # non-privileged smoke test"
	@echo "         sudo make test-privileged  # real namespace/cgroup isolation demo"
	@exit 1

clean:
	rm -f miniso
endif
