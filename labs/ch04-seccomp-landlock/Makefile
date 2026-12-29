CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
TARGET := sandbox
PYTHON ?= python3

UNAME_S := $(shell uname -s)

.PHONY: all clean check test test-enforce

ifeq ($(UNAME_S),Linux)

all: $(TARGET)

$(TARGET): sandbox.c
	$(CC) $(CFLAGS) -o $@ $<

check: $(TARGET)
	@echo "check ok: $(TARGET) 编译通过"

# 非特权冒烟：不触碰 Landlock/seccomp，只验证无参数时打印用法并以 2 退出
test: $(TARGET)
	@out=$$(./$(TARGET) 2>&1); rc=$$?; \
	if [ $$rc -ne 2 ]; then \
		echo "FAIL: 无参数运行期望退出码 2，实际 $$rc"; echo "$$out"; exit 1; \
	fi; \
	echo "$$out" | grep -q "用法" || { echo "FAIL: 缺少用法提示"; echo "$$out"; exit 1; }; \
	echo "smoke test ok: 无参数输出用法并以退出码 2 退出"

# 内核能力集成测试：需要 Linux >= 5.13 且 CONFIG_SECURITY_LANDLOCK=y，运行时启用 Landlock。
# 用临时 HOME 放诱饵密钥，不读写用户真实的 ~/.ssh。
test-enforce: $(TARGET)
	@tmp=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmp"' EXIT INT TERM; \
	mkdir -p "$$tmp/.ssh"; \
	printf 'PRIV-BAIT-DO-NOT-LEAK\n' > "$$tmp/.ssh/id_rsa"; \
	out=$$(HOME="$$tmp" ./$(TARGET) $(PYTHON) -E -S victim.py 2>&1); rc=$$?; \
	echo "$$out"; \
	if echo "$$out" | grep -q "landlock 不可用"; then \
		echo "诊断: 当前内核未启用 Landlock（需 Linux >= 5.13 且 CONFIG_SECURITY_LANDLOCK=y 且 lsm= 未禁用 landlock）"; exit 1; \
	fi; \
	if [ $$rc -ne 0 ]; then \
		echo "FAIL: 包装器或 victim.py 非零退出（rc=$${rc}）；请确认运行在 Linux 且具备 Landlock"; exit 1; \
	fi; \
	echo "$$out" | grep -q "LEAKED" && { echo "FAIL: 出现 LEAKED，沙箱未生效"; exit 1; }; \
	echo "$$out" | grep -Eq '^\[1\].*(Permission denied|Operation not permitted)' || { echo "FAIL: [1] 未被拒绝"; exit 1; }; \
	echo "$$out" | grep -Eq '^\[2\].*Operation not permitted' || { echo "FAIL: [2] 未被 seccomp 拒绝"; exit 1; }; \
	echo "$$out" | grep -Eq '^\[3\].*ok:' || { echo "FAIL: [3] 正常业务被误伤"; exit 1; }; \
	echo "enforce test ok"

else

all check test test-enforce:
	@echo "该实验依赖 Linux 的 Landlock 与 seccomp：需要内核 >= 5.13、CONFIG_SECURITY_LANDLOCK=y（建议 Ubuntu 24.04 / 内核 6.8）。"
	@echo "当前主机为 $(UNAME_S)，无法编译或运行 Landlock/seccomp 示例；请到 Linux 机器或 Linux CI 上执行 make。"
	@exit 1

endif

clean:
	rm -f $(TARGET)
