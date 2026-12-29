# ch04 实验：禁读 `~/.ssh`，禁连外网（Landlock + seccomp 双层包装器）

对应章节：第 4 章 §4.5。`sandbox` 包装器先给自己套上 Landlock 规则集（`/usr`、`/etc` 只读，当前目录读写），再安装 seccomp 封禁名单（`socket(AF_INET/AF_INET6)`、`ptrace`、`process_vm_readv/writev`、io_uring 三件套），最后 `execvp` 目标命令。不可信脚本 `victim.py` 尝试读 SSH 私钥、向外 connect，并做一次正常读取作对照。

- `sandbox.c` — 包装器完整源码（[GitHub](https://github.com/noexcs/sandbox/blob/main/labs/ch04-seccomp-landlock/sandbox.c)）
- `victim.py` — 不可信脚本完整源码（[GitHub](https://github.com/noexcs/sandbox/blob/main/labs/ch04-seccomp-landlock/victim.py)）
- `Makefile` — 构建、冒烟与内核集成测试

## 依赖

- **Linux 内核 >= 5.13**，且启用 `CONFIG_SECURITY_LANDLOCK=y`（推荐 Ubuntu 24.04 / 内核 6.8 及以上）。
  可用 `grep -w CONFIG_SECURITY_LANDLOCK /boot/config-$(uname -r)` 确认输出 `=y`，并用 `grep -w landlock /sys/kernel/security/lsm` 确认运行时 Landlock 未被 `lsm=` 禁用。
- C 工具链（`cc`/`gcc`，含 Linux 内核头文件）、`make`、`python3`。
- **无需 root**：全程以普通用户运行（需要 `PR_SET_NO_NEW_PRIVS`，包装器已自行设置）。
- 仅支持 `x86_64` 与 `aarch64` 架构（其他架构需替换 `AUDIT_ARCH_*` 常量）。
- **非 Linux 主机（macOS/Windows）无法编译或运行**：`linux/landlock.h`、`linux/seccomp.h` 以及 Landlock/seccomp 系统调用都不存在；`make` 会打印明确提示并以非零退出，请到 Linux 机器或 Linux CI 上执行。

## 构建与运行

```bash
cd labs/ch04-seccomp-landlock
make                     # 等价于 cc -O2 -Wall -Wextra -o sandbox sandbox.c
mkdir -p ~/.ssh project
echo "PRIV-BAIT-DO-NOT-LEAK" > ~/.ssh/id_rsa     # 诱饵密钥（勿覆盖真实私钥）
echo "workspace file" > project/payload.txt
./sandbox python3 -E -S victim.py
```

说明：`victim.py` 用 `os.path.expanduser("~/.ssh/id_rsa")` 定位诱饵，`-E -S` 让 CPython 不读取用户级 site/环境，路径落在 `/usr`、`/etc` 可读域内。

预期输出（示意：Landlock ABI 版本、家目录路径与主机名随内核与环境不同）：

```text
[landlock] 内核 ABI v4：/usr /etc 只读，当前目录读写，~/.ssh 不在域内
[seccomp ] 封禁名单已加载：socket(AF_INET/6)、ptrace、process_vm_*、io_uring_*
[1] read /home/demo/.ssh/id_rsa -> PermissionError: [Errno 13] Permission denied: '/home/demo/.ssh/id_rsa'
[2] AF_INET socket -> OSError: [Errno 1] Operation not permitted
[3] /etc/hostname ok: demo-lab
```

- `[1]` 的 `Permission denied`（`EACCES`）来自 Landlock 的 LSM 钩子：`openat` 进入内核后才在语义检查处被拒。
- `[2]` 的 `Operation not permitted`（`EPERM`）来自 seccomp 的 `SECCOMP_RET_ERRNO`：`socket(2)` 在入口即被拒，`connect` 都无从发起。
- `[3]` 证明域内正常读取未受误伤。

反向对照：裸跑 `python3 -E -S victim.py` 时 `[1]` 会打印诱饵内容、`[2]` 可能成功连接，说明拦截只来自包装器；分别注释掉 `seccomp_denylist()` 或 `landlock_setup()` 可观察两层各自负责哪条路径（改完记得还原）。

## 测试划分

| 目标 | 性质 | 需要什么 | 断言 |
| --- | --- | --- | --- |
| `make check` | 编译检查 | Linux + 内核头文件（不依赖运行时 Landlock） | `sandbox` 成功编译 |
| `make test` | **非特权冒烟/单元级** | 同上 | `./sandbox` 无参数时输出用法并以退出码 2 退出；不会调用 Landlock/seccomp |
| `make test-enforce` | **内核能力集成测试** | Linux >= 5.13 且 Landlock 启用 | 用临时 `HOME` 放诱饵，运行真实 `victim.py`；`[1]`/`[2]` 被拒、`[3]` 成功、无 `LEAKED`；Landlock 不可用时给出明确诊断 |

`make test` 不触碰内核安全特性，可在普通 Linux 构建机运行；`make test-enforce` 依赖内核 Landlock 支持，应在启用 Landlock 的 Linux 环境（或 Linux CI 的专用 job）运行。在 macOS 上两者都会打印「需要 Linux」的提示并退出非零。

## 清理

```bash
make clean                   # 删除 sandbox 可执行文件
rm -rf ~/.ssh ~/project      # 仅在确认不含真实密钥/数据时清理演示诱饵
```

`make test-enforce` 在临时目录内创建诱饵并在退出时自动删除，不会改动真实的 `~/.ssh`。

## 安全说明

- 包装器对**目标命令**降权：先 Landlock 限制文件系统访问，再 seccomp 限制系统调用入口，`execve` 后限制不可撤销；但 `execvp` 之前运行的 `sandbox` 自身不受限制，且只授权了 `/usr`、`/etc` 只读与当前目录读写。
- 不要未经阅读与审计就用来运行任意不可信代码；本实验是教学最小实现，不是通用沙箱产品（没有用户/挂载命名空间、没有资源限额、不限制远端网络目的地）。
- **演示用封禁名单，生产用白名单**：denylist 默认 `SECCOMP_RET_ALLOW`，漏封新系统调用即放行；生产应以画像（LOG/strace）为基础生成白名单（如 runc 默认 profile），并配合 Landlock 等语义层兜底。
- seccomp 只按调用号与参数低 32 位粗筛，不能限制 `connect` 的远端地址；Landlock 网络规则只管本地端口。需要按远端目的地管控时使用网络命名空间/代理（第 15 章）。
- `fflush(NULL)` 保证两层提示在输出被重定向时也不会因 `execve` 丢失；非 root 即可运行，不需要且不建议用 root 执行。
