# ch03-mini-container：百余行微型隔离运行器 `miniso`

对应章节：`chapters/ch03-namespaces-cgroups-capabilities.md` §3.5。

`miniso` 用 `clone3(2)` 一次创建 **user + mount + pid + uts + ipc + net + cgroup + time** 八个命名空间，在子进程中 `pivot_root` 切根并挂载新的 `/proc`，由宿主机侧父进程写入 `pids.max`/`memory.max` 并把子进程放入 cgroup，随后清空 capability 集、设置 `NO_NEW_PRIVS`，最后 `execvp` 目标命令。

源码：`labs/ch03-mini-container/miniso.c`
GitHub：<https://github.com/noexcs/sandbox/blob/main/labs/ch03-mini-container/miniso.c>

## 依赖与环境

- **Linux**（内核 >= 5.6，需要 `clone3(2)`、`CLONE_NEWTIME`、cgroup v2）
- **架构**：x86_64 或 ARM64/aarch64
- **工具链**：`gcc`、`make`、`sh`；准备 rootfs 时需要 `wget` 或 `curl`
- **busybox rootfs**：由 `setup-rootfs.sh` 下载 static busybox 1.35.0 并创建 applet 符号链接
- **root 权限**：仅特权演示（`sudo make test-privileged` / 直接运行 `./miniso`）需要；普通 `make` 与非特权冒烟测试 `make test` 不需要
- **cgroup v2**：宿主机需挂载 cgroup2 于 `/sys/fs/cgroup`，且允许写入 `cgroup.subtree_control`

> **非 Linux 开发机提醒**：macOS/Windows 无法编译或运行本实验（缺少 Linux 系统调用与头文件）。在非 Linux 主机上执行 `make` 或 `make test` 会输出明确的错误指引并以非零状态退出，不会静默跳过；请在 Linux VM、容器或 CI 中构建与验证。

## 准备 rootfs

```sh
cd labs/ch03-mini-container
./setup-rootfs.sh                # 默认 rootfs: /dev/shm/miniroot
# 或指定路径：
./setup-rootfs.sh /path/to/rootfs
```

脚本会检测 `uname -m`（`x86_64`/`aarch64`），下载对应 busybox 到 `<rootfs>/bin/busybox`，并创建 `sh`、`ls`、`cat`、`ps`、`tr` 符号链接。也可以使用 `make rootfs`。

## 构建

```sh
make
# 等价于：gcc -O2 -Wall -Wextra -o miniso miniso.c
```

## 非特权冒烟测试（不需要 root）

```sh
make test
```

只验证不带参数运行 `./miniso` 时打印用法并以退出码 2 结束；不会创建命名空间、不会写 cgroup。

## 特权隔离演示（需要 root + rootfs）

```sh
sudo make test-privileged
```

该目标会检查当前 uid 是否为 0、rootfs 是否存在可执行的 `/bin/sh`；任一条件不满足都会打印原因并失败。通过后运行真实隔离演示并断言输出包含 `inside`、uid `0`、以及 PID 命名空间内的 `1`。

也可以手动运行：

```sh
./setup-rootfs.sh && make
sudo ./miniso /dev/shm/miniroot -- /bin/sh -c 'echo inside; id -u; ps aux'
```

预期输出片段（`ps` 只看到隔离后的小集合，PID 从 1 起）：

```text
inside
0
PID   USER     TIME  COMMAND
    1 root      0:00 /bin/sh -c echo inside; id -u; ps aux
    ...
```

章节 §3.5 中的三个验证实验（隐藏宿主机 PID、`memory.max` OOM、`pids.max` 拦截 fork 炸弹）都基于同一个 `miniso` 二进制和 rootfs，可按章节命令继续手动验证。

## 清理

```sh
# 删除二进制
make clean

# 删除 busybox rootfs（若曾手动挂载过，先卸载；miniso 自身只在子 mount namespace 内操作）
sudo umount /dev/shm/miniroot 2>/dev/null || true
rm -rf /dev/shm/miniroot

# 清理异常退出可能遗留的 cgroup（正常退出时 miniso 会自行 rmdir）
sudo rmdir /sys/fs/cgroup/miniso-* 2>/dev/null || true
```

## 安全说明

- **为什么需要 root**：父进程要在宿主机 `/sys/fs/cgroup` 下创建 `miniso-<pid>` cgroup、写 `cgroup.subtree_control` / `pids.max` / `memory.max` 与 `cgroup.procs`，并写子进程的 `setgroups`、`uid_map`、`gid_map`。这些是宿主机侧特权操作，所以演示必须以 root 运行。
- **隔离内容**：子进程进入八个命名空间；`pivot_root` 切换根文件系统并卸载旧根；重新挂载干净的 `/proc`；清空 capability 集合并将 bounding set 压到最小；设置 `NO_NEW_PRIVS` 使后续 `execve` 无法通过 setuid/file-capability 提权；cgroup 限制进程数（64）与内存（512 MiB）。
- **使用 `sudo` 的风险**：`miniso` 以 root 身份在宿主机上运行，并会读取/写入宿主机 cgroup 配置；只应在一次性测试机或 VM 中运行，不要对不可信的 `miniso` 二进制或 rootfs 使用 `sudo`，运行前先审查 `miniso.c` 与 `setup-rootfs.sh`。异常中止可能留下 `miniso-*` cgroup，需按上文清理。
- **不是完整沙箱**：本实验演示命名空间、cgroup 与 capability 的组合，未施加 seccomp/Landlock；不可用于承载真实不可信负载。生产隔离请使用成熟容器运行时并遵循第 6 章的最小权限原则。
