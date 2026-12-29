/* sandbox.c —— Landlock(路径面) + seccomp(入口面) 双层包装器
 * 编译：make（或 cc -O2 -Wall -Wextra -o sandbox sandbox.c）
 * 运行：./sandbox python3 -E -S victim.py
 * 前提：Linux 5.13+ 且 CONFIG_SECURITY_LANDLOCK=y；目标命令的共享库需位于 /usr、/etc 可读域内 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

#if defined(__x86_64__)
#define EXPECTED_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define EXPECTED_ARCH AUDIT_ARCH_AARCH64
#else
#error "示例仅演示 x86_64/aarch64，其他架构请替换 AUDIT_ARCH_* 常量"
#endif

static void die(const char *m) { perror(m); exit(EXIT_FAILURE); }

static void add_dir(int ruleset, const char *path, __u64 allow)
{
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0)
        die(path);
    struct landlock_path_beneath_attr r = { .allowed_access = allow,
                                            .parent_fd = fd };
    if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH,
                &r, 0))
        die("landlock_add_rule");
    close(fd);
}

static void landlock_setup(void)
{
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
                       LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0)
        die("landlock 不可用（需 5.13+ 且 CONFIG_LANDLOCK=y）");
    printf("[landlock] 内核 ABI v%ld：/usr /etc 只读，当前目录读写，~/.ssh 不在域内\n", abi);

    const __u64 ro = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    /* Landlock 没有 WRITE_DIR 位：在目录内创建/删除由 MAKE_* 与 REMOVE_* 权限表达 */
    const __u64 rw = ro | LANDLOCK_ACCESS_FS_WRITE_FILE
                        | LANDLOCK_ACCESS_FS_MAKE_REG
                        | LANDLOCK_ACCESS_FS_MAKE_DIR
                        | LANDLOCK_ACCESS_FS_MAKE_SYM
                        | LANDLOCK_ACCESS_FS_REMOVE_FILE
                        | LANDLOCK_ACCESS_FS_REMOVE_DIR;
    struct landlock_ruleset_attr rs = { .handled_access_fs = rw };
    int ruleset = syscall(SYS_landlock_create_ruleset, &rs, sizeof rs, 0);
    if (ruleset < 0)
        die("landlock_create_ruleset");
    add_dir(ruleset, "/usr", ro);
    add_dir(ruleset, "/etc", ro);
    add_dir(ruleset, ".",    rw);
    if (syscall(SYS_landlock_restrict_self, ruleset, 0))
        die("landlock_restrict_self");
    close(ruleset);
}

static void seccomp_denylist(void)
{
    /* 结构：0-2 架构门；socket 先查地址族（AF_UNIX 等放行）；
     * 其余封禁项各自 compare+RET；默认 ALLOW（Lab 选择，理由见正文） */
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_ARCH, 1, 0),  /* jt=1 匹配则跳过 KILL；jf=0 不匹配落到 KILL */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),

        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 6),  /* 否→11 */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET,  0, 1),     /* 域按 int 传，低 32 位判断即可 */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),            /* AF_UNIX 等本地族放行 */

        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace,             0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_readv,   0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_writev,  0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup,     0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_enter,     0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_register,  0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { .len = sizeof f / sizeof f[0], .filter = f };
    /* NNP 已在 main 设置；seccomp(2) 路径，3.17 前退回 prctl(PR_SET_SECCOMP,...) */
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) == -1)
        die("seccomp(SECCOMP_SET_MODE_FILTER)");
    puts("[seccomp ] 封禁名单已加载：socket(AF_INET/6)、ptrace、process_vm_*、io_uring_*");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "用法: %s <命令> [参数...]\n", argv[0]);
        return 2;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        die("prctl(PR_SET_NO_NEW_PRIVS)");
    landlock_setup();
    seccomp_denylist();
    fflush(NULL);      /* 重定向 stdout 时也先刷出行缓冲，避免 execve 丢掉两层提示 */
    execvp(argv[1], &argv[1]);
    die("execvp");     /* 演示的 handled 未含 EXECUTE 才不拦 exec；圈定 LANDLOCK_ACCESS_FS_EXECUTE 即可拦 */
}
