#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdint.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <stddef.h>
#include <linux/capability.h>

/* 只填到 tls 字段即 VER0（64 字节），所有支持 clone3 的内核（5.3+）都接受该尺寸。
   clone3 允许传更大的 size：只要超出内核已知范围的尾随字节全为 0，旧内核照常接受；
   若尾随字节非 0（例如带上内核还不认识的 cgroup 字段值），才返回 E2BIG（不是 EINVAL）*/
#define CA_SIZE ((size_t)(offsetof(struct miniso_clone_args, tls) + sizeof(uint64_t)))

#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif
#ifndef CLONE_NEWUTS
#define CLONE_NEWUTS 0x04000000
#endif
#ifndef CLONE_NEWIPC
#define CLONE_NEWIPC 0x08000000
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWPID
#define CLONE_NEWPID 0x20000000
#endif
#ifndef CLONE_NEWNET
#define CLONE_NEWNET 0x40000000
#endif
#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif
#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x00001000
#endif

/* 手工对齐内核 struct clone_args 布局，避免依赖较新 glibc 头；改名避免与
   较新 libc <sched.h> 自带的 struct clone_args 定义冲突。 */
struct miniso_clone_args {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal;
    uint64_t stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};

#define STACK_SZ (1 << 20)
static struct {
    const char *rootfs;
    char **argv;
    int rd;                   // 握手：等父进程写完 uid/gid 映射再放行
} G;

static int write_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) { fprintf(stderr, "open %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n < 0 ? -1 : 0;
}

static void drop_all_caps(void) {
    for (int c = 0; c <= CAP_LAST_CAP; c++)
        prctl(PR_CAPBSET_DROP, c, 0, 0, 0);          // 永久压窄 bounding set
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2] = {{0}, {0}}; // 其余集合全部清零
    if (syscall(SYS_capset, &h, d) < 0) perror("capset");
}

static int child_main(void) {                         // 子进程：等映射 -> 切根 -> 降权
    char c; if (read(G.rd, &c, 1) != 1) { perror("read"); _exit(1); }
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) { perror("private"); _exit(1); }
    if (mount(G.rootfs, G.rootfs, NULL, MS_BIND | MS_REC, NULL)) { perror("bind"); _exit(1); }
    /* 清掉 /dev/shm 上可能的 noexec，否则 pivot 后无法 exec busybox/hog。
       <sys/mount.h> 没有 MS_EXEC 这个标志；MS_BIND|MS_REMOUNT（2.6.26+）会用
       本次传入的标志替换挂载点的 per-mount 标志，不传 MS_NOEXEC 即清掉它 */
    if (mount(G.rootfs, G.rootfs, NULL, MS_BIND | MS_REMOUNT, NULL))
        perror("remount exec");                      // 清不掉时后续 exec 自会报 EACCES，告警不致命
    if (chdir(G.rootfs)) { perror("chdir"); _exit(1); }
    mkdir(".oldroot", 0700);
    if (syscall(SYS_pivot_root, ".", ".oldroot")) { perror("pivot_root"); _exit(1); }
    if (chroot(".") || chdir("/")) { perror("chroot"); _exit(1); }
    umount2("/.oldroot", MNT_DETACH);                 // 旧根从挂载树消失
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL))
        perror("mount proc");                          // 新根下挂干净 proc
    sethostname("sandbox", 7);
    struct rlimit rl = { 64, 64 }; setrlimit(RLIMIT_NPROC, &rl);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) perror("nnp");
    drop_all_caps();
    execvp(G.argv[0], G.argv);
    perror("execvp"); _exit(127);
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "用法: %s <rootfs> -- cmd [args...]\n", argv[0]); return 2; }
    G.rootfs = argv[1];
    G.argv = argv + 3;
    char cg[256], path[512], buf[64];
    snprintf(cg, sizeof cg, "/sys/fs/cgroup/miniso-%d", (int)getpid());
    mkdir(cg, 0755);
    write_file("/sys/fs/cgroup/cgroup.subtree_control", "+pids +memory +cpu");
    snprintf(path, sizeof path, "%s/pids.max", cg);   write_file(path, "64");
    snprintf(path, sizeof path, "%s/memory.max", cg);  write_file(path, "536870912");

    int p[2]; if (pipe(p)) { perror("pipe"); return 1; } G.rd = p[0];
    void *stk = mmap(NULL, STACK_SZ, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stk == MAP_FAILED) { perror("mmap"); return 1; }
    struct miniso_clone_args a = {
        .flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS |
                 CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWCGROUP | CLONE_NEWTIME,
        .exit_signal = SIGCHLD,
        .stack = (uint64_t)(uintptr_t)stk + STACK_SZ,
        .stack_size = STACK_SZ,
    };
    pid_t pid = syscall(SYS_clone3, &a, CA_SIZE);
    if (pid < 0) { perror("clone3"); return 1; }
    if (pid == 0) return child_main();                // 子进程走另一条路径

    snprintf(path, sizeof path, "%s/cgroup.procs", cg);   // 父侧：放入受限 cgroup
    snprintf(buf, sizeof buf, "%d", pid); write_file(path, buf);
    snprintf(path, sizeof path, "/proc/%d/setgroups", pid); write_file(path, "deny");
    snprintf(path, sizeof path, "/proc/%d/gid_map", pid);
    snprintf(buf, sizeof buf, "0 %d 1\n", (int)getegid()); write_file(path, buf);
    snprintf(path, sizeof path, "/proc/%d/uid_map", pid);
    snprintf(buf, sizeof buf, "0 %d 1\n", (int)geteuid()); write_file(path, buf);
    close(p[0]); write(p[1], "go", 2);                // 放行子进程
    close(p[1]);

    int st; waitpid(pid, &st, 0);
    char rm[512]; snprintf(rm, sizeof rm, "rmdir %s", cg); if (system(rm)) {}
    if (WIFSIGNALED(st)) { fprintf(stderr, "子进程被信号 %d 杀死\n", WTERMSIG(st)); return 137; }
    return WEXITSTATUS(st);
}
