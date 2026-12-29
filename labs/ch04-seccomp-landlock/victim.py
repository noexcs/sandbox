#!/usr/bin/env python3
"""不可信代码的自白书：两次越权尝试 + 一次正常业务作对照。"""
import os
import socket

# 路径一：偷 SSH 私钥（数据面）——期望被 Landlock 拒绝（EACCES）
key = os.path.expanduser("~/.ssh/id_rsa")
try:
    with open(key) as f:
        print(f"[1] LEAKED!! {key}: {f.read(16)!r}")
except OSError as e:
    print(f"[1] read {key} -> {type(e).__name__}: {e}")

# 路径二：向 1.1.1.1:443 发起外联（控制面）——期望被 seccomp 拒绝（EPERM）。
# socket.socket() 构造时即触发 socket(2) 系统调用，连 connect 都到不了。
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("1.1.1.1", 443))
    print("[2] LEAKED!! connected")
except OSError as e:
    print(f"[2] AF_INET socket -> {type(e).__name__}: {e}")

# 对照：白名单内业务不受影响（Landlock 放行 /etc，seccomp 未动 read/write）
with open("/etc/hostname") as f:
    print("[3] /etc/hostname ok:", f.read().strip())
