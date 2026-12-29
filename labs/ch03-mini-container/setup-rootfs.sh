#!/bin/sh
# 构建 miniso 使用的最小 busybox rootfs。
# 用法: ./setup-rootfs.sh [rootfs路径]    默认 /dev/shm/miniroot
set -eu

ROOTFS=${1:-/dev/shm/miniroot}

if [ "$(uname -s)" != "Linux" ]; then
    echo "ERROR: setup-rootfs.sh prepares a Linux busybox rootfs for miniso; detected host '$(uname -s)'." >&2
    echo "       Run this on Linux (x86_64 or aarch64)." >&2
    exit 1
fi

case "$(uname -m)" in
    x86_64|amd64)
        ARCH=x86_64
        ;;
    aarch64|arm64)
        ARCH=aarch64
        ;;
    *)
        echo "ERROR: unsupported architecture '$(uname -m)' (supported: x86_64, aarch64)." >&2
        exit 1
        ;;
esac

URL="https://busybox.net/downloads/binaries/1.35.0-${ARCH}-linux-musl/busybox"

mkdir -p "$ROOTFS/bin" "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/etc"

# 关键：pivot_root(2) 要求 new_root 本身是挂载点，且不能与当前根是同一个挂载，否则返回 EINVAL。
# rootfs 放在 tmpfs 的 /dev/shm 并在其上做 bind mount（MS_BIND|MS_REMOUNT）形成独立挂载点，
# 正是为了满足"独立挂载点"这一条件（并非因为要"换文件系统"）。
echo "Downloading busybox (${ARCH}) to $ROOTFS/bin/busybox ..."
if command -v wget >/dev/null 2>&1; then
    wget -qO "$ROOTFS/bin/busybox.tmp" "$URL"
elif command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$ROOTFS/bin/busybox.tmp" "$URL"
else
    echo "ERROR: need wget or curl to download busybox." >&2
    exit 1
fi
mv "$ROOTFS/bin/busybox.tmp" "$ROOTFS/bin/busybox"
chmod +x "$ROOTFS/bin/busybox"

for applet in sh ls cat ps tr; do
    ln -sf busybox "$ROOTFS/bin/$applet"
done

echo "Rootfs ready at $ROOTFS"
echo "Next: make && sudo ./miniso $ROOTFS -- /bin/sh -c 'echo inside; id -u; ps aux'"
