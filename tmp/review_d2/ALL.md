# 全书内容审阅总览（deepseek 9 组并行 · 2026-12-28）

| 组 | 范围 | 严重 | 中等 | 轻微 | 待核实 | 报告 |
|---|---|---|---|---|---|---|
| G1 | 序言+第1/2/21章 | 1 | 7 | 6 | 1 | [g1.md](tmp/review_d2/g1.md) |
| G2 | 第3/4章 | 4 | 17 | 10 | 2 | [g2.md](tmp/review_d2/g2.md) |
| G3 | 第5/6章 | 3 | 11 | 5 | 2 | [g3.md](tmp/review_d2/g3.md) |
| G4 | 第7/8/9章 | 3 | 15 | 9 | 3 | [g4.md](tmp/review_d2/g4.md) |
| G5 | 第10/11章 | 1 | 9 | 5 | 0 | [g5.md](tmp/review_d2/g5.md) |
| G6 | 第12/13章 | 3 | 8 | 3 | 0 | [g6.md](tmp/review_d2/g6.md) |
| G7 | 第14/15/16章 | 7 | 9 | 2 | 1 | [g7.md](tmp/review_d2/g7.md) |
| G8 | 第17/18章 | 3 | 5 | 6 | 2 | [g8.md](tmp/review_d2/g8.md) |
| G9 | 第19/20章+附录A-E | 5 | 13 | 10 | 6 | [g9.md](tmp/review_d2/g9.md) |
| **合计** | 全书 27 份文稿 ≈1.09M 字符 | **30** | **94** | **56** | **17** | 共 197 条 |

每条 finding 带 文件:行号、原文摘录、修复建议、严重度；审阅全程只读，书稿零改动。

## 严重项速览（30 条，按组）

- **G1** - **位置**：`chapters/ch01-nature-of-sandbox.md:26-27`（相关：第 20 行）
- **G1** - **原文摘录**：`sts = req.urlopen(_MD + b"/latest/meta-data/..."`
- **G1** - **问题说明**：第 20 行 `_MD = base64.b64decode(...).decode()` 得到的是 `str`，第 27 行却把 `_MD` 与 `b"/latest/..."` 相加，在 CPy
- **G1** - **修复建议**：统一为 `str` 或统一为 `bytes`，例如 `role = req.urlopen(...).read().decode().strip()`，再做 `_MD + "/latest/.../
- **G1** - **严重度**：严重
- **G2** - 问题说明：`BPF_JUMP(..., jt, jf)` 的 `jt`/`jf` 分别是条件成立/不成立时跳过的指令数。这里 `jt=0, jf=1` 表示 `arch == AUDIT_ARCH_X86_64` 时
- **G2** - 问题说明：`pivot_root /newroot /newroot/.oldroot` 执行后，新根是原来的 `/newroot`，旧根被挂到**新根下的 `.oldroot`**，即路径应为 `/.oldroot
- **G5** - **位置**：`chapters/ch11-sfi-chromium-sandbox.md:286-297`、`:322-323`、`:342-343`、`:270`、`:363`
- **G5** - **摘录**：`刻意不传：--no-sandbox`
- **G5** - **问题**：Playwright 的 `launch()` 选项 `chromiumSandbox` 默认是 `false`，其源码为 `if (options.chromiumSandbox !== true) 
- **G5** - **修复建议**：Lab 1 的 `p.chromium.launch(...)` 显式传 `chromiumSandbox=True`（两个会话都要，`off` 场景靠额外传 `--no-sandbox` 或 `c
- **G5** - **严重度**：严重
- **G7** - 问题：公开披露的利用链不是通过 `/proc/sys/fs/binfmt_misc/register` 注册解释器，而是把容器内即将被 `runc exec` 执行的二进制（如 `/bin/sh`）替换为 sheba
- **G8** - **位置**：`chapters/ch18-observability-audit-proof.md:154`
- **G8** - **原文摘录**：`operator: "InDAddr"`
- **G8** - **问题说明**：Tetragon 官方 Argument types 文档中，`sock` 类型在 `matchArgs` 下可用的运算符是 `SAddr` / `DAddr` / `SPort` / `DPort
- **G8** - **修复建议**：改为 `operator: "DAddr"`，`values: ["169.254.0.0/16"]`；注释改为 `DAddr / NotDAddr / SPort / DPort / Protoc
- **G8** - **严重度**：严重
- **G8** - **位置**：`chapters/ch18-observability-audit-proof.md:132-134`
- **G8** - **原文摘录**：`"^/usr/bin/", "^/usr/local/bin/"`
- **G8** - **问题说明**：Tetragon 的 `matchBinaries` 运算符为 `In` / `NotIn` / `Prefix` / `NotPrefix` / `Postfix` / `NotPostfix`；
- **G8** - **修复建议**：改用 `operator: "Prefix"`，`values: ["/usr/bin/", "/usr/local/bin/", "/app/"]`（去掉 `^`）；或改为精确路径列表配合 `op
- **G8** - **严重度**：严重
- **G8** - **位置**：`chapters/ch18-observability-audit-proof.md:568, 592, 609, 632`（规则定义见 `:409`）
- **G8** - **原文摘录**：`rec["hash"] = compute_hash(prev, event)`
- **G8** - **问题说明**：`cmd_append` 把 `seq`、`ts_ns`、`collector`、`prev` 放在记录外层，`compute_hash(prev, event)` 只对 `prev` 和用户传入的
- **G8** - **修复建议**：对除 `hash` 外的整条记录做规范化序列化后计算摘要，例如 `compute_hash(prev, {seq, ts_ns, collector, event})`，或把 `ts_ns`、`co
- **G8** - **严重度**：严重
- **G9** - 问题说明：Landlock 网络规则（`LANDLOCK_RULE_NET_PORT`、`LANDLOCK_ACCESS_NET_BIND_TCP`/`CONNECT_TCP`）是 **ABI v4 / Linux 