# D2 转换规约（v2 指南铁律 · 子代理必读）

把指定的 mermaid 源（`/tmp/mmdlist/<name>.mmd`）逐个重写为 D2 文件（`diagrams/d2/<name>.d2`，同名同目录一对一）。

## 硬约束（违反任一 = 不合格）

1. **信息密度**：单图 ≤9 个核心节点、≤3 层嵌套。mermaid 超过 9 节点时，按"宏观优先"聚合次要节点为一个分组节点，细节移到正文（正文已有，勿担心丢失）。sequenceDiagram / stateDiagram 转成**分层有向图**表达（D2 无原生时序/状态图）：时序参与者=节点，消息=带序号标签的边（`1:` `2:`）；状态机的环用节点+回边表达。
2. **竖排优先**：顶层 `direction: down`；横向并列 ≤4 列。ELK 下若被横排成一行，用容器 `grid-columns: N` 或隐形边（`A -> B: { style.stroke-width: 0; style.stroke: transparent }`）强制分层。
3. **短标签**：节点标签只放核心名词 4–10 字、最多 2 行（用 `\n` 分行）。mermaid 里整句解释**删掉**（正文有）。边的标签可保留 ≤8 字关键短语。
4. **3 色**：默认中性（不写 style）；安全边界/隔离层 `style.stroke: "#2563EB"; style.stroke-dash: 4; style.stroke-width: 2`；攻击/逃逸/高危 `style.stroke: "#DC2626"; style.stroke-width: 2`。禁止其它颜色、禁止填充色块。
5. **语义保真**：节点间**边的方向与连接关系**必须与 mermaid 源一致（谁→谁）；仅允许"多节点聚合成一个"与"标签缩短"，不允许改方向、增删语义边（隐形辅助边除外）。

## 编译与自检（必须执行，产物要绿）

```bash
d2 --layout=elk --theme=0 diagrams/d2/<name>.d2 /tmp/d2check_<name>.svg   # 必须 exit 0
grep -o 'width="[0-9]*" height="[0-9]*"' /tmp/d2check_<name>.svg | head -1  # 宽必须 ≤900（页面会 max-width:100% 缩放，但别超 900 以免字号缩水）
```
每张图两条都过才算完成；失败就改到过。全批完成后跑一次 `python3 scripts/build_d2.py` 确认 0 失败。

## 报告格式
每图一行：`<name> | 节点数 | 编译 | 尺寸`。
