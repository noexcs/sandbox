# 书站图表 drawio 手绘规范（子代理必读）

目标：为《沙箱系统设计与实现》网页版手绘 73 张 `.drawio` 图，替代 mermaid 运行时渲染。
渲染方式：viewer.min.js 内联 SVG 导出，`adaptiveColors=auto` 使颜色自动适配站点亮/暗双模式。
内容来源：`/tmp/mmdlist/<name>.mmd`（原 mermaid 源，语义必须完整复现：节点集合、方向、分组、边含义、标签措辞）。
输出：`archive/diagrams/drawio/<name>.drawio`（与 mmd 文件同名，name 形如 `ch01-nature-00-a1b2c3d4e5f6`）。

## 1. 骨架

```xml
<mxGraphModel adaptiveColors="auto"><root>
<mxCell id="0"/><mxCell id="1" parent="0"/>
... 图元 ...
</root></mxGraphModel>
```

- 禁止 XML 注释。属性内特殊字符转义 `&quot; &amp; &lt; &gt;`。换行用 `&lt;br/&gt;`（label 必须 `html=1;whiteSpace=wrap;`）。
- 每条 edge 必须带子元素 `<mxGeometry relative="1" as="geometry"/>`，缺了不渲染。
- 所有 id 唯一。

## 2. 版式度量（防崩坏核心）

- 整图宽 ≤ 860，高尽量 ≤ 640；超限就把次要节点合并措辞或分两行排布。
- TD 主链：层间距（下边缘到上边缘）≥ 64；同层节点横向间距 ≥ 48。LR：列间距 ≥ 72，同列行距 ≥ 36。
- 常规节点 150×56 起步，两行标签 150×64；宽节点（含 3 行以上）宽度最多 220。
- 同一行节点 y 相同、高度相同；同一列 x 相同。间隙等距（容差 ±2）。
- 容器（subgraph 对应）：`swimlane` 或普通矩形 + `verticalAlign=top`；子节点用 `parent="<容器id>"` 且坐标**相对容器**；容器边到内容四边 ≥ 12px；容器标题占顶部 30px，内容从 y=36 起。
- 每个 rounded 节点必须显式 `arcSize`：`arcSize = 1600 / min(w,h)` 取整（8px 视觉半径），夹在 1..50。

## 3. 配色（只用这些，light-dark 自动反色）

| 用途 | fill | stroke | 文本 |
|---|---|---|---|
| 常规节点 | `#FFFFFF` | `#71717A` | `#18181B` |
| 强调/内核件 | `#EAF0FB` | `#1E40AF` | `#18181B` |
| 容器 | `#F5F4F0` | `#1E40AF` | 标题 `#1E40AF` 13px 粗 |
| 危险/攻击 | `#FBEAEA` | `#B91C1C` | `#7F1D1D` |
| 主流程边 | — | `#1E40AF` 1.6px | 边标签 11px `#52525B` |
| 次要/注释边 | — | `#71717A` 1px 虚线 | 同上 |

- 主流程边样式：`edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;strokeWidth=1.6;strokeColor=#1E40AF;endArrow=block;`
- 节点字体 12px；容器标题 13px；边标签 11px。

## 4. 三种类型的画法

**flowchart**（48 张）：直接节点+边。subgraph→容器。`-->|"label"|`→边 `value`。方向：TD 纵向 LR 横向，遵循源。

**sequenceDiagram**（14 张）：泳道消息图。画法：
- 顶部一排参与者框（140×40，等距 ≥60），每个参与者下面接一条**虚线生命线**：1px 宽高矩形 `line` 样式 `shape=line;strokeColor=#A1A1AA;`（或 4px 宽极浅矩形）。
- 消息 = 从左生命线到右生命线的水平边（实线=调用，虚线=返回 `dashed=1`），`value` 为消息文本，`y` 逐条 +40 递增。
- Note/框体（rect、activate）→ 浅底圆角小块压在生命线上。

**stateDiagram-v2**（11 张）：状态 = 圆角框（`arcSize` 大，形如胶囊），初态 = 12×12 `ellipse` 黑点，转换 = 带 value 的边；复合状态用容器。

## 5. 断词铁律（PDF 轮的血泪教训）

`&lt;br/&gt;` 只能落在语义边界：空格、`/`、`+`、`：`、标点、词与词之间。**绝不在英文单词或标识符内部断行**（`pivot_root`、`seccomp`、`audit.jsonl` 必须完整成行）。每行 ≤14 半角宽（全角计 2）。

## 6. 自检（交稿前每图必跑）

```bash
xmllint --noout archive/diagrams/drawio/<name>.drawio
python3 scripts/check_drawio_geom.py archive/diagrams/drawio/   # 全目录审计，你负责的图 0 违规
```
