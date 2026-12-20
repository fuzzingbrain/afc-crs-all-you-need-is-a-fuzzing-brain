# FBv3 的命令行入口与运行报告

## 1. 从终端进入 FBv3

这一节介绍主命令 `fbv3` 的通用参数，以及如何查看、比较和校验已有结果。范围不包括自动化漏洞发现、利用验证或它们的任务配置。

从仓库根目录开始。以下示例假设已经在项目的 Python 虚拟环境里安装了 FBv3。

```bash
cd v3-agentic-research
source .venv/bin/activate
fbv3 --version
fbv3 --help
```

`fbv3 --version` 显示安装版本，`fbv3 --help` 列出已注册的子命令。`python -m fbv3 --version` 通过当前 Python 调用同一个 [main()](../fbv3/cli.py)。要确认解释器、模块和命令的实际路径，执行以下两条命令。

```bash
python -c 'import sys, fbv3; print(sys.executable, fbv3.__file__)'
command -v fbv3
```

### 1.1 如何读一条命令

下例按运行目录的修改时间从新到旧列出最多 5 条记录。

```bash
fbv3 -q runs runs/ --limit 5 --json
```

从左到右，`-q` 控制日志，第一处 `runs` 是子命令，第二处 `runs/` 是要读取的目录。`--limit 5` 限制返回条数，`--json` 指定输出格式。省略目录时，程序默认读取当前工作目录下的 `runs/`。

| 通用参数 | 作用 |
|---|---|
| `-h`、`--help` | 放在主命令后查看总览，放在子命令后查看该命令的参数，如 `fbv3 view --help` |
| `--version` | 打印简短版本号并退出 |
| `-v`、`--verbose` | 打开调试日志，写在子命令前 |
| `-q`、`--quiet` | 将日志阈值设为 WARNING，写在子命令前。与 `-v` 同用时以 `-v` 为准，命令的正常输出仍会显示 |
| `--profile PROFILE` | 资源档位，可选 `auto`、`standard`、`small`，下表中的命令前后均可写 |

### 1.2 查看已有运行

先用 `fbv3 runs` 找到运行目录。下例中的 `runs/example` 代表你选中的那一次运行。

```bash
fbv3 runs
fbv3 view runs/example
fbv3 summary runs/example
fbv3 view runs/example --html
fbv3 open runs/example --report --print
```

`view` 显示运行概况，`summary` 列出统计和逐项结果。对本地目录执行 [view --html](../fbv3/html_report.py) 会依次写入或覆盖 `report.html` 和 `summary.html`，终端只打印前者的路径。`open --report --print` 只打印已有详细报告的路径，缺页时报错。去掉 `--print` 后，命令会尝试启动浏览器。

方括号表示可省略。下表中的 `--budget` 以分钟为单位，默认 20，生效时要求有限正数。它限制本次命令的处理时间，不改变原运行的预算。实现通过单调时钟在处理过程中检查截止时间，单次读写或最终输出可能越过截止时间。

| 命令与位置参数 | 可选参数 | 作用 |
|---|---|---|
| `version` | `--json` | 默认显示版本、指纹前 12 位、可用的提交信息和 Python 平台。JSON 另含完整指纹及 fastmcp、PyYAML 的版本信息 |
| `runs [directory]` | `--limit N`、`--json` | 只检查直接子目录，按目录修改时间降序列出可读取的运行。默认最多 20 条，0 表示全部 |
| `view run_dir` | `--json`、`--html`、`--report`、`--write`、`--budget MINUTES` | 显示摘要 JSON、输出详细 HTML、打印 Markdown 或保存 Markdown |
| `summary run_dir` | `--json` 或 `--html`、`--budget MINUTES` | 输出统计和明细，或生成 `summary.html`。两个格式选项互斥 |
| `open run_dir` | `--live` 或 `--report`、`--print` | 默认依次查找 `summary.html`、`report.html`、`live.html`。指定页面时只查该页，跳过符号链接 |
| `dashboard [directory]` | `-o FILE.html`、`--output FILE.html`、`--json`、`--budget MINUTES` | 默认在 `runs/` 下写入 `fbv3-dashboard.html`。指定目录后默认写到该目录。`--json` 仍会写页面。收集和渲染共用预算 |
| `compare before after` | `--json`、`--budget MINUTES` | 按传入顺序比较两份结果，读取和比较共用预算。归档会校验并解包到临时目录 |
| `verify-bundle archive` | `--json`、`--budget MINUTES` | 校验归档内的文件，无需解包 |
| `unpack archive` | `-o OUTPUT`、`--output OUTPUT`、`--json`、`--budget MINUTES` | 校验归档并解包到新目录 |
| `sarif run_dir` | `-o OUTPUT`、`--output OUTPUT`、`--all` | 需要含运行记录的 `fbv3.sqlite`。默认写入运行目录下的 `results.sarif`。加上 `--all` 会将未达到报告条件的发现作为复核备注纳入 |

`-o` 和 `--output` 是同一个选项的两种写法。`view` 按 `--json`、`--html`、`--write`、`--report` 的优先级选择一项输出。

**读取本地目录**时，`view` 和 `summary` 不使用 `--budget`。没有数据库时，`view --report` 和 `view --write` 依赖已有的 `report.md`，文件缺失会报错。前者打印内容，后者只打印已有路径。

有数据库时，两个选项都会打开可写的 [Store](../fbv3/store.py)。`--report` 生成 Markdown 并打印。`--write` 调用 [write_markdown()](../fbv3/report.py)，发现证据打包不完整时会拒绝刷新。成功时依次写入 `report.md`、`results.sarif`、`report.html` 和 `summary.html`。这些文件分别写入，中途失败时可能只有部分文件更新。若存在 `report_scan_outcome`，代码还会尝试恢复数据库中的运行状态并删除该元数据。

**当前版本的运行 ID 问题**。有数据库时，[cmd_view()](../fbv3/cli.py) 新建的 Store 没有设置 `run_id`。在仅含一条已结束运行的临时数据库上，`view --write` 写出的 SARIF 中 `runs[0].properties.runId` 为空字符串。单独执行 `sarif` 会先加载最近开始的运行 ID。同样的空 ID 也用于上述状态恢复的更新条件，可能导致运行行未更新而元数据已删除。

[compare](../fbv3/compare.py) 按参数顺序确定前后关系。单份报告内部的项目标识冲突时会报错。两份报告都提供项目标识且值不同，或都能确定上游仓库且仓库不同，也会拒绝比较。比较成功并不保证代码版本、配置和预算一致。

**读取报告归档**时，[view](../fbv3/report_view.py) 和 [summary](../fbv3/summary_ui.py) 使用预算校验和读取归档。以下行为会影响磁盘上的文件。

- `view --html` 和 `view --write` 会[解包](../fbv3/unpack.py)并打印所选文件的路径。缺少 `report.html` 时会生成，缺少 `report.md` 时 `--write` 会报错。
- `summary --html` 会解包并写入 `summary.html`。这些解包操作的预算覆盖校验和提取，后续页面生成没有该时间限制。
- 对 `example.tar.gz`，默认解包到同级的 `example-extracted/`。目标已存在时解包失败。要连续查看多个页面，可先运行一次 `fbv3 unpack example.tar.gz`，再对解包目录执行查看命令。

### 1.3 一条命令在代码里怎么走

以 `fbv3 view runs/example` 为例，按下面的顺序读源码。

1. [pyproject.toml](../pyproject.toml) 把终端命令 `fbv3` 绑定到 `fbv3.cli:main`。__[main__.py](../fbv3/__main__.py) 则负责 Python 模块入口。
2. [cli.py](../fbv3/cli.py) 的 `build_parser()` 注册参数，并把 `view` 绑定到 `cmd_view`。其他子命令还会通过 [commands.py](../fbv3/commands.py) 等模块注册。
3. `main()` 解析参数，交给 `dispatch()` 分发。`cmd_view()` 将文件交给 `archive_view()`，其他路径交给 [report.load()](../fbv3/report.py)。
4. `report.load()` 优先返回能解析为字典的 `result.json`，补充工具信息和当前目录。文件缺失、解析失败、顶层类型不符、报告待刷新或存在活动操作时，它尝试用 SQLite 中开始时间最晚的运行重算摘要。重算会打开可写的 Store，可能初始化表或补写目录元数据。
5. 如果 `report.load()` 返回空字典，命令向标准错误输出 `no run found in <路径>` 并返回退出码 2。

### 1.4 如何核对多次运行的时间和状态

先按 `run_id` 关联同一次运行的文件。重新生成页面可能改变目录修改时间，因此 [runs 的排序](../fbv3/report.py) 不能用来确定运行先后。需要按开始时间排序时，使用 SQLite 的 `runs.started_at` 或事件日志中的 `run_started.ts`。

| 数据来源 | 时间口径 |
|---|---|
| [运行结束时生成的摘要](../fbv3/run.py) | 正常收尾时用 `time.monotonic()` 的差值计算耗时，[报告层](../fbv3/report.py) 将其换算为 `elapsed_minutes`，保留两位小数 |
| [数据库重算的摘要](../fbv3/report.py) | 用 `ended_at` 或当前墙钟时间减去 `started_at`，同样输出 `elapsed_minutes` |
| [进度快照](../fbv3/progress.py) | 有数据库且无其他操作的已结束运行按墙钟起止时间计算 `elapsed_seconds`，保留一位小数。仅从结果文件回退时，使用 `elapsed_minutes × 60` |

例如，运行 `a05fd892f2b84bdba54dca2cac8ea2a5` 的 `events.jsonl` 中，`run_started` 与 `run_ended` 相隔 46,906.164 秒。`progress.json` 记录 46,906.2 秒，`result.json` 记录 768.36 分钟，折合 46,101.6 秒。两份摘要相差 804.6 秒。计时源和采样位置均有差异，现有记录不足以确定各自贡献。跨运行比较应标明时间来源，避免套用固定比例修正。

判断运行是否结束时，核对 `result.json` 的 `status` 和 `end_reason`。`completed` 表示流程结束，待处理数量还需查看摘要。[SARIF 导出](../fbv3/sarif.py) 使用当前 Store 的运行 ID，没有记录运行终态。核对时先检查 ID 是否为空。仅凭空的 `results` 无法区分完成、取消和未完成。

# 第一部分：LG的生成

生成 LG 的所有可控参数：

LG 由 `analysis` 阶段产出，再由 [lg_selection.select()](../fbv3/lg_selection.py) 筛选。任务文件里没有 `targets` 时，LG 来自 agent 的排名候选；写了 `targets` 就用你写的，只做去重，不受 `max_targets` 截断（见下文）。所有键都写在任务 JSON 里，拼错会直接报错，不会退回默认值。

```json
{
  "stages": ["analysis", "integrate", "harness", "directed"],
  "analysis":  {"max_candidates": 20, "timeout_s": 600, "max_rounds": 2, "max_inventory_files": 5000},
  "discovery": {"max_targets": 20, "known_lgs": ""},
  "agents": {"roles": {"program_analyst": {"backend": "codex", "timeout_s": 600, "max_turns": 60}}}
}
```

### 1.5 数量与范围

| 参数 | 默认 | 作用 |
|---|---|---|
| `discovery.max_targets` | 2 | 最终保留的 LG 数上限。`small` 档位压到 1 |
| `analysis.max_candidates` | 8 | 单次分析能提交的候选数上限，超过会被**拒绝**，不是截断。`small` 档位压到 4 |
| `analysis.max_inventory_files` | 5000 | 文件清单的条目数，决定 agent 能看到多大范围的源码 |
| `targets` | 空 | 手写 LG。非空时用它代替 agent 的候选，`max_targets` 不再截断 |

实际目标数是 `min(discovery.max_targets, analysis.max_candidates)`。只调大其中一个没有效果。

### 1.6 会话的时间与轮数

| 参数 | 默认 | 作用 |
|---|---|---|
| `analysis.timeout_s` | 300 | 分析会话和之后每一轮"再选一个"各自的窗口 |
| `analysis.max_rounds` | 2 | 整个分析会话失败后的重开次数，提示词会带上上一次的错误 |
| `agents.roles.program_analyst.timeout_s` / `max_turns` | 600 / 60 | 这个角色的单会话超时和轮数 |
| `agents.roles.program_analyst.backend` / `model` | codex / 空 | 后端和模型，`model` 为空用 CLI 默认值 |

逐个补目标的循环总共最多占整体剩余预算的 10%。连续 2 轮没有产出新入口会提前结束。`analysis.timeout_s` 和角色的 `timeout_s` 都是上限，实际窗口取二者与剩余预算中最小的一个。

### 1.7 去重与复用

| 参数 | 默认 | 作用 |
|---|---|---|
| `discovery.known_lgs` | 空 | 指向上一次运行目录、`selection.json` 或 AGF 的 JSONL。其中的 LG 被当作"已选"，新候选与之重名、共用入口符号或逻辑核心相同就被跳过。项目名不一致会报错 |
| `prebuilt` | 空 | 已有的 fuzz target，同样计入去重的已选名单 |
| `analysis.initial_analysis` | 空 | 上一次完成的程序分析 JSON。源码摘要一致时直接复用，不再开分析会话 |
| `analysis.reuse_completed_analysis` | true | 设为 false 则忽略 `initial_analysis`，强制重新分析 |

去重按顺序检查三项：同名、共用任一入口符号、逻辑核心（`logic_core`）相同。命中的写入 `results/program/selection.json` 的 `skipped`，带原因和重复对象。被数量上限截掉的候选不留记录。

### 1.8 校验不可调的部分

以下检查写在代码里，没有对应的配置项：每处引用的文件和行号必须真实存在且不超过 100 行；函数名必须是真实符号；必须带公开契约的引用；声明"不是公开 API"的候选会被悄悄移出。需要放宽时只能改代码，不要试图靠调参绕过。

### 1.9 怎么确认参数生效

运行后看 `results/program/selection.json`：`max_targets`、`baseline`、`resource_profile` 记录的是实际生效值，`logic_groups` 是保留的，`skipped` 是被去重的。`resource_profile` 为 `small` 时，上表的上限已被压低，即使任务文件里写了更大的数。

## 我预期的LG生成算法

首先LG的定义与结构：

**LG（logic group，逻辑组）是一组指向同一段处理逻辑的函数。一个LG对应一个 harness：它的入口函数（可以有多个）在同一个 harness 里一起调用，后续为它建二进制、做探索。** 一次扫描输出至多 n 个LG。

| 字段 | 含义 | 约束 |
|---|---|---|
| `N` | 逻辑功能的名称，JSON 字段 `name`。是描述功能的短语，如 `MVG vector drawing command parsing`，不是函数名 | 不能等于任何一个入口函数名。工作区目录名由它转换生成，同名时自动加后缀 |
| `E` | 入口函数，JSON 字段 `entry_functions` | 一个或多个，harness 会一起直接调用它们。每个都必须是源码里真实存在的函数 |
| `F` | 这个逻辑的核心处理函数，JSON 字段 `core_functions` | 一个或多个，可以包含必要的前置函数，不严格区分。每个都必须是源码里真实存在的函数 |
| `D` | 描述，JSON 字段 `description` | 为什么危险，为什么选它 |
| `related_file_paths` | 相关文件，字典：键是文件路径，值是该文件在这个LG里的角色（一句话） | 每个路径必须在源码里真实存在。角色是自由文字，代码不验证，详细分析由P2完成 |

例（ImageMagick 的 `FxImage`）：

```json
{
  "name": "FX image expression evaluation",
  "entry_functions": ["FxImage"],
  "core_functions": ["..."],
  "description": "...",
  "related_file_paths": {
    "MagickCore/fx.c": "入口 FxImage 和表达式求值的核心实现",
    "MagickCore/fx.h": "对外声明和类型定义"
  }
}
```

本文档之前使用的"候选""Target""LogicGroup""logic_core"等概念，在目标设计里不再存在，上面这张表是LG唯一的结构。

给定程序P，自然数n，LG生成的系统L输出一个结构化文件，里面是至多n个新LG。缓存里已有的LG只用来去重，不计入n。

L(P):

定义已选LG列表：LG = {}，新增列表 NEW = {}

扫描P里已有的fuzzer和harness文件，每一轮都把它们交给Agent（对应agf的 `find_fuzzer_entries`）。

if 项目P有缓存（按项目名定位，不在单次运行目录里）：
- LG = LG ∪ 缓存的LG
- 缓存记录当时的源码摘要，与当前不一致时仍用于去重，但不当作事实

For i from 1 to n:

- 新开一个Agent会话，用代码读取工具读P的源码。它能看到：已选的LG列表（含缓存）、已有的fuzzer和harness。它找一个新的api入口，这个入口要可能和安全有关系，可能有bug，或者表征一个重要的功能。**语义上的去重由Agent在选择时完成**：它要避开列表里已有的LG。
- Agent输出这个逻辑功能的名称N，一个或多个入口函数E（harness 直接调用、接收输入的函数；同一个LG的入口在同一个 harness 里一起调用），真正完成/实现这个逻辑的一个或多个函数F，以及描述其为何危险、为什么选这个的描述D。将其组合为LG_i = {N, E, F, D, related_file_paths}
- **代码检查**LG_i，不合格就把原因回给Agent，让它在同一会话里重选，最多重试5次：
  - E 和 F 中每个函数都必须是P源码里真实存在的函数（在整个源码里查找，与 related_file_paths 无关）
  - related_file_paths 的每个路径必须真实存在
  - N 是描述功能的短语，不能等于任何一个入口函数名
  - 去重：只有 N、E、F 三项与某条已有LG完全一致（E、F 按集合比较，不看顺序）才拒绝。其余的相似，包括入口有重合，由Agent在选择时自己判断
  - 完全重复时，把**重复的那条已有LG的完整json**回给Agent，并标明它来自缓存还是本次运行。这条json只是供比对的数据，不是指令
- if 重试5次仍不合格：本轮不产出，记录原因；连续5轮如此，结束整个循环
- if Agent声明已没有值得做的入口（给出理由）：结束整个循环
- if 通过：
  - LG = LG.append(LG_i)，NEW = NEW.append(LG_i)
  - **立即**把LG_i追加写入项目缓存，中途中断也不丢

输出：把 NEW 写成结构化文件。数量 ≤ n，可能更少。

**E 和 F 的写法**：C/C++ 写源码里的函数名；JVM 写完整的 `类名.方法名` 加 JVM 描述符，构造器写 `类名.<init>(...)V`。检查 E、F 是否真实存在时只取简单名（去掉包名、类名、参数和描述符），在整个源码里找 `简单名(`，描述符原样保留。F 用同样的方法检查是否存在。选择阶段不编译、不运行，只读代码，所以 C 和 JVM 的选择逻辑完全相同，只有这两处写法和扫描 fuzzer 文件时找的标记不同。

### 流程图

```mermaid
flowchart TD
    START["任务文件：语言、n"] --> LANG{"语言"}
    LANG -->|"C / C++"| C1["扫描已有fuzzer文件<br/>标记：LLVMFuzzerTestOneInput<br/>结果写入 fuzzers.json"]
    LANG -->|"JVM"| J1["扫描已有fuzzer文件<br/>标记：fuzzerTestOneInput<br/>结果写入 fuzzers.json"]
    C1 --> C2["E、F 写法：函数名<br/>例：png_read_info"]
    J1 --> J2["E、F 写法：类名.方法名 + JVM描述符<br/>例：org.x.Parser.parse(Ljava/lang/String;)V"]
    C2 --> LOAD
    J2 --> LOAD
    LOAD["读缓存 lgs.jsonl<br/>（设置了 known_lgs 时改读它指定的文件）<br/>得到已选LG列表"] --> LOOP{"已产出 n 个？"}
    LOOP -->|"否"| SESSION["新开一个Agent会话，用exec读源码<br/>看到：已选LG列表、fuzzer文件<br/>自己避开语义上重复的LG"]
    LOOP -->|"是"| OUT
    SESSION --> SUBMIT{"submit_lg 提交了什么"}
    SUBMIT -->|"null + 理由：没有值得做的入口"| OUT
    SUBMIT -->|"一个LG"| CHECK{"代码检查<br/>1. E、F 中每个函数在源码里存在<br/>2. related_file_paths 每个路径存在<br/>3. N 不等于任何入口函数名<br/>4. N、E、F 不与某条已有LG完全一致"}
    CHECK -->|"通过"| SAVE["追加到已选列表<br/>并立即写入缓存 lgs.jsonl"]
    SAVE --> LOOP
    CHECK -->|"不合格，已重试少于5次"| FEED["把原因回给Agent<br/>完全重复时附那条LG的json"]
    FEED --> SUBMIT
    CHECK -->|"不合格，重试5次用尽"| MISS["本轮不产出，记录原因"]
    MISS --> QUIET{"连续5轮无产出？"}
    QUIET -->|"否"| LOOP
    QUIET -->|"是"| OUT
    OUT["输出：本次新选出的LG<br/>写入 results/program/selection.json<br/>数量不超过 n"]
```

LG 的字段：N = `name`（功能描述短语），E = `entry_functions`，F = `core_functions`，D = `description`，以及 `related_file_paths`。

图中的左右两条路径只在开头不同：扫描 fuzzer 文件时找的标记，以及 E、F 的写法。从读缓存开始，C 和 JVM 走完全相同的循环。

F 是这个逻辑的核心处理函数，可以包含必要的前置函数，不做严格区分。

不再做整体分析：每一轮的Agent各自读源码，不生成概览、组件、输入面、构建说明这份总览。

不做公开API契约的代码检查：是否选公开、受支持的入口，靠提示词引导Agent。

语言由任务文件写明，不再从分析结果里取。

不单独为这个循环设时间预算：目前没遇到预算不够的情况，需要时再加。

`discovery.known_lgs` 是可选的覆盖项（原 `lg_baseline`）：指向另一份缓存或旧结果文件时，用它代替默认的缓存路径，其中的LG只用于去重。

Agent 的工具保留 `exec`（在工作区容器里执行 shell 命令，`/src` 只读）和一个提交LG的工具 `submit_lg`。

缓存按项目名存放在仓库之外，不进git，每次运行自动读取，不需要在任务文件里指路径（沿用策略文件 `~/.local/share/fbv3/policies/` 的约定）：

- `~/.local/share/fbv3/lg_cache/<项目名>/lgs.jsonl`：一行一个LG，选出一个就立即追加写入。
- `~/.local/share/fbv3/lg_cache/<项目名>/fuzzers.json`：已找到的fuzzer文件（相对源码根目录的路径），每次扫描后覆盖。

本版本的缓存只记录LG本身（`N`、`E`、`F`、`D`、`related_file_paths`）和已找到的fuzzer文件，只用于去重。不区分引擎、sanitizer、源码版本、harness 是否建成：缓存里有的入口一律视为已选过。这些差异留到后续版本处理。
