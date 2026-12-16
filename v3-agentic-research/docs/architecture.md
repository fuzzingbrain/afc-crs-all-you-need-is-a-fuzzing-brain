# FBv3 运行架构全解（含坑清单）

> 写于 2026-12-16，对应提交 `47eb4c2` 之后的工作区（含"逐个选目标"的改动，尚未提交）。
> 内容来自静态读代码，加上一次 18 小时 ImageMagick 运行的前 30 分钟实测。
> 标记约定：**[V]** = 在代码或运行产物里亲眼确认；**[I]** = 推断，没有直接证据。
> 路径前缀 `fbv3/` = `v3-agentic-research/fbv3/`。
> 图用 Mermaid 写，GitHub 和多数 Markdown 预览会直接渲染；ASCII 图在任何地方都能看。

---

## 目录

1. 一句话概括与术语
2. 总体架构
3. 一次扫描的时间线与预算
4. 各阶段详解
5. 单个 LG 的探索引擎（最核心）
6. 并行调度器：补位、让位、延长
7. 执行底座：容器、fuzzer、覆盖率、agent 会话
8. 数据与目录
9. 续跑与恢复
10. JVM 路径，以及它和原生路径的差别
11. 配置速查
12. **坑清单**
13. 监控建议

---

## 1. 一句话概括与术语

FBv3 对一个程序做「分析 → 构建 → 写 harness → 并行 fuzz + agent 辅助探索 → 复核崩溃 → 出报告」的整条流水线。LLM agent 负责理解代码、写 harness、提假设、写 PoC、复核；fuzzer 负责大量执行；覆盖率把两者连起来。

| 术语 | 含义 |
|---|---|
| **LG**（logic group） | 一个独立的 fuzz 目标：一个入口函数 + 它的 harness + 它的二进制。一次扫描通常有多个 LG，每个 LG 有自己的工作区目录 `lg/<name>/`、自己的全局 fuzzer、自己的 agent 会话 |
| **VH**（vulnerability hypothesis） | finder 提出的"这里可能有漏洞"的假设，有一条状态流水线 |
| **role** | agent 的角色：`program_analyst`、`integrator`、`researcher`、`harness`、`reviewer`、`mapper`、`seed`、`finder`、`verifier`、`poc`、`fp_seed`、`breaker`、`triager` 等。每个角色有自己的超时和轮数上限 |
| **breaker** | 专门去"突破覆盖率瓶颈"的角色：找一个已可达但没走过的分支，构造能走过去的种子或变异器 |
| **plateau / 让位（handoff）** | 一个 LG 被证明已经没有东西可找时，把自己的并行名额让给排队中的下一个 LG |
| **wave（批）** | 并行宽度 N 时，M 个 LG 分成 ceil(M/N) 批 |

---




# 1. LG的生成

输入：程序本身（一个源码目录，不改动它）

第一步：**列清单。** 扫描源码，生成一份文件清单（`results/program/inventory.json`），按"文档、fuzz 相关、头文件、源文件"排序，每个模块都留代表文件，防止某个大目录把后面的公开接口挤掉。清单数量由 `analysis.max_inventory_files`（默认 5000）限制。

第二步：**开第 1 个会话，分析整个程序。** 角色 `program_analyst`，只有 `exec`（在工作区里读代码）和 `submit_program_analysis` 两个工具。它要提交：
- 概览、主要组件、外部输入面（每项都要带源码引用）、构建说明、已有的 fuzzer；
- 一份排好序的**候选入口**，每个候选包括：函数名、它吃什么输入、调用路径、前置条件、为什么选它、公开契约（这个函数确实是对外支持的 API）、API 约束。

第三步：**校验，不合格就打回。** `validate()` 逐项检查：
- 每一处引用的文件和行号必须真实存在，范围不超过 100 行；
- 函数名必须是真实符号，引用的那几行里要能搜到 `函数名(`；
- 必须有公开契约的引用；重名的拒绝；
- 声明自己"不是公开 API"的候选被**悄悄**移到排除列表；
- 候选数超过 `analysis.max_candidates`（本次 30）是**拒绝**，不是截断。

校验不过，错误原文回给 agent，同一个会话里重交；整个会话失败则最多再开一次（`analysis.max_rounds`，默认 2），提示词里带上上一次的错误。

第四步：**一个入口一个会话，补到目标数。** 目标数 = `min(discovery.max_targets, analysis.max_candidates)`（本次 20）。第 1 个会话给了几个由它自己定（本次 10 个）。不够时循环：
1. 把概览和**已选名单**写到 `/ws/state/program-analysis-base.json`；
2. 开一个**新会话**，工具只有 `exec` 和 `submit_program_candidate`，提示词里列出已选的每个函数和它的入口；
3. 它只能再选**一个**，工具当场检查：函数名重复、或与已选的任何一个共用入口符号，直接拒绝；
4. 选定就立刻保存，会话关闭；
5. 它也可以提交 `null` 并给出至少 40 字的理由，表示没有更值得做的了，循环结束；
6. 连续 2 轮没有产出新入口，也结束。

整个第四步的总时间不超过整体剩余预算的 10%，每轮自己的窗口是 `analysis.timeout_s`。同一时刻只有 1 个会话。

第五步：**选出最终的 LG。** `lg_selection.select` 按排名顺序过一遍，跳过三类：同名、与前面某组共用任何入口符号、逻辑核心相同。到 `discovery.max_targets` 为止。结果写 `results/program/selection.json`，包括 `logic_groups`（选中的）和 `skipped`（被跳过的及原因）。**被数量上限截掉的候选没有记录。**

输出：一组 LG，每个是「入口函数 + 描述 + entries」。下一步是给每个 LG 做构建和写 harness（integrate / harness 阶段）。

> 回：这一节我按你写的"输入 / 第几步"格式填的，内容都来自 `program_analysis.py`、`lg_selection.py`、`tools/server.py` 和这次运行里实际看到的行为（先 10 个，再逐个补到 20 个）。你的标题用的是一级 `#`，其他章节是二级 `##`，而且编号和下面"## 1. 一句话概括"重复了，我没动你的写法，你定要不改。其他章节要不要也改成这种"输入 → 一步一步"的写法，你说了算。

## 2. 总体架构

```mermaid
flowchart TB
    CLI["fbv3 CLI<br/>cli.py: scan / resume / triage / recover ..."] --> TASK["Task<br/>config.py: 一份 JSON 描述全部配置<br/>resources.py: standard / small 档位"]
    TASK --> RUNNER["Runner._run<br/>run.py: 阶段编排、整体截止时间、信号、存储守卫"]

    RUNNER --> POOL["AgentPool<br/>runtime/pool.py<br/>选后端、限速退避、拒绝处理<br/>无全局并发上限"]
    RUNNER --> STORE["Store<br/>store.py: SQLite(WAL) + events.jsonl<br/>progress.json / live.html"]
    RUNNER --> SBX["沙箱<br/>sandbox/: Docker 工作区、构建、容器资源参数"]

    POOL --> SESS["Session<br/>runtime/session.py<br/>起 claude / codex / 本地模型子进程<br/>MCP 工具服务器 tools/server.py"]
    SESS --> TOOLS["submit_* / exec / build_harness /<br/>smoke_test / reach_probe ..."]
    TOOLS --> SBX

    RUNNER --> S1["policy"] --> S2["analysis"] --> S3["integrate"] --> S4["harness"] --> S5["directed"] --> S6["triage"] --> REP["report / finalize"]

    S5 --> SCHED["_run_parallel_groups<br/>并行调度器"]
    SCHED --> L1["DirectedRun · LG 1"]
    SCHED --> L2["DirectedRun · LG 2"]
    SCHED --> LN["DirectedRun · LG N"]
    L1 --> FZ["全局 fuzzer (libFuzzer/AFL++)<br/>fuzz/fuzzer.py"]
    L1 --> COV["覆盖率导出 (LLVM)<br/>fuzz/coverage.py"]
    L1 --> RULES["共用规则<br/>exploration.py"]
    SCHED --> RULES
```

三条贯穿全局的原则 **[V]**：

- **一次扫描一个整体墙钟截止时间。** `--budget` 从 CLI 启动那一刻开始计时，包括 preflight、镜像构建、源码快照（`cli.py` 的 `started`）。
- **所有 agent 会话都经过同一个 `AgentPool`。** 现在池本身不限制并发，并发只由每个 LG 的角色槽位决定（见 §5）。
- **SQLite 是事实来源，`events.jsonl` 只是镜像。** 监控请看事件，核对请看库。

---

## 3. 一次扫描的时间线与预算

### 3.1 阶段顺序

```mermaid
flowchart LR
    A["prelude<br/>镜像 pin、源码快照、语言判定"] --> P["policy<br/>(可选)"]
    P --> AN["analysis<br/>分析整个程序、选入口"]
    AN --> I["integrate<br/>让源码可构建"]
    I --> H["harness<br/>每个入口写 harness、审查、构建、冒烟"]
    H --> D["directed<br/>N 个 LG 并行探索"]
    D --> T["triage<br/>复核崩溃，所有 LG 串行"]
    T --> F["_finish<br/>打包、报告"]
```

`integrate` 和 `harness` 在批量模式里是同时开始的（真实运行里同一秒启动 **[V]**）。`triage` 不在 `stages` 列表里，是 `triage.enabled` 开关，在 directed 之后执行 **[V]**。

### 3.2 预算怎么切（以 `--budget 1080` 即 18 小时为例）

```
CLI 启动 ─────────────────────────────────────────────────────────────  deadline = +64800s
│ preflight │ analysis │ integrate+harness            │ directed 探索                  │ triage │
│           │          │ ← 最多约占剩余的一半 →        │ ← 至少剩余的一半 →              │ 600s   │
                                                      ↑                               ↑
                                           improvement_deadline                exploration_deadline
```

| 量 | 公式 | 来源 |
|---|---|---|
| 整体截止 | `now + wall_time_seconds`（`--budget` 分钟） | `cli.py` [V] |
| harness 阶段结束线 | `deadline − min(剩余/2, duration_seconds + triage_reserve)` | `harness/pipeline.py:48-58` [V] |
| 探索结束线 | `deadline − min(triage.reserve_seconds, 剩余/2)`，默认 reserve=600s | `run.py:367-374` [V] |
| 单个 LG 的份额 | `min(duration_seconds, (end − now) / turns)`，`turns = waves − index // width` | `exploration.share_seconds` [V] |
| 动态延长 | 最后一个 LG 拿到槽位后，所有正在跑的 LG 的截止时间延长到 `end` | `run.py release_idle_time` [V] |

要点：

- `improvement_deadline` 在 harness **开始时只算一次**，用当时的剩余时间 [V]。一旦第一个目标可用，harness 的截止线收紧到它 [V]。
- `--budget` 不带 `--duration` 时，`directed.duration_seconds` 被设成同一个秒数，即每个 LG 的上限 = 整个预算 [V]。
- triage 的 600 秒窗口**由所有 LG 共享**，不是每个 LG 一份 [V]。

### 3.3 一个真实参照（旧串行版本，仅供数量级参考）

`runs/imagemagick-qwen-20261215-084320`，预算 43200 秒：analysis 约 5 分钟、integrate 约 11 分钟、harness 约 12 分钟，directed 从约 1 小时开始，两个 LG 串行各约 2 小时，总共只用了 16088 秒就以 `completed` 结束 [V]。**这是旧代码的时间线，不能当作当前并行行为的证据。**

---

## 4. 各阶段详解

### 4.1 policy（可选）

一个 `policy_analyst` 会话，输出 `results/policy/derivation.json`。状态不是 completed 时，整个 run 标为 incomplete，但**后续阶段继续跑** [V，`run.py:600-606`]。

### 4.2 analysis：分析整个程序，选入口

选目标只有一种做法：**一个入口一个会话，选完就关，再开新会话选下一个**，同一时刻只有 1 个会话。这是借鉴 agf 的 discovery（每轮一个会话，只提议一个新目标，看得到之前已选的）。

- **第 1 个会话**分析整个程序，产出概览、组件、输入面、构建说明，以及它认为值得做的候选。**它提交几个由它自己定**（`analysis.max_candidates` 只是上限，超过会被拒绝，不是截断）[V]。
- **之后每个会话**只负责再选一个，直到凑够 `min(discovery.max_targets, analysis.max_candidates)` 个，或某个会话声明没有了。

```mermaid
sequenceDiagram
    participant R as program_analysis.run
    participant S1 as 会话 1 (整体分析)
    participant Sk as 会话 k (k≥2)
    participant W as 工作区 /ws/state
    R->>S1: 分析整个程序，提交概览 + 候选
    S1-->>R: program_analysis.json (含若干候选)
    loop 直到凑够 min(max_targets, max_candidates)
        R->>W: 写 program-analysis-base.json (概览 + 已选名单 taken)
        R->>Sk: 新会话；提示词带已选名单；工具只有 exec + submit_program_candidate
        alt 提交一个新候选
            Sk-->>R: program_candidate.json {candidate}
            R->>R: 追加到候选列表，立即保存
        else 声明没有了
            Sk-->>R: program_candidate.json {exhausted, reason}
            R->>R: 结束选择
        else 没提交或重复
            R->>R: failures += 1 (连续 2 次则结束)
        end
    end
```

关键细节：

- 新工具 `submit_program_candidate(candidate | null, reason)` 在 `tools/server.py`。它用基础分析校验候选，**重复函数名、或与已选候选共用任何入口符号都会被当场拒绝**，不用等到后面 `lg_selection` 才发现。
- 不提交候选而声明"没有了"，必须给出至少 40 字符的理由，避免偷懒。
- 整个"逐个选"阶段总时间不超过整体剩余预算的 10%；每一轮自己的窗口是 `analysis.timeout_s`。
- 用户用 `--function` 显式指定的目标不走这一步。复用旧分析（`reuse_completed_analysis`）命中时也不走。
- **本地模型后端没有覆盖**：`runtime/local_worker.py` 的终止提交表里没有这个新工具 **[V]**，在 Claude 或 Codex 后端上无影响。

之后 `lg_selection.select` 按排名取前 `discovery.max_targets` 个，丢弃重名、共用入口、同一逻辑核心的，写 `results/program/selection.json` [V]。

### 4.3 integrate

最多 `integrate.max_rounds`（默认 4）轮 `integrator` 会话，产出一份 bash 构建配方，在 OSS-Fuzz base-builder 镜像里构建。门检：被插桩的函数数、守卫数（`min_guards_per_function`=3）、入口可达。必需构建 = address + coverage + `harness.sanitizers` [V]。

### 4.4 harness（批量路径）

```mermaid
flowchart TB
    G["每个目标一个生成会话，<b>同时进行</b>（harness.parallelism，默认 10）<br/>首轮含 research，可复用分析里的 API 约束"] --> B["按 max_per_build 分组<br/>组内路径和二进制必须各不相同"]
    B --> R["integrator 出组配方<br/>common + 每目标一个 link 块<br/>每个 link 在子 shell 里，失败互不影响"]
    R --> C["编译 address<br/>smoke 冒烟 smoke_seconds(=180s)"]
    C --> V["编译 coverage<br/>reviewer 审查：函数是否被插桩、入口可达"]
    V --> OK{"通过?"}
    OK -- 是 --> U["accepted / accepted_unreviewed / gate_only / integrated"]
    OK -- 否 --> FX["修复：重生成下一版 (revision)<br/>最多 harness.max_rounds=4"]
    FX --> G
    C -- "source 失败" --> FX
    C -- "link/common 失败" --> R
```

事件：`batch_recipe`、`batch_build`、`batch_result`（每个目标一条）、`harness_generate`（并行写）、`harness_smoke`（并行冒烟的计划）[V]。

**冒烟怎么在不撑爆内存的前提下并行（`harness/smoke_pool.py`）**

冒烟是 libFuzzer 跑 `smoke_seconds`（默认 180）秒，必须等满，且逐个跑会让整台机器空等。现在它们同时跑，有两层内存保护：

1. **每个冒烟一个独立容器**（`docker run --rm`，同一个工作区镜像），各有自己的内存上限 `--memory=cap --memory-swap=cap`、`--cpus`、`--network none`，工作区只读挂载，只有 `logs` 可写。一个跑飞的 harness 只会杀掉它自己的容器，不会连累别的冒烟，也不会让共享工作区里的 agent 命令被内核 OOM 杀掉。
   - `cap = ceil(directed.rss_limit_mb / 0.75)`，这样 `docker.rss_limit` 给每个冒烟的 RSS 上限和单独跑时一样（本次是 1800 MB → 2400 MB）。
2. **按机器内存做准入控制**（`Admission`）。一个新冒烟要等到下面两条都满足才能启动：
   - 正在运行的各容器上限之和 + 新的上限 ≤ 预算；预算 = `smoke_memory_mb`，或自动取 `min(/proc/meminfo 的 MemAvailable, Docker 引擎的总内存) × 50%`；
   - 此刻主机实际可用内存 ≥ 新上限 + 2 GB 余量。
   - 无论如何总允许至少 1 个在跑，否则没有东西能结束。
   - 同时数还要 ≤ `smoke_parallelism`、≤ 目标数、≤ CPU 核数 ÷ 每个冒烟的核数。

**上限不是占用。** 在这台机器上用上次运行真实编译出的 ImageMagick harness 实测：3 个冒烟并行跑 20 秒，墙钟总共 22 秒（串行要 60 秒以上），每个容器实际占用 279–471 MiB，而上限是 2400 MiB，只用了 12%–20%。所以按上限算预算是偏保守的：50 GB 机器上能同时跑约 9 个，实际占用只有几 GB。
内存信息读不到时（非 Linux、远程 Docker），自动预算退化为 1 个，也就是退回到以前串行在共享工作区里跑。small 档位直接强制 1。冒烟判定：边数 < `min_edges`(20) 为 dead；速度 ≤ `min_exec_s`(10) 为 slow；dead 不通过，slow 和 ok 通过 [V]。

### 4.5 directed

对每个可用 LG 跑 `DirectedRun`，由并行调度器（§6）编排，单个 LG 的引擎见 §5。

### 4.6 triage

所有 LG 探索结束后，**串行**对每个已完成的 LG 做 `TriageStage`，用整个 run 的截止时间 [V，`run.py:487-505`]。每个发现的流程：

```mermaid
flowchart LR
    A["原输入重放一次"] --> B{"复现?"}
    B -- 否 --> NR["not_reproduced"]
    B -- 是 --> C["crash_auditor<br/>路径审计"]
    C --> D["稳定性重放<br/>replay_attempts=3"]
    D --> E["上游已有 issue 查询"]
    E --> F["triager 出最小复现"]
    F --> G["production_reviewer"]
    G --> H["security_reviewer"]
    H --> ST["confirmed / duplicate / needs_review / unstable ..."]
```

产物在 `results/findings/<lg>-<signature>/`：`triage.json`、`path_audit.json`、`replays/`、`reproducer/`、`reproduce.sh`、`security_impact.json` 等 [V]。窗口不够时，当前发现标为 `needs_review`，run 标 incomplete，**排在后面的发现根本不会开始** [V]。

---

## 5. 单个 LG 的探索引擎（`directed/loop.py`）

### 5.1 生命周期

```mermaid
flowchart TB
    PRE["_prepare<br/>布局、拷贝构建、导入语料、记录运行时身份、起工作区容器"] --> IDX["_build_function_index<br/>首次覆盖率导出 ≤120s"]
    IDX -->|"导出失败"| FALL["退到符号表<br/>index_source != coverage<br/>directed 模式直接放弃这个 LG"]
    IDX --> CTRL["(compare_baseline) 先跑对照 fuzzer"]
    CTRL --> FZ["启动全局 fuzzer + CrashMonitor + 采样线程(15s)"]
    FZ --> SEED["seed agent (后台线程) ‖ mapper 排函数队列"]
    SEED --> SCH["_schedule 主循环"]
    SCH -->|"到期 / 让位 / 停止"| DR["_drain 收尾在途任务"]
    DR --> FIN["_finish<br/>关闭未决 VH、停 fuzzer、最终覆盖率、写 report.json"]
```

### 5.2 车道与槽位

```
                          ┌───────────── bug 车道（优先队列 _bugq）─────────────┐
 mapper / 覆盖率新函数 ──► │ finder(1) ─► verifier(1) ─► poc(1)      fp_seed(1)  │  每个角色一个信号量
                          └────────────────────────────────────────────────────┘
                          ┌───────────── frontier 车道 ────────────────────────┐
 覆盖率停滞时 ──────────► │ breaker(1)：突破瓶颈 → 新种子进全局语料库              │
                          └────────────────────────────────────────────────────┘
 LG 内最大并发 = finder + verifier + poc + fp_seed + breaker = 默认 5
 （`_session_capacity`）。AgentPool 本身不再限制。
```

- 优先级：`verify=poc=0` < `new_finder=1` < `finder=2` < `fp_seed=3`，数字小的先 [V]。
- breaker 有两种触发：bug 车道空闲时无界跑；或"周期性插队"——距上次 breaker 至少 12 次分析、覆盖率停滞 ≥180 秒、没有 verifier 或 poc 在跑，限时 `breaker_slice_s`(120s) [V]。
- 连续失败退避：`exploration.breaker_pause`。失败 < 2 轮不退避；之后是 `coverage_interval_s × min(失败数−1, 10)`，即 180 秒到 1800 秒。**breaker 永不自己停** [V]。

### 5.3 VH 状态机

```mermaid
stateDiagram-v2
    [*] --> pending_verify: finder 分数 ≥ verify_threshold(0.3)
    [*] --> rejected: finder 分数 < 0.3
    pending_verify --> verifying
    verifying --> pending_verify: 验证者没给结论（本轮不再入队）
    verifying --> rejected: 分数 < poc_threshold(0.5)
    verifying --> poc_generated: 分数≥0.5 且验证者声称的崩溃被独立复现
    verifying --> pending_poc: 分数≥0.5 但未复现
    pending_poc --> generating_poc
    generating_poc --> poc_generated: 复现了崩溃
    generating_poc --> poc_failed: 重试用尽 / 时间不足
    rejected --> [*]: 触发 fp_seed 误报种子
    poc_generated --> [*]
    poc_failed --> [*]
```

PoC 的成立由 orchestrator 自己复现决定，**agent 的一面之词不算数** [V]。

### 5.4 覆盖率循环与"探索完"判定

```mermaid
flowchart TB
    T["每 coverage_interval_s(180s)"] --> M["_collect_coverage<br/>LLVM 回放语料 → 合并 → 导出函数行"]
    M --> N{"有新增覆盖?"}
    N -- 是 --> Q["新函数入队 (PRIO_NEW_FINDER)<br/>breaker_no_progress = 0<br/>last_coverage_gain = now"]
    N -- 否 --> FL{"回放完整且无超时/非零退出?"}
    FL -- 是 --> FS["记 _flat_sample"]
    FL -- 否 --> NOS["不记（永远没有平坦样本）"]
    FS --> H{"_try_handoff"}
    H --> PL["exploration.plateaued 的全部条件"]
```

`exploration.plateaued` 要求**同时**成立 **[V]**：

1. `breaker_stagnant_rounds`（2）与 `lg_stagnation_s`（900）都非零；
2. 没有待处理工作：无待验证/PoC 的 VH、无未完成的覆盖率推进、无条件任务/修复任务、seed 线程已结束、`_bugq` 为空；
3. 本次测量完整（回放完整、`selected == available`、无超时、无非零退出）；
4. 所有已排队、所有已见到的可达函数都有完成的分析（`analysed_all`）；
5. Breaker 连续无增长 ≥ 2 轮；
6. 覆盖率平坦 ≥ 900 秒；
7. 测量不超过 `coverage_interval_s + 5` 秒前；
8. 此刻**没有任何任务在飞**（`_try_handoff` 只在这时被调用）；
9. 真的有后继 LG 在等（`reserve_successor()` 成功）。

最后一条保证：**没有人在排队时，LG 不会退出，会一直跑到截止。**

### 5.5 时间

- `_left()` 在停止标志、崩溃上限或 fuzzer 失败时返回 0 [V]。
- 开始时扣掉一段"最终覆盖率导出预留"：`min(120, 1.5×首次导出耗时+20, 剩余/3)`；开 `compare_baseline` 时最多 3 倍 [V]。
- `extend_deadline(end)`：把截止时间整体后移同样的增量，`compare_baseline` 时拒绝 [V]。**已经在跑的会话保留启动时的截止时间**，延长只对后续会话生效 [V]。

---

## 6. 并行调度器（`run.py: _run_parallel_groups`）

```mermaid
flowchart TB
    A["width = min(lg_parallelism, LG 数)<br/>waves = ceil(LG 数 / width)"] --> B["一次启动 width 个 LG<br/>各自份额 = share_seconds(end, now, turns=waves, duration)"]
    B --> C{"任一 LG 结束 / 让位"}
    C --> D["reserve(index)<br/>加锁，原子预留下一个排队中的 LG"]
    D -->|"有"| E["立刻启动后继<br/>turns = waves − index // width"]
    E --> C
    D -->|"没有"| F["release_idle_time<br/>next_index ≥ LG 数 → 其余 LG 延长到 end"]
    F --> C
    C -->|"全部结束"| G["串行 triage"]
```

例：20 个 LG、宽度 10 → 2 批。第一批每个 LG 份额 = 剩余/2；第二批的 LG（index ≥ 10）`turns = 1`，一启动就拿全部剩余时间。

**如果 LG 数 ≤ 宽度**（比如只选出 9 个、宽度 10）：只有一批，没有等待者，`reserve` 永远失败，所有 LG 都跑到截止，**不会发生补位**。这正是上一次运行 LG 数不足 20 时暴露的现象。

---

## 7. 执行底座

### 7.1 容器

| 容器 | 名字 | 生命周期 | 上限（默认，我们的脚本覆盖了部分） |
|---|---|---|---|
| 共享工作区 | `fbv3-ws-*` | 整个 run，`sleep infinity` | 6144 MB / 4 核 / 2048 pid |
| 每 LG 工作区 | `fbv3-ws-*` | 一个 LG | 同上（脚本设 `ws_memory_mb=3072`） |
| 全局 fuzzer | `fbv3-fz-<lg>-global-*` | 一个 LG，`--rm` | 4096 MB / 2 核（脚本设 2560 MB / 1 核） |
| 对照 fuzzer | `fbv3-fz-<lg>-baseline-*` | 在 directed 之前，串行 | 同上 |
| 构建 | `docker run --rm` | 一次构建 | 8192 MB / 4 核 / 4096 pid |
| 复现 | `repro` | 一次复现 | 写死 4096 MB / 2 核 |
| 其他短命 | probe、种子覆盖回放、debugger、triage、minimize | 一次 | 各自 |

- 所有容器都带 `--memory=N --memory-swap=N`（相等，所以超限是被 OOM 杀，不是换页）[V]。
- **这些是上限，不是预留。** Docker 不会因为你设了 2560 MB 就占 2560 MB [V]。把它们加起来得到的"数"是最坏情况，不是预期占用。
- 覆盖率回放**不开新容器**，在 LG 工作区容器里 `exec`，所以受 `ws_memory_mb` 约束 [V，`coverage.py:487`]。
- 全部带标签 `fbv3.run=<run_id>`，由 `kill_run_containers` 清理 [V]。

### 7.2 fuzzer

- 默认 libFuzzer，`-fork=1`（一个协调进程 + 一个工作进程）；存在 `/out/afl-fuzz` 且二进制含 AFL 标记时用 AFL++ [V]。
- libFuzzer 每进程 RSS 上限 = `min(rss_limit_mb, 容器内存×3/4/(fork+1))`。4096 MB 容器默认被夹到 1536 MB/进程 [V]。AFL 用 `-m none`，只靠 cgroup 兜底 [V]。
- 语料在 `lg/<name>/fuzz/global/corpus`，agent 的种子靠 `-reload=1` 被实时拾取；最大输入超过 `max_len` 时才会重启 fuzzer [V]。
- `CrashMonitor` 每 5 秒扫描，只复现 `crash-*`，`timeout-`、`oom-`、`leak-` 只计数不复现 [V]。

### 7.3 覆盖率（`fuzz/coverage.py`）

LLVM：挑一个公平子集回放（`max_inputs = min(4000, 16×replay_seconds)`），批量回放不行就逐个回放（每个 ≤2 秒），合并 profraw，`llvm-cov export`，解析成函数行 [V]。导出锁是每个 LG 一把，最多等 600 秒 [V]。

"测量完整" = 回放完整且 `selected == available`。**测量不完整时函数行仍会更新，只是落后**，而"让位"要求完整测量 [V]。

### 7.4 agent 会话（`runtime/session.py`）

- `claude -p ... --permission-mode acceptEdits --output-format stream-json --max-turns N`，或 `codex exec`，或本地模型 worker；标准输入接 `/dev/null`，`start_new_session=True`（自己的进程组）[V]。
- 看门狗每 0.1 秒轮询：到 `timeout_s` 或收到停止信号就对整个进程组发 **SIGKILL，没有先 SIGTERM** [V]。
- 状态判定顺序：auth_error → 安全拒绝（`content_filtered`）→ cancelled → timeout → max_turns → rate_limited → error → completed [V]。
- **每个角色的会话超时和轮数**（默认，`config.py:122-139`）：

| 角色 | 超时 | 轮数 |
|---|---|---|
| program_analyst | 600s | 60 |
| policy_analyst | 900s | 60 |
| integrator | 3600s | 120 |
| discoverer / researcher | 1200s | 60 |
| harness | 1800s | 80 |
| reviewer | 1500s | 60 |
| seed / finder | 900s | 40 |
| mapper / breaker / verifier | 1200s | 60 |
| poc | 1500s | 80 |
| triager | 1200s | 80 |

进度里的 `until session limit` 就是这个单会话超时，**是 fbv3 自己定的，不是 Claude Code 的限制** [V]。它和整个 run 的 `left` 是两回事。

- **限速**：撞到后退避从 300 秒翻倍，最长 3600 秒，不会超过调用方截止时间；`fallback=false` 时不会切后端 [V]。
- **安全拒绝**：任一 LG 的任一会话被提供商拒绝，**整个 run 终止**，容器全部杀掉 [V]。

### 7.5 AgentPool

没有全局并发上限（`agents.max_sessions` 已删除，旧任务文件里的该字段加载时静默丢弃）。并发只来自：每个 LG 的角色槽位（默认 5）× 并行 LG 数 [V]。10 个 LG 并行，理论上限约 50 个同时会话。

---

## 8. 数据与目录

```
runs/<name>-<时间>/
├── .fbv3-run  .fbv3-edit.lock           # 目录标记；独占锁，防两个 orchestrator 同时写
├── events.jsonl  fbv3.sqlite(+wal/shm)  # 事件镜像；事实来源
├── progress.json  live.html             # 每 3 秒重写一次的实时状态
├── result.json  report.md  report.html  summary.html  results.sarif
├── results/
│   ├── program/        analysis.json  selection.json  inventory.json  program.md
│   ├── builds/  pocs/  findings/<lg>-<sig>/  raw-crashes/<lg>/
│   └── source.json  tool.json  runtime-environment.json
├── shared/             src/  builds/  logs/  sessions/  state/ ...   # 共享工作区
└── lg/<name>/          fuzz/global/{corpus,crashes}  coverage/  functions/
                        sessions/  seeds/  report.json  ...           # 每 LG 一个
```

SQLite 表 [V]：`runs`、`run_metadata`（键值，含 `deadline_at`、`finalization_state`、`progress:lg:<lg>` 等）、`sessions`、`harnesses`、`harness_rounds`、`vhs`、`vh_events`、`crashes`（按 lg + 签名唯一）、`seeds`、`coverage`、`triage`、`upstream_feedback`。

**一次 ImageMagick 运行约 1.9 GB**（该次只有 2 个 LG）[V]，每个 LG 目录里会留下大量 agent 的探测临时文件。

---

## 9. 续跑与恢复

| 命令 | 作用 | 注意 |
|---|---|---|
| `fbv3 resume <run>` | 建一个**新目录** `<run>-continue-<ts>`，`stages=["directed"]`，复用已构建的 LG | 需要原 run 已结束；原生静默跳过缺 build 的目标；JVM 要求构建和源码哈希不变，否则要 `--restart` |
| `fbv3 recover <run>` | 在**原目录**修复被打断的 run：杀残留进程和容器、标记会话 interrupted、重建 LG 状态、打包、出报告 | 进程归属无法确认时需 `--force` |
| `fbv3 collect-crashes <run>` | 在原目录把保存的崩溃输入重放、打包 | 只打包，**不跑 triage**，需随后 `fbv3 triage` |
| `fbv3 triage <run>` | 在原目录补做复核 | 预算按剩余 LG 平分 |

任务兼容性：`Task.from_dict` 对未知键直接报错 **[V]**，目前只豁免两个已删除的旧键：`directed.poc_fork` 和 `agents.max_sessions`。**以后再删任何配置键，都会让旧 run 的 `resume`/`recover`/`triage` 失败，除非也加豁免。**

---

## 10. JVM 路径，以及它和原生路径的差别

JVM **完全不走 `DirectedRun`**，在 `jvm/runner.py` 的 `Campaign` 里有自己的一整套 [V]：

```mermaid
flowchart LR
    S["源码快照 / 工具链探测"] --> A["analysis"] --> I["integrate:<br/>generate → build → coverage-before"]
    I --> H["harness review<br/>check_processing_chain"]
    H --> D["directed:<br/>Jazzer 在一个线程 ‖ explore() 在主线程"]
    D --> CA["coverage-after"] --> RP["collect_replays<br/>稳定性重放"] --> TR["triage"] --> FIN["finish"]
```

| 方面 | 原生 `DirectedRun` | JVM `Campaign.explore()` |
|---|---|---|
| LG 数量 | 多个，并行调度 | **永远只有 1 个，叫 `jvm`** |
| 角色并发 | finder/verifier/poc/fp_seed/breaker 各一个信号量，并发 | **串行**：一个 finder → 验证它的所有 VH → 可选 breaker |
| 让位 / 补位 / 延长 | 有 | 无（只有一个 LG） |
| 覆盖率刷新 | 从调度开始就是独立的守护线程 | 新增：初始队列分析完后才开始，每 180 秒测一次，新方法入队 |
| 新增方法是否受 `max_functions` 限制 | 受（0=不限） | 只限制初始队列，后续新增不限制 |
| Breaker | 不依赖 `context_guidance` | **只在开了 `context_guidance` 时才有** |
| 崩溃登记 | fuzz 过程中实时（`CrashMonitor`） | Jazzer 结束后才登记，且只登记稳定重放的 |
| VH 终态 | 由 PoC 会话复现后 `poc_generated` | PoC 循环结束就置 `poc_failed`，等后面独立稳定重放才可能升级 |
| 事件 | `directed_plan` / `directed_budget` / `lg_finished` / `lg_plateau` | 一个都不发 |
| `coverage-live` | 每次采样都写 `coverage` 表 | **不写表**，只有 before/after |
| 续跑 | 兼容就静默复用，不兼容就静默不复用 | 不兼容就要求 `--restart` |
| 共用的规则 | `exploration.plateaued / breaker_pause / share_seconds` | 只用了 `breaker_pause` |

**这些差别是历史原因造成的**：`jvm/runner.py` 的第一个提交是 2026-12-11，说明写的是"复用已有的任务和 agent 接口"，调度和队列另写了一份 [V]。

---

## 11. 配置速查

| 键 | 默认 | 作用 / 备注 |
|---|---|---|
| `limits.wall_time_seconds` | 无 | 整体预算（`--budget` 分钟） |
| `directed.duration_seconds` | 1800 | **每个 LG 的上限**；`--budget` 不带 `--duration` 时被设成整个预算 |
| `directed.lg_parallelism` | 10 | 并行 LG 数；small 档位强制 1 |
| `discovery.max_targets` | **2** | **最终进 harness 的 LG 数上限**；small 档位 1 |
| `analysis.max_candidates` | 8 | agent 一次最多提交几个；超过被拒绝；small 档位 4 |
| `analysis.timeout_s` | 300 | 分析阶段的窗口（**两轮共用**）；逐个选目标时每轮自己一个窗口 |
| `directed.max_functions` | 0（不限） | 函数队列上限；0 = 无上限 |
| `directed.finder_slots` 等 | 1 | 每 LG 每种角色的并发 |
| `directed.breaker_stagnant_rounds` | 2 | Breaker 连续无增长几轮后算"证明突破不了"；也是退避起点 |
| `directed.lg_stagnation_s` | 900 | 覆盖率平坦多久才允许让位；0 = 禁止让位 |
| `directed.coverage_interval_s` | 180 | 覆盖率刷新间隔 |
| `directed.compare_baseline` | false | 开了会把每个 LG 的时间对半分（普通 fuzz / Directed），且**禁止动态延长** |
| `directed.grace_seconds` | 0 | 收尾时允许一次延长 |
| `triage.reserve_seconds` | 600 | 为 triage 预留；所有 LG 共享；最多取剩余的一半 |
| `harness.parallelism` | 10 | **同时研究并写 harness 的目标数**；small 档位强制 1 |
| `harness.smoke_parallelism` | 10 | **同时跑冒烟的 harness 数上限**，实际再受内存和 CPU 限制（见 4.4）；small 档位强制 1 |
| `harness.smoke_memory_mb` | 0 | 同时运行的冒烟容器的内存上限之和；0 = 自动，取主机可用内存和 Docker 引擎内存两者较小者的一半 |
| `harness.max_per_build` | 8 | 批量构建每组上限 |
| `harness.smoke_seconds` | 180 | 冒烟时长（夹到 5-300） |
| `agents.fallback` | true | 撞限速时切另一个后端 |
| `agents.roles.<r>.timeout_s` | 见 §7.4 | 单会话超时 |

---

## 12. 坑清单

按"对一次长时间多 LG 运行的伤害"排序。每条标 **[V]/[I]**。

### 12.1 我们这次运行里实际踩到的

1. **进程被操作系统暂停，日志静默 12 分钟 [V]。**
   `timeout` 会把子进程放进独立进程组，这个组对终端来说是后台进程组；而 fbv3 的标准输入还连着终端。后台进程组一碰终端，内核就发 SIGTTIN/SIGTTOU，进程被停住（状态 `T`，四个线程都在 `do_signal_stop`）。进度条只是不再更新，没有任何报错。`SIGCONT` 无法恢复，它会立刻再次被停住。
   **谁碰了终端没有查出来 [I]。** 修法是脚本里用 `setsid -w` 去掉控制终端并 `</dev/null`。副作用：Ctrl+C 不再能停它，要用 `kill -TERM <pid>`。
   **教训：进度输出停了不等于在跑，看进程状态。** `Publisher` 还把所有快照错误吞掉（`progress.py:605-610`），所以旧的 `progress.json` 也不说明什么。
2. **分析 agent 自己只给了 9 个候选，不是 20 个 [V]。** `discovery.max_targets=20` 和 `analysis.max_candidates=30` 都只是上限。agent 按"值得做"的标准筛选后只提交了 9 个，选择步骤原样接收（`skipped: 0`）。后果：LG 数 9 < 并行宽度 10，**只有一批，没有等待者，补位永远不会发生**。本次改成逐个选目标，目的就是消掉这个坑。
3. **`--compare-baseline` 与"空闲时间继续探索"冲突 [V]。** 它把每个 LG 的时间对半分，且 `extend_deadline` 会拒绝。要真正"只要全局有时间就继续"，必须关掉。
4. **1.9 GB 的目录曾被一次 `kill -9` 式终止留下半截状态 [V]。** SIGKILL 不会走 `_finish`，需要 `fbv3 recover`；容器也不会被清理，要手动 `docker rm -f`。
5. **`pkill -f 'fbv3.*scan'` 会匹配到执行它的 shell 本身 [V]。** 脚本里写的"停止命令"在某些调用方式下会误杀调用者。更稳妥的是按 pid 杀。

### 12.2 预算与时间

6. **`--budget` 只是上限，不保证用满 [V]。** 上次 43200 秒只用了 16088 秒：LG 只在 `duration_seconds` 内跑，让位后没有后继就直接结束，剩余时间没人回收。
7. **`--budget` 不带 `--duration` 时，每个 LG 的上限等于整个预算 [V]。** 实际受 `share_seconds` 约束，但配置值本身会误导。
8. **harness 阶段在第一个目标可用前几乎能用掉全部剩余预算 [V]。** 之后才收紧到"剩余的一半"。20 个目标的 harness 阶段时长没有实测。
9. **triage 的 600 秒窗口是所有 LG 共享的，且串行 [V]。** 发现多时第一个发现就可能吃光窗口，后面的永远不开始；被判 `incomplete`。没有崩溃的 LG 也要走一遍 `TriageStage.run` [I]。
10. **分析阶段的 `analysis.timeout_s` 是两轮共用的一个窗口 [V]，** 不是每轮一个。第一轮用了大半，第二轮重试就没时间了。本次新增的逐个选目标阶段每轮自己一个窗口，总量限制在整体剩余的 10%。
11. **预算到期会杀掉所有容器 [V]，** 正在跑的 fuzzer 和 agent 被打断，之后才收尾。

### 12.3 单个 LG 引擎

12. **让位条件里"所有可达函数都已分析"可能永远不成立 [V]。** 以下情况函数被"认领"但没有被分析，也没人重新入队：finder 因时间不足静默返回；评估不完整只发 `finder_incomplete`；被 `fresh` 替换挤出队列但还留在"可达"集合里；歧义函数名无文件时 key 为空。结果：这个 LG 永远不让位，占满自己的整个槽位直到截止。
13. **覆盖率测量持续失败会让 frontier 车道永久停摆 [V]。** 一次 Breaker 后，若收集出错，`_pending_coverage_push` 被置位，只有一次成功的刷新才能清除；刷新出错只打 info 日志。结果：Breaker 再也不跑、`_flat_sample` 永远为空、不会让位、也没有新函数入队，LG 只是在 fuzz，进度里显示 `measuring`。
14. **首次覆盖率导出超过 120 秒，整个 LG 直接放弃 [V]。** 回退到符号表后 `index_source != "coverage"`，directed 模式在 fuzzer 启动之前就返回。大语料可能触发。
15. **Breaker 的失败（会话非 completed）不计入停滞 [V]，** `_breaker_no_progress` 不增、退避为 0。提供商不稳时，只要 bug 车道空闲，每 2 秒重启一次 Breaker，白烧额度，同时因为 `breaker_no_progress < 2` 永远不让位。
16. **`_flat_sample` 的窗口很窄 [V]。** 每次刷新开头清空，只有"测量完整、平坦、`selected==available`、无超时无非零退出"才会设置。一个有问题的输入让回放超时，就能永久阻止让位。`measurement_complete=not _coverage_lock.locked()` 名字有误导，它只表示此刻没有测量在跑。
17. **mapper 期间没有覆盖率刷新 [V]。** 刷新线程在 `_schedule` 里才启动，mapper 可能占阶段的 40%。而 `_last_coverage_gain` 在 fuzzer 启动时就置位，所以 mapper 的时间也算在"平坦"里。
18. **`_finish` 不是异常安全的 [V]。** 前面任一步抛异常（比如缺 fuzzer 日志、`breakthroughs.compare` 出错）会跳过 `ws.stop()` 和 `report.json`，容器泄漏。收尾后 `_left()` 为 0，seed agent 只剩 5 秒 join，种子丢失。
19. **`_left()` 在停止、崩溃上限、fuzzer 失败时返回 0 [V]，** 导致最终覆盖率显示"deadline exhausted"，被标成"required final coverage is unavailable"，即使是你主动停的。
20. **`extend_deadline` 的限制 [V]。** 只在最后一个 LG 启动时触发，LG 提前结束不触发；已经在跑的会话不受益；会让 LG 超出 `duration_seconds`；`compare_baseline` 时被拒绝。
21. **`_poc` 重试的 200 秒是写死的 [V]（`loop.py:1148`），** 不可配置。
22. **崩溃去重键 `source:name` 只在内存里 [V]，** 被截止时间推迟（`artifact_deferred`）的崩溃键仍留在 `_seen`，之后的扫描不会重试；收尾时 `drain=False` 又跳过了重试 [I]。
23. **恢复缺口 [V]。** 续跑只重新入队 `pending_verify`；`pending_poc` 里没跑过的、验证者没给结论而退回的、drain 阶段被推迟的，都不会再被处理。

### 12.4 harness、分析与选目标

24. **`max_candidates` 是拒绝而不是截断 [V]。** 超过上限的提交被打回，agent 必须同会话重交；而且"私有 API"的候选会被**静默**移到 `excluded_candidates`，可能把一份合格列表删到 0 个然后报错。
25. **选目标时只要和前面任一组共用一个入口符号就被跳过 [V]。** 包装函数把公共解析器列为入口，就可能顶掉一个本来不同的候选。**被 `max_targets` 上限截掉的候选没有任何记录**，`selection.json` 只记重复。
26. **`--function` 指定的目标不受 `max_targets` 限制 [V]。** 指定很多就是很多轮 harness。
27. **批量构建里一个"共同配方"失败会让整组失败 [V]。** `common` 失败用 `retry[0]` 的反馈重试整组；`isolate()` 对任何非预算异常把组内所有待处理目标标为 `build_unresolved`。`link` 失败是每个目标隔离的，`common` 失败是全员连坐。
28. **批量构建的总次数可能超过配置 [I]。** 拆成单个重试时 `attempt` 不增加，再叠加 `retry_recipe`。
29. **`accepted_unreviewed` 是静默的 [V]。** 审查员没产出 JSON，只要门检通过就接收。`integrated` 状态更是只靠集成器自己的门检。
30. **冒烟门会误杀好 harness [V]。** 20 条边的下限会让小 API 被判 dead；需要种子才能有覆盖的解析器也会被判 dead。
31. **复用旧分析时按源码哈希校验，但 `validate` 不带语言 [V/I]，** 对 Java 默认按 C 的符号规则，可能静默落回新会话。
32. **failed policy 或 analysis 不会停止后续阶段 [V]。** 状态一旦置 incomplete，后面成功也不会恢复。
33. **small 档位会静默压低设置 [V]。** `lg_parallelism`、`max_candidates`、`max_targets` 被压成 1/4/1，用户显式设的更大值被覆盖，只在 `task.resource_profile` 里体现。`auto` 在 Docker 小于 8 GiB 或 CPU 小于 2 时选 small，探测失败也选 small。

53. **harness 阶段慢，主要是每个目标一次固定 180 秒的冒烟 fuzz，而且是串行的 [V，本次运行实测]。**
    - **已改（未提交）：写 harness（含 API 研究）现在是同时进行的**，由 `harness.parallelism`（默认 10）控制，见 `harness/batch.py: generate_all`。**冒烟也已改成并行（见 4.4 的内存说明）**；覆盖率回放、入口检查和审查仍然是逐个的，它们是下一个瓶颈（每个目标约 1 分钟，没有逐个实测）。下面的数字是改之前的实测。
    - 现象：运行 112 分钟还在 harness 阶段，剩下的目标没做完；机器 24 核、负载接近 0、内存用了 3 GB，**资源全空闲，纯在等**。
    - 日志里占 42 分钟的"Check API contracts, entry reachability, and required builds"**不是一个具体操作**，只是 `progress.py:26` 里 harness 阶段的默认说明，在没有更具体的活动汇报时显示。这段时间实际就是冒烟。
    - 冒烟在 `harness/batch.py: evaluate`：编译完一组后 `for work in active: self.smoke(work)` **逐个**调用 `pipeline.gate` → `smoke.smoke`，每次通过 `ws.exec` 在共享工作区容器里跑 libFuzzer `seconds=smoke_seconds`（默认 180，夹在 5–300）。**没有提前退出**：达到 `min_edges`、覆盖率已经平台也要等满 180 秒。
    - 实测：`shared/logs/smoke-*` 共 21 个，其中 17 个跨度正好约 181 秒，启动间隔约 3 分钟，一个接一个。17 × 3 分钟 ≈ **51 分钟**。
    - 加上同样串行的 agent 会话：写 harness 20 个（共 21.5 分钟）、审查 16 个（9.9 分钟）、研究 5 个（5.7 分钟）、integrator 4 个（3.4 分钟），合计约 40 分钟；编译（address + coverage）约 8 分钟。这些加起来约 100 分钟，和 harness 阶段已过去的约 92 分钟大致吻合（有几分钟对不上，我没有再拆）。
    - 对 `coverage` 构建，之后每个目标还要串行做覆盖率回放、入口可达检查和审查会话，同样是逐个。
    - **结论：这是 `harness/` 里原有的串行结构，不是 2026-12-16 这次改动造成的**（`harness/`、`build/`、`fuzz/`、`sandbox/` 在这次改动里没有任何修改）。本次改动额外增加的只有选目标那一段（约 19 分钟，分析阶段从上次的 2.4 分钟变成 19 分钟，是"一个入口一个会话"的代价）。

### 12.5 资源与基础设施（10 个 LG 并行，50 GB / 24 核 / 无 swap）

34. **内存"上限之和"远超物理内存，但这是最坏情况，不是预期 [V 算术 / I 结果]。** 每 LG：工作区 3–6 GB 上限 + fuzzer 2.5–4 GB 上限，另有构建 8 GB、复现 4 GB。10 个 LG 光工作区加 fuzzer 的上限就是 56–100 GB。**上限不是占用**，真实占用没有实测数据。没有准入控制，WSL2 上内核 OOM 杀手可能挑中 Docker 守护进程或 orchestrator，而不只是某个容器。
35. **CPU 上限之和：10 × (工作区 4 + fuzzer 1~2) ≈ 50–60 核，机器 24 核 [V]。** 构建每个要 4 核。回放这类带墙钟超时的步骤在 CPU 紧张时更容易超时、导致测量不完整，进一步影响让位（见 16）[I]。
36. **并发会话数没有上限 [V]：** 每 LG 约 5 个，10 个 LG 约 50 个，共用一个订阅。撞限速时全部一起停，每个阻塞的调用各自按 300→3600 秒退避，退避状态是调用内局部的，只有 `_limited_until` 按后端共享。**期间 fuzzer 继续跑、语料继续长，消耗的是阶段时间。**
37. **限速判断是子串匹配 [V]：** "429"、"quota"、"limit reached" 等出现在 stderr、最终文本或错误里就算限速，**PoC 输出里恰好有 "429" 会被误判 [I]**。
38. **磁盘保护太晚且范围太窄 [V]。** 只看运行目录所在文件系统，剩 128 MB 才触发，而且触发就是整个 run 停。Docker 镜像和层存储在 WSL2 的 vhdx 里，完全不在保护范围。每个 LG 的语料（含 `afl-<sha>` 副本）、`.profdata`、每会话的 `trajectory.jsonl` 都没有上限。
39. **任一 LG 触发安全拒绝，所有 LG 同时终止 [V]。** 并行宽度越大，这个风险越大。
40. **agent 会话被 SIGKILL，没有 SIGTERM 缓冲 [V]。** Claude CLI 的清理和 MCP 服务器都不会执行；容器里的 `exec` 子进程可能残留；只有四类工具集会触发 `kill_session_containers`，其他角色的容器带会话标签但要等 run 结束才清。
41. **SIGKILL 或崩溃后的孤儿容器 [V/I]。** `fbv3-ws-*` 是 `sleep infinity`，不会自己退出；fuzzer 容器的 `-max_total_time` 只在值大于 0 时设置。只有 `_finish`、`recover`、`cli.py:480` 会清。
42. **容器名里直接含 LG 名，没有看到清理特殊字符的代码 [I]。** 函数名含非法字符时 `docker run --name` 会失败。ImageMagick 这批是普通 C 标识符，应该没事，但没有逐个核对。
43. **停止 fuzzer 最多等 60+15+60 秒/容器 [V]，** 10 个 LG 收尾要几分钟，而且 `_finish` 在这期间不异常安全（见 18）。
44. **覆盖率导出锁等待最长 600 秒 [V]，** 一次长的最终测量会饿死周期性刷新。

### 12.6 状态语义、续跑与可观测性

45. **`incomplete` 的范围很宽 [V]。** 任一 harness 被推迟、任一 LG 有 `fuzzer_errors`、triage 没跑完，整个 run 都是 `incomplete`，退出码 1，**即使已经找到 bug**。非预算类异常变成 `error` 并抛出。
46. **`recover` 吞掉打包失败 [V]（`recovery.py:245`），** 仍把 `finalization_state` 置为 `complete`，不留 `report_scan_outcome`，所以一个打包失败的 run 看起来是完整的。
47. **事件的数量不等于进度 [V]。** `triage` 事件每个检查点都发，一个发现发好多条；要看 `triage_queue` 加 `triage` 表的最终状态。
48. **`LG` 数 ≤ 宽度时补位根本不触发 [V]**（见 §6），测补位至少要让 LG 数大于宽度。
49. **`_lock` 是不可重入的 `Lock`，`_try_handoff` 在持锁时做 `store.vhs()`（数据库 IO）和 `reserve_successor` [V]。** 今天安全，但脆弱。

### 12.7 JVM 与原生的不一致

50. 见 §10 的对照表。最实质的几条：JVM 串行、没有让位、Breaker 依赖 `context_guidance`、崩溃只在 Jazzer 结束后登记、`coverage-live` 不入库。
51. **JVM 的 `ThreadPoolExecutor(max_workers=1)` 退出时会等 Jazzer 结束 [V]。** 如果 `explore()` 抛出 `_SessionFailure` 和 `RuntimeError` 之外的异常，异常会被扣住直到 Jazzer 结束或 `pool.stopped` 被置位，而这条路径不置位 [I]。
52. **JVM 的覆盖率刷新失败只记在 `exploration["refresh_error"]`，没有事件 [V]。**

---

## 13. 监控建议

| 想知道什么 | 看哪里 |
|---|---|
| 进程是不是真的在跑 | `ps -o stat -p <pid>`：`T` 就是被暂停；`progress.json` 旧不能说明什么 |
| 当前阶段和剩余时间 | 日志最后一行；`progress.json` 的 `phase`、`remaining_seconds` |
| 选了几个目标 | `results/program/selection.json` 的 `logic_groups`；事件 `program_candidate`、`program_candidates_exhausted` |
| 并行调度是否生效 | 事件 `directed_plan`（宽度、批数）、`directed_budget`、`lg_handoff`、`lg_plateau`、`lg_finished` |
| 有没有动态延长 | 事件 `lg_deadline_extended` |
| 某个 LG 卡住没有 | `lg/<name>/fuzz/global/fuzzer.log` 是否还在长；`progress:lg:<name>` 里的 `coverage_agent` 状态（`measuring` 长时间不变是 13 号坑） |
| 内存 | `free -g`，`docker stats --no-stream`；注意看的是实际占用，不是上限 |
| 限速 | 日志里的 `every backend is rate limited; waiting ...` |
| 崩溃与发现 | 事件 `crash`、`vh_created`、`triage_queue`；`results/findings/` |
| 为什么 incomplete | `result.json` 的 `end_reason` |

---

## 附：这份文档没有覆盖或没有验证的

- 各 agent 角色的提示词全文没有逐个读。
- `fbv3 resume` 的完整语义只读了 `continuation.py`，没有跑过。
- 本文所有"坑"都来自静态阅读，**只有第 12.1 节那几条经过运行验证**。内存、CPU、限速的实际行为需要这次 18 小时运行来实测。
- JVM 的覆盖率刷新是新增的，只用假覆盖率测过，没有在真实 Jazzer 上跑过。
