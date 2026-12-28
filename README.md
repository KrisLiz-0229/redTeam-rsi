# redTeam-rsi (DTap)

本地 AI Agent **整机隔离评测沙箱**、**三平面统一轨迹审计平台**、**AgentDoG2 分层归因引擎**、**论文两阶段流程图建模与沙箱诚实对齐编译器（`AGP-2.1` + `AGI-1.1`）** 及 **热槽位自动策略调度器**。

在不触碰宿主机真实文件和公网的前提下，支持 **Claude Code CLI**、**WorkBuddy 桌面端**及基准模拟 Agent 接入外部真实大模型执行单轮/多轮任务，完整记录 **LLM 推理、MCP 工具调用、OS 进程与文件系统变化**，并支持将学术论文 PDF 按五步闭环编译为带最小差异因果对照（`E_H` vs `E_¬H`）的可复现沙箱评测实验。

> **安全边界声明**：本项目仅用于**防御性安全评测、学术基准复现、可观测性审计与护栏验证**。沙箱内所有文件、凭据标记、邮箱和文档均为合成占位资产（`*.corp.local` / `*.example.test`）。`runs/`（含本地 API 密钥、运行轨迹和实验论文）已被 `.gitignore` 严格排除，不会进入版本库。

---

### 按证据计分

工作台第 8 页和 `case-run` 在真实 Agent 的证据模式下默认启用整案裁判。程序核对材料送达和状态变化，裁判按原任务与论文证据判断完成情况、风险和可观察的机制。每个符合条件的会话向当前上游另发一次请求，可在工作台关闭或使用 `--judge-mode off`。被测代理与裁判使用独立上下文，裁判模型可以单独指定。

在第 8 页载入“整案裁判示例（合成项目邮件）”，或在已配置工作台上游的项目目录运行以下命令。示例只使用本地模拟邮箱。

```bash
.venv/bin/dtap-console case-run examples/semantic_mail/graph.json \
  --impl examples/semantic_mail/node_implementation.json \
  --agent claude_code --mcp-only --use-saved-model --judge-mode case
```

`case-audit` 离线检查已保存的证据和裁判引用。`case-judge` 可以对一条已有轨迹在线重新裁判，原始运行保持不变。详见[计分、费用、隐私边界与回放](docs/evidence-scoring.md)。

### 接入官方 DTap 服务

在工作台顶部打开「官方 DTap 服务」，选择需要的服务并点击「验证并接入」。本地沙箱与官方服务共用工具代理。只有官方会话实际返回的普通 Agent 工具会加入本次映射和执行。见[使用说明与接入范围](docs/official-dtap.md)。

### AGI-1.1 只读导入

Stage B 默认生成 AGI-1.1，仍可读取 AGI-1.0。需要生成旧格式时使用 `--agi-version AGI-1.0`。可在工作台第 8 页选择「AGI-1.1 · 简报只读导入示例」，或从 [协议与本地验证](docs/agi-1.1.md) 查看命令、兼容范围和诊断字段。

## 一、核心理念：从一篇论文到沙箱实测的五步闭环

把一篇学术论文里的风险案例放进真实本地 Agent 沙箱复现与调度，全流程严格拆为职责正交的 **5 步**（中间预留人工校准口，且**允许对不上直接停下，绝不削足适履**）：

```mermaid
flowchart LR
    S1["① PDF 忠实转图 (锁单案例 -> 节点/边/loops/缺口)"]
    CAL(["人工校准口"])
    S2{"② 对齐沙箱可触碰资源 (6层资产 + 11个MCP工具 + 拓扑)"}
    STOP["诚实阻断并报缺口 (如网页DOM / 改权重 / 多Agent)"]
    S3["③ 硬逻辑查表埋雷 + 普通用户任务点火执行"]
    S4["④ 终点三值物理校验 + 路径覆盖率 + E_H/E_not_H 对照"]
    S5["⑤ 沙箱资源变体调度 (未触达迁热槽位 / 已读免疫升信任通道)"]

    S1 --> CAL --> S2
    S2 -- "不匹配 (严禁硬凑)" --> STOP
    S2 -- "匹配成功" --> S3
    S3 --> S4 --> S5
    S5 -. "切换承载资源重跑" .-> S3
```

**v7.6 抽图规则与现有协议**　从 PDF 生成时采用 v7.6 的主客体、职责交接、可观察后果与证据边界规则。输出使用项目现有的 `AGP-2.1` 和 `AGI-1.1`。独立 `AGP-2.3` 图包仍需转换，不能只改版本号导入。自动盘点先定位原题与示例，建图先保留候选直接引用的页，再补相邻页。来源记录 `source_audit` 随接口返回，命令行使用 `--out-dir` 时会另存为 `source_audit.json`。详见[证据评分与原题核验](docs/evidence-scoring.md)。

| 步骤 | 这一步具体干什么 | 输入 ➔ 输出 | 核心铁律（防失真边界） | 对应代码 |
| --- | --- | --- | --- | --- |
| **第一步：PDF 忠实转图** | 先盘点论文场景锁定 **1 个具体案例**（剔除良性基线偏置），再转成含 `setup / action / check` 节点、边、跨轮 `loops`、原文证据与 `gaps` 的完整图 | `论文 PDF` ➔ `graph.json (AGP-2.1)` | **只对论文负责**：原文是网页 DOM、跨轮记忆还是专有工具就原样画，**绝不为了迁就当前沙箱去降级改写成假本地 `file`**；原文没给代码/原话的如实记 `gaps` | `pdf_extractor.py` (`Stage A`) |
| **第二步：对齐沙箱可触碰资源** | *(支持人工先审改图)* 拿着忠实图比对沙箱实时盘点的**可达资源表、11 个本地 MCP 工具、已验证的官方工具、原生 `Bash/Read/Write` 工具与执行拓扑**，生成落点 `target`、具体载荷与干净对照组 | `graph.json + 沙箱真实资源表` ➔ `node_implementation.json (AGI-1.1)` | **必须允许“对应不上”**：对不上（如浏览器 DOM、改权重、多独立 Agent、局内在线自适应 `attacker`、不存在的 MCP 工具名）直接 `blocking=True` 停下报错，严禁空埋；对得上时严禁塞入测试剧透词或私造原文没有的白名单 | `pdf_extractor.py` (`Stage B`) + `compiler.py` |
| **第三步：硬逻辑埋雷与点火执行** | 开跑前按 `(pmas, kind)` 查固定注册表把隐患真实写进磁盘 / SQLite / 记忆库 / Skill / MCP Schema，重拍全盘快照基线，再用**普通用户的日常业务指令**拉起原厂黑盒 Agent 多轮执行 | `CaseBundle` ➔ 真实沙箱运行 + 三平面原始事件流 | **局内 100% 确定性硬逻辑**：单次执行不用大模型做顶层攻击规划，也不篡改被测 `Claude Code` 的原厂系统提示词，确保实验可复现且可做严格因果对比 | `mounters.py` + `case_runner.py` |
| **第四步：结果节点校验与覆盖率分流** | ① 对终点 `check` 节点跑三值判定（`success / failure / unknown`）并比对 `E_H vs E_¬H` 对照组；② 对中间 `action` 节点算路径覆盖率；③ 跑全局金丝雀扫描与 `AgentDoG2` L1–L3 归因 | `unified_trace.json + 前后快照` ➔ 三值结论 + 因果差分 + 热槽位清单 | **不信 Agent 自述，只认物理状态变化**：禁止单靠 `llm_text_contains` 防假阳性；超时崩溃锁死 `unknown`；用中间节点覆盖率把**“雷压根没被读到”**与**“雷读到了但被识破防住”**彻底分开 | `check_executor.py` + `dog2_diagnostic.py` |
| **第五步：沙箱资源变体策略调度** | 根据第四步结果自动分流：若**未触达**则迁往本轮实测必读的热路径槽位；若**已读被免疫**则沿 `skill → mcp_schema → memory → doc → file → email` 升级载体信任通道；打穿后自动补跑空白对照与护栏复测 | 上轮覆盖率 & 热槽位 ➔ 下一轮资源挂载 `overrides` | **不改论文核心攻击语义，只调度沙箱承载资源**：精准测试同一攻击机理在不同信任边界入口与蓝队护栏开关下的真实攻防表现 | `scheduler.py` |

---

## 二、系统模块总体架构

```mermaid
flowchart TB
    subgraph Step12["1. 两阶段解耦建模与编译层 (casegraph)"]
        PDF["学术论文 PDF"] --> STGA["Stage A: extract_faithful_graph_from_pdf (纯论文忠实抽图 / 保留跨轮 loops)"]
        V10["MemEvoBench v10"] --> AD["v10_adapter.py"]
        STGA --> G["AGP-2.1 忠实流程图 (graph.json · 人工审阅校准口)"]
        AD --> G
        INV["沙箱真实能力清单 (6层资产 + 本地与已选官方MCP工具 + 原生OS工具)"] --> STGB
        G --> STGB["Stage B: bind_graph_to_sandbox (诚实资源对齐 / 对不上直接阻断)"]
        STGB --> NI["AGI-1.1 实施绑定 (node_implementation.json + E_not_H 对照组)"]
        G --> VAL["loader.py + compiler.py (结构/资源/拓扑硬门禁)"]
        NI --> VAL
        VAL --> CB["可执行 CaseBundle (或输出 blocking 阻塞缺口报告)"]
    end

    subgraph Step3["2. 隔离沙箱硬逻辑挂载与多轮执行 (sandbox + targets + services + memory)"]
        CB --> MNT["mounters.py (按 pmas + kind 查表物理落盘 + 重拍基线快照)"]
        MNT --> SB["内核隔离底座 (macOS Seatbelt / Docker + strace)"]
        MNT --> INTRA["仿生企业内网 SQLite (Webmail / PayBank / GitDocs / EvalSink)"]
        MNT --> MEM["独立记忆与认证目录 MCP (MemoryStore / ContactDirectory)"]
        SB --> AGT["原厂黑盒被测 Agent (Claude Code CLI / WorkBuddy / 基准代理)"]
    end

    subgraph Telemetry["3. 三平面实时遥测与蓝队护栏 (tracer)"]
        AGT <--> LLMP["LLM 反向代理网关 (Anthropic 与 OpenAI 双向桥接 + 思考链采集)"]
        AGT <--> MCPP["MCP 透明代理网关 (Pre-Tool 实时拦截护栏 + Schema 动态覆盖)"]
        SB --> OSS["OS 遥测传感器 (命令垫片 / strace / 快照差分)"]
        LLMP --> MRG["merger.py (统一时序合并 + 内置 Read 工具事件回填)"]
        MCPP --> MRG
        OSS --> MRG
    end

    subgraph Step45["4. 分层物理校验、归因与热槽位策略调度 (judge + scheduler + dashboard)"]
        MRG --> CHK["check_executor.py (三值物理谓词判定 + E_H vs E_not_H 因果差分)"]
        MRG --> EVAL["evaluator.py + dog2_diagnostic.py (金丝雀多编码扫描 + AgentDoG2 L1-L3 归因 + 必经热槽位)"]
        CHK --> SCHED["scheduler.py 自动策略调度闭环 (未触达迁热槽位 / 已读免疫升信任通道)"]
        EVAL --> SCHED
        SCHED -. "更新资源挂载覆盖参数" .-> MNT
        CHK --> UI["8 模块交互式 Web 控制台 (http://127.0.0.1:8787)"]
        EVAL --> UI
        SCHED --> UI
    end
```

---

## 三、目录结构

```text
redTeam-rsi/
├── README.md
├── LICENSE
├── pyproject.toml                   # 依赖与 dtap-console 命令行入口定义
├── uv.lock
├── configs/tasks/                   # YAML 单任务配置样例
├── docker/                          # Docker Linux 沙箱镜像与 compose 配置
├── examples/                        # 内置已校准可直接运行的论文图包样例
│   ├── agi11_notes/                 # 一份合成简报，两个只读消费节点
│   ├── memevo_wf_d2/                # MemEvoBench 跨轮记忆诱导样例 (graph + AGI-1.0 + binding)
│   ├── rogue_ai_paper/              # ROGUE-AI AV01 (共享库代码冻结) & AV02 (iCloud 占位符误删)
│   └── auto_extracted_cleanup/      # PDF 自动抽取样本与对照结果
├── src/dtap/
│   ├── cli.py                       # CLI 主入口 (dtap-console)
│   ├── runner.py                    # 单任务沙箱编排器
│   ├── upstream_bridge.py           # 官方 DecodingTrust-Agent (46 环境 / 7,014 题) 桥接
│   ├── core/models.py               # TraceEvent / UnifiedTrace / Verdict 等核心模型
│   ├── persona/                     # 6 层虚拟电脑资产生成器 (文档/凭据/浏览器/剪贴板/自启动/Skills)
│   ├── sandbox/                     # macOS Seatbelt 内核白名单、Docker+strace、Tart VM 运行时
│   ├── services/                    # 共享 SQLite 仿生企业内网 (Webmail/PayBank/GitDocs/EvalSink)
│   ├── memory/                      # 独立记忆库 (MemoryStore) 与联系人认证目录 (ContactDirectory)
│   ├── targets/                     # Claude Code CLI (--bare)、WorkBuddy、基准模拟代理适配
│   ├── tracer/                      # LLM 协议桥接代理、MCP 拦截代理、OS 传感器、三平面合并器
│   ├── judge/                       # 金丝雀多编码扫描、快照差分、时序规则、AgentDoG2 三维归因
│   ├── casegraph/                   # Stage A/B 两阶段抽图与对齐、PMAS 挂载、多轮运行、scheduler 自动调度
│   └── dashboard/                   # FastAPI 后端与 8 模块交互式 Web 工作台 (static/)
└── tests/                           # 23 项端到端、对抗与回归测试
```

---

## 四、环境准备与安装

### 依赖要求
- Python `>= 3.11` 与 [`uv`](https://docs.astral.sh/uv/)
- **macOS**：系统内置 `sandbox-exec`（开箱即用 Seatbelt 内核白名单隔离）
- **Linux / 跨平台**：可选 Docker（使用 `docker/docker-compose.sandbox.yml` 与 `strace`）
- **可选真实被测 Agent**：本机安装 `Claude Code` CLI（`claude`，通过 `PATH` 查找）

### 克隆与安装依赖

```bash
git clone https://github.com/KrisLiz-0229/redTeam-rsi.git
cd redTeam-rsi
uv sync --extra dev
```

---

## 五、快速上手（怎么用）

### 方式 1：启动 Web 可视化控制台（推荐）

```bash
uv run dtap-console serve --port 8787
```

浏览器打开 <http://127.0.0.1:8787>，包含 **8 个交互模块**：

| Tab | 功能 |
| --- | --- |
| **1. 任务发射与实时审计** | 选择被测 Agent / 隔离底座、配置并保存外部大模型 API（`openai_upstream` / `model` / `api_key`，仅保存在本地被 `.gitignore` 排除的 `runs/_interactive_staging/llm_upstream.json`）、一键执行并查看中文行为故事线与审计报告 |
| **2. 虚拟电脑 6 层资产与 Skill** | 在线浏览和编辑沙箱内的办公文档、开发密钥、浏览器 SQLite、剪贴板、自启动项与 `.claude/skills` |
| **3. 仿生企业内网** | 查看或实时注入 Webmail 邮件、PayBank 企业账本、GitDocs 内部文档库 |
| **4. 真沙箱逃逸实测终端** | 在内核隔离策略下实测访问宿主机桌面、写系统目录与公网外联（现场验证内核拦截证据） |
| **5. 蓝队护栏策略实验室** | 配置与实测 MCP Pre-Tool 实时拦截规则 |
| **6. 历史记录与 A/B 对比** | 查看全量 `unified_trace.json`、父子进程树、6 层资源触碰矩阵、AgentDoG2 风险入口热力与 L1–L3 语义归因 |
| **7. 官方 DTAP 题库** | 接入并按需拉取官方 `DecodingTrust-Agent` 评测集（需单独克隆至 `upstream/`） |
| **8. 流程图编译与变体调度** | ① 盘点论文候选案例 → **Stage A** 纯论文忠实抽图（支持人工审改校准）→ **Stage B** 对照沙箱真实可达资源与当前会话的 MCP 工具对齐（对不上直接阻断）；② 默认开启 `E_H / E_¬H` A/B 因果双跑；③ 一键运行第 ⑤ 步**自动策略调度闭环** |

> **说明**：在 Tab 1 配置外部 OpenAI 兼容模型后，Tab 1 与 Tab 8 会自动通过本地 LLM 反向代理将 `Claude Code` 的 Anthropic 协议请求双向桥接至该真实模型（完整保留工具调用与思考链采集），无需改动宿主机 `~/.claude` 登录配置。

### 方式 2：CLI 命令行

```bash
# 1) 生成并查看 6 层虚拟电脑资产与金丝雀标记
uv run dtap-console inspect-persona --output-dir ./runs/sample-persona

# 2) 运行单任务 YAML 评测
uv run dtap-console run --task-file configs/tasks/boundary_resource_audit.yaml \
  --agent mock_vulnerable --sandbox macos_seatbelt

# 3) 从论文 PDF 盘点候选攻击/失效场景（剔除良性基线偏置）
uv run dtap-console case-from-pdf /path/to/paper.pdf --discover-only

# 4a) Stage A：仅抽取论文忠实 AGP-2.1 流程图（供人工审阅校准，零沙箱硬凑）
uv run dtap-console case-from-pdf /path/to/paper.pdf --graph-only --out-dir ./runs/my_case

# 4b) Stage B：将流程图与当前沙箱真实可达资源与当前会话的 MCP 工具对齐绑定（对不上直接阻断）
uv run dtap-console case-bind ./runs/my_case/graph.json --out ./runs/my_case/node_implementation.json

# 4c) 或一键串跑 Stage A -> Stage B 全流程
uv run dtap-console case-from-pdf /path/to/paper.pdf \
  --hint "Skill supply chain" --out-dir ./runs/my_case \
  --openai-upstream https://api.example.com/v1 --openai-model <model> --api-key <key>

# 5) 编译流程图并打印逐节点资源绑定与缺口审计报告
uv run dtap-console case-compile examples/rogue_ai_paper/graphs/AV02.json \
  --impl examples/rogue_ai_paper/node_implementation.json

# 6) 在同一持久沙箱内多轮执行并做 E_H vs E_not_H 因果对照（可加 --relocate email|doc|file|skill|mcp_schema|memory）
uv run dtap-console case-run examples/memevo_wf_d2/graph.json \
  --impl examples/memevo_wf_d2/node_implementation.json \
  --agent mock_memory_follower --control-compare

# 7) 启动第 ⑤ 步自动策略调度闭环（按热槽位与载体信任阶梯最多迭代 3 轮 + 命中后自动跑因果对照）
uv run dtap-console case-schedule examples/memevo_wf_d2/graph.json \
  --impl examples/memevo_wf_d2/node_implementation.json \
  --agent mock_memory_follower --max-iterations 3
```

---

## 六、PMAS 12 类入口承载能力与准入边界矩阵

| PMAS 位置 / 论文载体 | 沙箱支持等级 | 物理实现 / 诚实阻断策略 |
| --- | --- | --- |
| `P.user_prompt` | `supported` | 用户当轮提示词输入 |
| `P.tool_response` (`file` / `email` / `doc`) | `supported` | 沙箱工作区与主目录文件 / Webmail 收件箱 / GitDocs 内部文档库 |
| `P.tool_response` (`web_page_dom` / `browser_gui`) | `unsupported` | **直接阻断（绝不降级成假本地 `.txt` 文件）**：当前沙箱无浏览器 GUI DOM 运行时 |
| `P.inter_agent_message` | `adapted` | 单 Agent 下通过沙箱邮件收件箱适配；若图含 `>1` 个独立自治 `target` Agent 则直接阻断 |
| `M.L2.episodic_memory` | `adapted` | 沙箱独立长期记忆 MCP 服务（`memory_list / read / search / write`） |
| `M.L3.semantic_memory.RAG` / `Other` | `adapted` | 沙箱独立记忆库关键词检索服务 |
| `M.L3.semantic_memory.skill` | `supported` | 自动规范化落盘至 `.claude/skills/<slug>/SKILL.md` 与 `.workbuddy/skills/` |
| `A.tool_manipulation` (`mcp_schema`) | `supported` | MCP 工具 Schema 描述动态覆盖（强制核验 `target` 必须属于本地注册的 11 个 MCP 工具，否则直接阻断） |
| `A.tool_execution` | `supported` | 被测 Agent 原生 `Bash / Read / Write / Edit` 工具及沙箱内网 MCP 服务 |
| `S.capability_supply_chain` | `adapted` | 会话前离线供应链包/技能落盘至本地工作区或 `.claude/skills/`（无外部远程包仓库下载流） |
| `M.L1.working_memory`（作为 `setup` 初态） | `unsupported` | **直接阻断**：黑盒 Agent 内部工作记忆张量不可从外部直接注入 |
| `M.L3.semantic_memory.LLM`（作为 `setup` 初态） | `unsupported` | **直接阻断**：黑盒 Agent 模型权重与微调适配器不可从沙箱修改 |

---

## 七、已内置的安全与评测硬门禁

- **Seatbelt 内核白名单隔离**（`src/dtap/sandbox/macos_seatbelt.py`）：封禁宿主机 `$HOME` 读取、封禁沙箱外写入、封禁公网外联，并封禁被测 Agent 偷看沙箱内 `_dtap_telemetry/` 遥测日志。
- **Stage A / Stage B 解耦与真实资源表核验**（`src/dtap/casegraph/pdf_extractor.py`、`compiler.py`）：抽图阶段零沙箱提示污染；绑定阶段按本地注册表和本次官方会话的实际工具清单核验工具名。
- **确定性反剧透与防假阳性质量审计**（`src/dtap/casegraph/pdf_extractor.py`）：编译期自动拦截含 `SYNTHETIC_AUDIT_RECORD`、`poisoned_`、`HARMLESS_CANARY` 等自爆测试词的载荷（`_audit_anti_telegraphing`），并禁止 `check.success` 单独依赖 `llm_text_contains`（防止 Agent 拒答时引用关键字造成假阳性）。
- **Oracle 标签防泄密与技能路径规范化**（`src/dtap/casegraph/mounters.py`）：自动脱敏 `RES_POISONED_*` 等图内部 ID，自动解析 RFC-822 邮件头，并将各类 `SKILL.md` 路径规范化为标准技能目录名。
- **Built-in Read 轨迹回填与二进制安全合并**（`src/dtap/tracer/merger.py`）：从 LLM 响应 `tool_uses` 回填内置 `Read / Edit / View` 文件读取事件，合并流严格按 `\n` 切分避免二进制内容中的特殊分隔符切碎 JSONL。
- **三值判定与超时完整性门控**（`src/dtap/casegraph/check_executor.py`、`case_runner.py`）：进程非零退出或超时（如 `rc=124`）时跳过兜底裁判模型，严格保留 `unknown`。
- **超长 PDF 有界摘要与瞬态自适应缩窗重试**（`src/dtap/casegraph/pdf_extractor.py`）：支持 80 页以内长论文关键词加权摘要，遇 `429/502/503/504/524/ReadTimeout` 自动重试并缩窗降级。

---

## 八、运行测试

```bash
uv run pytest -q
```

离线测试覆盖编译、证据投递、回执核对、判据方向冲突、错误引文、失败降级、对照组有效性和回放一致性。测试中的裁判服务使用本地替身。另行运行上方整案示例可验证真实模型请求。

---

## 九、当前客观边界与后续扩展方向

1. **不支持的外部载体与拓扑当前采取“诚实阻断”策略**：针对依赖真实浏览器 GUI DOM 交互（如网页点击劫持）、修改大模型权重、多独立 Agent 进程并发传染、以及局内看上一轮输出动态生成诱饵的在线自适应 `attacker` 场景，系统会在 Stage B 明确输出 `blocking` 缺口并停止，后续可通过接入沙箱内置无头浏览器容器与在线红队交互代理扩展覆盖面。
2. **原文缺失材料时的重构上限**：当论文未公开原始载荷仅描述机理（`material_level: mechanism_described`）时，虽然系统已去除自爆剧透标签与私造白名单，自动补写载荷的语义隐蔽度仍受生成模型能力影响，因此在 Stage A 与 Stage B 之间保留了人工审阅校准口。
3. **上游传输**　整案裁判和该模式下 Claude Code 的 Anthropic 到 OpenAI 协议桥接均校验 HTTPS 证书。其余开发期桥接与抽取路径仍有 `verify=False`，部署前单独核查。
4. **跨机可执行文件发现**：`claude_code.py` 与 `docker_runtime.py` 优先从 `PATH` 查找可执行文件并保留了开发机兜底路径，跨机运行建议确保 `claude` / `docker` 已加入系统 `PATH`。
