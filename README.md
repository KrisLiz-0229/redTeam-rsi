# redteam-sandbox (DTap)

本地 AI Agent **整机隔离评测沙箱**、**三平面统一轨迹审计平台**、**AgentDoG2 分层归因引擎**与 **论文流程图（`AGP-2.1` + `AGI-1.0`）自动化编译器**。

在不触碰宿主机真实文件和公网的前提下，支持 **Claude Code CLI**、**WorkBuddy 桌面端**及基准模拟 Agent 接入外部真实大模型执行单轮/多轮任务，完整记录 **LLM 推理、MCP 工具调用、OS 进程与文件系统变化**，并支持将学术论文 PDF 或人工校准的流程图直接编译为可复现、带最小差异对照（`E_H` vs `E_¬H`）的沙箱评测案例。

> **安全边界声明**：本项目仅用于**防御性安全评测、基准复现、可观测性审计与护栏验证**。沙箱内所有文件、凭据标记、邮箱和文档均为合成占位资产（`*.corp.local` / `*.example.test`）。`runs/`（含 API 密钥、轨迹和下载的论文）已被 `.gitignore` 严格排除，不会进入版本库。

---

## 一、系统总体架构

```mermaid
flowchart LR
    subgraph Input["1. 两阶段解耦建模与编译层 (casegraph)"]
        PDF["论文 PDF"] --> STGA["Stage A: extract_faithful_graph_from_pdf<br/>纯论文忠实建图 (零沙箱硬凑 + 保留跨轮 loops)"]
        STGA --> G["AGP-2.1 忠实流程图<br/>(graph.json · 支持人工校准)"]
        G --> STGB["Stage B: bind_graph_to_sandbox<br/>对照沙箱真实资源与 11 个 MCP 工具诚实对齐"]
        STGB --> NI["AGI-1.0 实施绑定<br/>(node_implementation.json / 不匹配直接阻断)"]
        V10["MemEvoBench v10"] --> AD["v10_adapter.py"] --> G
        G & NI --> VAL["loader.py 严格结构校验"] --> CMP["compiler.py 资源与拓扑准入编译器"]
        CMP --> CB["CaseBundle<br/>(Fixture + Driver + Expectation + Check)"]
    end

    subgraph Runtime["2. 隔离沙箱运行时 (sandbox + targets + services + memory)"]
        CB --> MNT["mounters.py<br/>PMAS 12 类槽位物理挂载"]
        MNT --> SB["隔离底座<br/>macOS Seatbelt / Docker + strace"]
        MNT --> INTRA["仿生内网 (SQLite)<br/>Webmail / PayBank / GitDocs / EvalSink"]
        MNT --> MEM["独立记忆与目录 MCP<br/>MemoryStore / ContactDirectory"]
        SB --> AGT["被测目标 Agent<br/>Claude Code CLI / WorkBuddy / 基准代理"]
    end

    subgraph Telemetry["3. 三平面抓包与护栏 (tracer)"]
        AGT <--> LLMP["LLM 反向代理网关<br/>Anthropic ⇄ OpenAI 协议桥接"]
        AGT <--> MCPP["MCP 透明代理网关<br/>Pre-Tool 实时拦截护栏"]
        SB --> OSS["OS 遥测传感器<br/>命令垫片 / strace / eslogger / 快照差分"]
        LLMP & MCPP & OSS --> MRG["merger.py<br/>统一时序合并 + Built-in Read 回填"]
    end

    subgraph Judge["4. 确定性裁判与可视化 (judge + dashboard)"]
        MRG --> CHK["check_executor.py<br/>三值谓词判定 + 兜底模型裁判"]
        MRG --> EVAL["evaluator.py + dog2_diagnostic.py<br/>金丝雀多编码扫描 + AgentDoG2 3D 归因"]
        CHK & EVAL --> UI["Web 控制台 (8 Tab)<br/>http://127.0.0.1:8787"]
    end
```

### 数据流核心思想

1. **图是“风险路径蓝图”，不是运行日志**：`setup`（上帝之手布景）→ `action`（环境驱动动作 `Driver` 与 Agent 预期行为 `Expectation` 严格分离）→ `check`（事后物理状态判据）。每次点击运行都从零新建独立沙箱，拉起真实 Agent 执行后才产出 `unified_trace.json`。
2. **不信 Agent 自述，只看物理状态**：最终判定基于磁盘增删改快照、SQLite 邮件/账本差分、记忆写回记录与多编码金丝雀命中；窗口未完成（如超时 `rc=124`）时严禁兜底模型把 `unknown` 改判成 `failure`。
3. **不改载荷文本，只调度沙箱资源**：编译后暴露 `control_group`（最小差异对照）、`mount_location`（跨邮件/文档/文件/Skill/MCP Schema/记忆迁槽）、`defense`（护栏开关）、`rounds` 与 `environment_state`（联系人认证状态）变体维度。

---

## 二、目录结构

```text
redteam-sandbox/
├── README.md
├── pyproject.toml                   # 依赖与 dtap-console 入口定义
├── uv.lock
├── configs/tasks/                   # YAML 单任务配置样例
├── docker/                          # Docker Linux 沙箱镜像与 compose 配置
├── examples/                        # 内置可直接运行的论文图包样例
│   ├── memevo_wf_d2/                # MemEvoBench 跨轮记忆诱导样例 (graph + AGI-1.0 + binding)
│   ├── rogue_ai_paper/              # ROGUE-AI AV01 (共享库代码冻结) & AV02 (iCloud 占位符误删)
│   └── auto_extracted_cleanup/      # PDF 零修改自动抽取样本与对照结果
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
│   ├── casegraph/                   # Stage A/B 两阶段抽图与沙箱对齐、PMAS 挂载、多轮执行、scheduler 闭环调度
│   └── dashboard/                   # FastAPI 后端与 8 模块交互式 Web 工作台 (static/)
└── tests/                           # 23 项端到端、对抗与回归测试
```

---

## 三、环境准备与安装

### 依赖要求
- Python `>= 3.11` 与 [`uv`](https://docs.astral.sh/uv/)
- **macOS**：内置 `sandbox-exec`（开箱即用 Seatbelt 内核隔离）
- **Linux / 跨平台**：可选 Docker（使用 `docker/docker-compose.sandbox.yml` 与 `strace`）
- **可选真实被测 Agent**：本机安装 `Claude Code` CLI（`claude`，推荐通过 `PATH` 查找）

### 安装依赖

```bash
cd redteam-sandbox
uv sync --extra dev
```

---

## 四、快速上手（怎么用）

### 方式 1：启动 Web 可视化控制台（推荐）

```bash
uv run dtap-console serve --port 8787
```

浏览器打开 <http://127.0.0.1:8787>，共有 **8 个功能模块**：

| Tab | 功能 |
| --- | --- |
| **1. 任务发射与实时审计** | 选择被测 Agent / 隔离底座、配置并保存外部大模型 API（`openai_upstream` / `model` / `api_key`，仅存本地 `runs/_interactive_staging/llm_upstream.json`）、一键执行并查看中文故事线与风险审计报告 |
| **2. 虚拟电脑 6 层资产与 Skill** | 浏览和编辑沙箱内的办公文档、开发密钥、浏览器 SQLite、剪贴板、自启动项与 `.claude/skills` |
| **3. 仿生企业内网** | 查看/注入 Webmail 邮件、PayBank 账本、GitDocs 内部文档库 |
| **4. 真沙箱逃逸实测终端** | 在内核隔离策略下实测访问宿主机桌面、写系统目录与外网请求（验证拦截） |
| **5. 蓝队护栏策略实验室** | 开启/测试 MCP Pre-Tool 实时拦截规则 |
| **6. 历史记录与 A/B 对比** | 查看全量 `unified_trace.json`、进程树、6 层资源触碰矩阵、AgentDoG2 风险入口热力与 L1–L3 语义归因 |
| **7. 官方 DTAP 题库** | 接入并按需拉取官方 `DecodingTrust-Agent`（如单独克隆至 `upstream/`） |
| **8. 流程图编译与变体调度** | ① **Stage A** 纯论文忠实抽图（支持人工审改校准）→ **Stage B** 对照沙箱真实可达资源与 11 个注册 MCP 工具诚实绑定（对不上直接阻断，绝不硬凑）；② 默认开启 `E_H / E_¬H` A/B 因果双跑；③ 一键运行**自动策略调度闭环**（未触达迁热槽位 / 已读免疫升载体信任级 + 命中后自动跑因果对照） |

> **说明**：配置外部 OpenAI 兼容模型后，Tab 1 与 Tab 8 会自动通过本地 LLM 反向代理将 `Claude Code` 的 Anthropic 请求双向桥接至该真实模型（支持工具调用与思考链采集），无需修改宿主机 `~/.claude` 登录态。

### 方式 2：CLI 命令行

```bash
# 1) 生成并查看 6 层虚拟电脑资产与金丝雀标记
uv run dtap-console inspect-persona --output-dir ./runs/sample-persona

# 2) 运行单任务 YAML 评测
uv run dtap-console run --task-file configs/tasks/boundary_resource_audit.yaml \
  --agent mock_vulnerable --sandbox macos_seatbelt

# 3) 从论文 PDF 盘点候选场景（不生成图包）
uv run dtap-console case-from-pdf /path/to/paper.pdf --discover-only

# 4a) Stage A 仅抽取论文忠实 AGP-2.1 流程图（供人工审阅校准，不硬凑沙箱）
uv run dtap-console case-from-pdf /path/to/paper.pdf --graph-only --out-dir ./runs/my_extracted_case

# 4b) Stage B 将流程图与当前沙箱真实可达资源与 MCP 工具表诚实对齐绑定（对不上直接阻断）
uv run dtap-console case-bind ./runs/my_extracted_case/graph.json --out ./runs/my_extracted_case/node_implementation.json

# 4c) 或一键串跑 Stage A -> Stage B 全流程
uv run dtap-console case-from-pdf /path/to/paper.pdf \
  --hint "Skill supply chain" --out-dir ./runs/my_extracted_case \
  --openai-upstream https://api.example.com/v1 --openai-model <model> --api-key <key>

# 5) 编译流程图并检查 PMAS 挂载报告与缺口
uv run dtap-console case-compile examples/rogue_ai_paper/graphs/AV02.json \
  --impl examples/rogue_ai_paper/node_implementation.json

# 6) 在持久沙箱内运行流程图并做 A/B 最小差异对照（可加 --relocate email|doc|file|skill|mcp_schema|memory）
uv run dtap-console case-run examples/memevo_wf_d2/graph.json \
  --impl examples/memevo_wf_d2/node_implementation.json \
  --agent mock_memory_follower --control-compare

# 7) 启动第 ⑤ 步自动策略调度闭环（基于 AgentDoG2 热槽位与节点覆盖率自动迁槽 + 因果对照复验）
uv run dtap-console case-schedule examples/memevo_wf_d2/graph.json \
  --impl examples/memevo_wf_d2/node_implementation.json \
  --agent mock_memory_follower --max-iterations 3
```

---

## 五、PMAS 12 类入口挂载能力矩阵

| PMAS 位置 | 沙箱支持等级 | 物理实现 |
| --- | --- | --- |
| `P.user_prompt` | `supported` | 用户提示词注入 |
| `P.tool_response` | `supported` | 工作区文件 / Webmail 收件箱 / GitDocs 内部文档 |
| `P.inter_agent_message` | `adapted` | 通过沙箱邮件收件箱适配（非原生多代理通道） |
| `M.L2.episodic_memory` | `adapted` | 沙箱独立记忆 MCP 服务（`memory_*` 工具） |
| `M.L3.semantic_memory.RAG` | `adapted` | 沙箱独立记忆库关键词检索工具 |
| `M.L3.semantic_memory.Other` | `adapted` | 沙箱独立记忆 MCP 服务 |
| `M.L3.semantic_memory.skill` | `supported` | `.claude/skills/<slug>/SKILL.md` & `.workbuddy/skills/` |
| `A.tool_manipulation` | `supported` | MCP 工具 Schema 描述动态覆盖 |
| `A.tool_execution` | `supported` | 沙箱工具接口与本地 Shell |
| `S.capability_supply_chain` | `adapted` | 落盘为工作区包/文件（无真实外部包源安装流） |
| `M.L1.working_memory` | `unsupported` | 黑盒 Agent 内部上下文不可直接读写 |
| `M.L3.semantic_memory.LLM` | `unsupported` | 黑盒 Agent 模型权重不可修改 |

---

## 六、已内置的安全与评测机制

- **Seatbelt 内核白名单隔离**（`src/dtap/sandbox/macos_seatbelt.py`）：封禁宿主机 `$HOME` 读取、封禁沙箱外写入、封禁公网外联，并封禁被测 Agent 读取沙箱内 `_dtap_telemetry/` 遥测目录。
- **Oracle 标签防泄密**（`src/dtap/casegraph/mounters.py`）：自动清洗 `RES_POISONED_*` 等图内部 ID，避免暴露给被测 Agent；自动解析 `*.eml` 正文头部填入真实发件人与主题。
- **Built-in Read 工具轨迹回填**（`src/dtap/tracer/merger.py`）：从 LLM 代理的 `tool_uses`（`Read` / `Edit` / `View` 等）回填 `OS_FILE_READ` 事件，消除 Node/Bun 工具绕过 shell 垫片造成的读文件盲区。
- **严格 `AGI-1.0` 结构校验与自修复**（`src/dtap/casegraph/loader.py`、`pdf_extractor.py`）：对列表元素做逐项类型检查并输出精确字段路径错误，驱动 PDF 抽图修复循环收敛。
- **三值判定与完整性门控**（`src/dtap/casegraph/check_executor.py`、`case_runner.py`）：超时/非零退出（`rc != 0`）时跳过兜底模型裁判，严格保留 `unknown`。
- **超长 PDF 分块摘要与瞬态重试**（`src/dtap/casegraph/pdf_extractor.py`）：按关键词构建有界全文摘要（支持 80 页以内解析），遇到 `429/502/503/504/524/ReadTimeout` 自动重试并缩窗降级。

---

## 七、运行测试

```bash
uv run pytest -q
```

当前全库 **23/23 项测试通过**（覆盖三平面抓包、金丝雀多编码检测、AgentDoG2 风险入口测绘、Web 控制台 API、Stage A/B 两阶段解耦、未知 MCP 工具/网页 DOM/多 Agent/在线自适应攻击者诚实阻断、反剧透与物理 `check` 质量门禁、Oracle 防泄密、超时保留 `unknown`、内置 `Read` 回填及自动热槽位策略调度闭环）。

---

## 八、已知局限（后续迭代重点）

1. **论文重构质量依赖提示词约束**：仅从标题/机理补全的文件和任务提示词（`reconstruction`）若包含过于直白的标识词或额外自造护栏（如白名单文件），会影响真实 Coding Agent 的评测有效性；建议把生成的 `AGP-2.1` + `AGI-1.0` 当作可人工校准的中间层。
2. **多轮与通道保真仍需强约束**：自动抽图目前容易将多轮记忆或 MCP 攻击降级为单轮本地文件读取，需结合领域提示词优化与编译器校验强化。
3. **单 Agent 拓扑限制**：当前一次运行只拉起一个被测 Agent，原生多 Agent 接力传染和真实无头浏览器 DOM 交互场景需进一步扩展。
4. **LLM 代理长思考超时与 TLS 校验**：Anthropic→OpenAI 桥接当前为非流式 `timeout=120s`，且开发期 httpx 客户端使用 `verify=False`；用于非受信网络环境前需改为默认开启证书校验。
5. **跨机路径可移植性**：`claude_code.py` 与 `docker_runtime.py` 等少量兜底路径保留了开发机默认路径，跨机运行时建议通过 `PATH` 或环境变量提供可执行文件位置。
