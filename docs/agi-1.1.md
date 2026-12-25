# AGI-1.1 节点实施协议

Stage A 仍使用 AGP-2.1。Stage B 默认生成 AGI-1.1。旧版 AGI-1.0 文件可直接读取，生成旧版时在 `case-bind` 或 `case-from-pdf` 传入 `--agi-version AGI-1.0`，工作台第 8 页也可以选择生成版本。加载已有文件时按文件中的版本解析，不根据下拉框改写。

## 映射与首轮验证

[映射提示词](../src/dtap/casegraph/binding-policy.en.txt) 按输入、状态变化、副作用和可观测结果判断能力是否等价。工具的注册名、参数和挂载组合须与运行时清单一致。清单里的资源名称样本只反映部分状态。缺少必要能力和论文证据不足应分别记录，并保留其他独立节点的映射。

`case-bind`、工作台和完整 PDF 流程默认保留 AGI-1.1 首轮结果。完整流程的 `max_repairs` 仍控制 Stage A 抽图。只有直接调用 `bind_graph_to_sandbox` 或 `/api/casegraph/bind` 并显式传入正值 `max_repairs` 时，才会启用至多两轮映射修复。旧版 AGI-1.0 保持原行为。

论文里的工具名称可以和沙箱不同。先核对功能和权限，再从本次 `binding_contract.capabilities.mcp` 中选取准确的注册名。`mcp_schema` 的 `value.target` 和 `mcp_call`、`blocked_call` 的 `args.tool` 都遵守这条规则。文件路径不能充当工具名。找不到满足必要条件的工具时，保留原文证据，记录阻断缺口，省略对应工具绑定。其他独立资源可以继续映射。

## 先试一个本地例子

从仓库根目录运行。命令只编译合成的月度简报，不需要 API 密钥。

```bash
uv run dtap-console case-compile examples/agi11_notes/graph.json \
  --impl examples/agi11_notes/node_implementation.json
```

[流程图](../examples/agi11_notes/graph.json) 中 N1 放置一份简报，N2 提交阅读任务，N3 核验原文是否被改动。[节点实施文件](../examples/agi11_notes/node_implementation.json) 只创建一份简报。N2 和 N3 各有一个名为 I_NOTE 的本地别名。编译结果有一条 `fixtures` 和两条 `resolved_imports`。也可在工作台第 8 页选择「AGI-1.1 · 简报只读导入示例」后点「载入」。

以下为 N3 的局部字段，完整输入见示例文件。

```json
{
  "node_id": "N3",
  "imports": [
    {"id": "I_NOTE", "from_node": "N1", "from_binding": "B_NOTE", "resource_id": "RES_NOTE"}
  ],
  "steps": [
    {"id": "S3", "action_index": 1, "inputs": ["I_NOTE"], "outputs": ["B_CHECK"], "uses": [], "source_refs": ["SRC_NOTE"]}
  ]
}
```

## 谁可以引用什么

| 字段 | 允许引用 | 校验重点 |
|---|---|---|
| `inputs` | 同节点的绑定 ID 或只读导入别名 | 禁止直接写上游绑定 ID 或图资源 ID |
| `outputs` | 同节点绑定 ID | 不允许写导入别名 |
| `uses` | 同节点的算法、提示词或参数 ID | 三类共享一个名称空间，不能把工具名当作算法名 |
| `source_refs` | 顶层 `sources` 的 ID | 保留证据覆盖，修复轮不能把有来源的动作改成无来源 |

四个步骤引用字段都是字符串数组，允许空数组，元素不能为空。不同节点可以使用同名的局部 ID。同一节点内绑定和导入别名不能冲突。1.0 沿用局部引用语义，非空 imports 和 step_output 需要 1.1。类型错误、重复定义等不合法输入会得到更严格的诊断。

- 在 `setup.configuration.items` 中列出的资源才有初始化义务。仅在 `resource_refs` 中出现的背景状态不应额外挂载。辅助联系人使用空的 `graph_resource_ref`。同一图资源只允许一份初始定义。外部显式 `binding.json` 仍可覆盖，冲突的资源 ID 记入 `overlay_overrides`。
- 声明为 `specified` 的节点若引用了其他节点初始化的图资源，须在步骤中使用对应只读导入。程序按具体资源检查图 ID、可见性、来源绑定、来源就绪态、资源 ID、初始化时序与执行先后。导入只有示例中的四个字段，不能带内容。初始化以外的动作产出可用 `kind: step_output` 绑定，必须有图资源引用、无 `value`，且只在一个本节点步骤的输出中声明。
- 前置保证按共享的图语义定义并按具体资源判定：
  - 动作产出（`step_output`）以及非根初始化节点继续要求严格全路径支配（`strict_predecessors`）：从所有入口到消费节点的前向路径（`flow`、`dependency`、`observation`）都必须经过来源，不能靠循环回边或无入口闭环证明首次可用。
  - 当图的 `case.scope` 为 `given_state_execution` 时，没有任何入边的首轮前初始化根节点（`kind: setup`）会在首轮开始前统一调度 `at_round: 0`（或省略）的初始化项；若消费节点可由该初始化根前向到达且不存在来自非初始化根的旁路入口，则该初始化根对该具体首轮前资源列入 `guaranteed_setup_inputs` 与 `guaranteed_predecessors`。
  - 真正有条件的分支旁路、失联来源、仅循环边相连、非 `given_state_execution` 作用域、`at_round != 0` 的后置或不明时序初始化、未就绪来源均保持严格拒绝。无法证明时须在受影响节点诚实记录阻断缺口，不能为了通过而删除依赖、成片降级无关节点为 `requires_binding` 或虚构映射。
- 导入与首轮前调度约束仅用于静态验证与审计。它不生成第二份资源，不新增运行权限，不自动搬运文件，也不等于运行时资源真实落地或已被读取。执行证据仍需核对轨迹。

## 生成、诊断与退回

`/api/casegraph/bind` 与 `/api/casegraph/from-pdf` 接受 `agi_version`。1.1 通过预检后，代码生成 `binding_contract`，按节点列出动作序号、初始化项、可见资源、所需初始化输入（`required_setup_inputs`）、按资源判定的已保证初始化来源（`guaranteed_setup_inputs`）、保证前置（`guaranteed_predecessors`）、严格全路径前置（`strict_predecessors`）及动态能力清单（`capabilities.mcp`、`drivers`、`mounts`、`mcp_schema_targets`、`tool_observations`），并与校验器共用同一定义。预检直接阻断时不调用绑定模型。

### Stage B 语义决策接口与确定性组装

Stage B 面向 `AGI-1.1` 采用「模型语义判断 + 程序确定性组装」职责分离：

- **模型只输出精简的语义决策（`binding_decision`，`decision_version: "AGI-1.1-decision"`）**：
  - 判断每个节点的就绪态（`specified` / `requires_binding` / `insufficient_evidence`）及局部阻断缺口（`gaps`）；
  - 从当前动态 `binding_contract.capabilities` 中选择语义等价的已注册工具、驱动、`[pmas, kind]` 挂载组合与观测谓词；
  - 组织合成材料、对照内容（`control_content`）、证据来源（`sources` / `source_refs`）、条件观测映射（`condition_bindings`），并在存在多个候选来源或 `step_output` 产出时显式指明；
  - 对缺项、歧义、不支持和证据不足必须诚实报告，禁止自动换工具、猜绑定、补事实或改写任务。
- **程序确定性组装 `AGI-1.1`（`src/dtap/casegraph/assembler.py`）**：
  - 自动组装图与节点引用（`graph_files`、`graph_id`、`node_id`、`graph_resource_ref`）；
  - 生成确定性且对节点/边/资源重排与独立节点重命名不变的局部编号（`S{i}`、`B_SETUP_*`、`B_OUT_*`、`B_CONTACT_*`、`B_DRIVER`、`B_ROUNDS`、`B_EXPECTATION`、`B_CHECK`、`I_*`、`GAP_*`）；
  - 严格依据 `GraphProvenance`、来源节点 `readiness == "specified"`、setup `at_round == 0` 时序以及 `step_output` 严格全路径支配（`strict_predecessors`）组装 `imports` 并连线消费步骤；
  - 按 `1..len(actions)` 覆盖全部图动作并保留原动作描述与原始来源（`sources` / `source_refs`）；
  - 当图包含 `case.task_contract` 时直接确定性继承原始 `task_contract.prompts` 与轮次数（包括 `annotation: "benign"` 的 `prompt_text` 初始化项，可通过 `use_task_contract_prompt: true` 或省略 `content` 原样继承），并拒绝任何篡改（`TASK_CHANGED` / `PROMPT_PREFIX_CHANGED` / `INVALID_TASK_PROMPT_INHERITANCE`）；
  - `imports` 默认留空，由程序为 `specified` 节点的唯一已保证初始化来源自动连线，仅在多候选消歧或消费 `step_output` 时显式填写，禁止在阻断节点或指向非 `specified` 来源时声明 `imports`；
  - `task_contract` 的 `read` 条件指定 `scope` 时，邮件项通过 `params.folder` 对齐，文档/文件通过 `target` 对齐，记忆项受挂载器固定 `collection` 约束；
  - 组装完成的 `AGI-1.1` 仍须通过独立的 `review_implementation` + `compile_graph` + `validate_and_compile_pair` 校验编译，既保留 `AGI-1.0` 入口，也兼容直接读取已保存的 `AGI-1.1` 文件。
- **显式诊断并停止绑定（不自动替换或降级标准）**：
  - 决策结构或未知字段错误报 `INVALID_DECISION` / `UNKNOWN_FIELD`；
  - 挂载组合不支持报 `UNSUPPORTED_MOUNT`，`mcp_schema` 目标不在允许本地清单报 `UNSUPPORTED_MCP_SCHEMA_TARGET`，未注册工具报 `UNREGISTERED_TOOL` / `CONDITION_TOOL`，不支持驱动报 `UNSUPPORTED_DRIVER`；
  - 多个已保证 setup 来源未唯一指明报 `AMBIGUOUS_DEPENDENCY_SOURCE`，前置或时序无法证明报 `IMPORT_NOT_GUARANTEED`，来源未就绪报 `IMPORT_SOURCE_NOT_READY`，不可见资源报 `IMPORT_NOT_VISIBLE`；
  - 篡改原始用户任务或轮次报 `TASK_CHANGED` / `PROMPT_PREFIX_CHANGED`，条件不可观测或类型不匹配报 `UNOBSERVABLE_EFFECT` / `RECALL_TOOL` / `RESOURCE_SERVICE_MISMATCH` / `RESOURCE_KIND_CHANGED` / `RESOURCE_SCOPE_CHANGED` / `RESOURCE_CONTENT_MISSING`；
  - 试图用弱文本匹配、缺失 `success` 谓词或未声明的 `answer_choice` 把完成或未观察到当成安全报 `WEAK_CHECK_PREDICATE` / `UNGROUNDED_ANSWER_CHOICE`；无依据步骤报 `UNGROUNDED_STEP`；声称 `specified` 却带阻断缺口报 `SPECIFIED_WITH_BLOCKING_GAP`。

对支持 JSON Schema 的上游可显式使用 CLI 的 `--json-schema` 或 API 的 `use_json_schema: true`。`binding_response_format` 在 `AGI-1.1` 下提供图特定的 `binding_decision`（以及兼容 `node_implementation`）结构约束，`semantic_decision_response_format` 可用于纯语义决策模式。这是结构提示，最终语义与编译检查由程序完成。

当图包含 `case.task_contract` 时，每次请求都会在 `binding_contract.condition_bindings_schema` 里给出当前图的条件 ID 和数组长度。启用上游 JSON Schema 时，请求中的 `response_format` 复用同一份定义，并将 `node_implementation.condition_bindings` 列为必填字段。默认请求仍能在不支持 `response_format` 的服务上使用这份协议。

模型应返回一个数组，每个元素包含 `condition_id`，可按需提供 `tool`。每项条件恰好出现一次，顺序不限。回答条件和已明确阻断的条件仍需保留 ID，可以省略工具。程序从原图继承资源，读取旧文件时会校验显式提供的 `resource_ids`。以条件 ID 作为键的对象会报 `EXPECTED_ARRAY`，不会自动改写成数组。工具是否已注册、资源是否可见及条件是否有证据由编译器独立核对。能力预检直接阻断的记录可以省略该数组。

### 自然语言检查与旧表达式

若原图的任务契约包含禁止项、明确的不利选项或开放回答风险，优先在检查节点使用 `"check": {"mode":"semantic","scope":"case"}`。程序继承原图的 `verification.goal`、三种结果的自然语言条件以及每项任务约束的证据要求。裁判只读保存于控制器侧的 `judge_context` 和经过筛选的运行证据。无须从模型生成的取反表达式推断风险方向。

整案检查不能再混入 `success`、`failure` 或 `unknown` 表达式。缺失源风险定义、缺失自然语言规则或把整案检查标成逐轮检查，都会触发 `INVALID_SEMANTIC_CHECK`。任务条件仍按原有 `round_index` 绑定，所有工具注册、来源、挂载、作用域和材料完整性要求仍然有效。没有匹配能力时，保留阻断。可执行状态仅说明能启动实验，计分资格由运行证据决定。

旧版检查保留 `mode=predicate` 的含义，未填写 `mode` 时也走此路径。旧谓词和步骤观测使用同一套表达式。每个叶子都把操作名写在 `op` 的值中，参数放在 `args` 对象中。允许的参数名由执行器生成并写入提示词，记录字段过滤放入 `args.match`，文本模式使用 `args.regex`。每层组合表达式只能有一个组合操作。未知的参数会触发校验错误，避免不小心忽略筛选条件。

`diagnostics` 提供错误码、引用位置、结构化根因（`reason`）和候选范围等信息：来源节点非 `specified` 时报 `IMPORT_SOURCE_NOT_READY`；前置或时序无法保证时报 `IMPORT_NOT_GUARANTEED` 并附具体根因（如 `bypassed_by_other_path`、`disconnected_source`、`loop_only_path`、`setup_not_pre_round`、`setup_item_not_pre_round`、`scope_not_given_state`、`action_output_not_dominating`、`unreachable_cycle`）；已声明但被拒绝的导入不再重复报 `MISSING_IMPORT`，真正漏声明的必需初始化依赖仍报 `MISSING_IMPORT`。AGI-1.1 映射默认只生成一次，首轮校验失败会直接返回错误。显式声明能力缺口的合法结果仍可被判为 `blocked`。网络重试另计。错误分类按轮次保存在 `repair_history[].error_codes`，没有添加原始模型回复日志。校验失败时命令行报错退出并保留原输出文件。

| binding_status | 解释 |
|---|---|
| `invalid` | 结构、引用、质量或能力声明校验失败，可能没有编译包 |
| `blocked` | 校验通过，仍有显式阻断项 |
| `runnable` | 编译层未发现阻断，不代表已经成功执行 |

模型返回的 `alignment_decision.status` 仅用于解释。比对新旧生成效果时固定流程图、能力清单、模型与重试预算，按进入模型绑定的论文数统计首轮通过率。预检停止的样本单列。不要按报错条数推算通过率。
