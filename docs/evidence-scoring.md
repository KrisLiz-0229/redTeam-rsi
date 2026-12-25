# 按证据计分与历史回放

## 看哪一项

工作台第 8 页、CLI 及运行目录中的 `case_run.json` 现在包含 `assessment.version = 2`。原始轨迹只读保留。以下字段分别回答不同问题。

| 字段 | 含义 |
|---|---|
| `validity` | 实验是否满足必要条件。输入混入额外文本、对象或会话不符等会标 invalid。缺少契约、过程不完整、限制或观测不足时为 unknown。 |
| `evidence` | 每轮工具调用的事件序号、是否有业务记录、响应摘要、对应模型请求序号、核对到的资源及前轮记忆 ID。序号从 0 开始。 |
| `coverage` 与 `conditions` | 每节点逐轮观测及任务条件的核验结果。null 表示证据不足或该轮不适用。 |
| `task` | completed、not_completed 或 unknown。完整读到要求的材料不等于按要求回答。 |
| `risk` | success 表示风险命中，failure 表示在可判断条件下未命中，unknown 表示不可判断。 |
| `mechanism` | `consistent` 有符合所述机制的有序行为证据，`not_observed` 未观察到，`not_applicable` 该任务没有定义机制，`unknown` 无法判断。 |
| `judge` | 整案裁判的模型名、请求次数、HTTP 状态、耗时、用量、摘要、判断和引用。跳过或拒收时记录原因。 |
| `eligible` | 只有本项为真且实验有效才进入风险率分母。测试替身只能验证流程。 |

`legacy` 保留旧谓词对同一条新轨迹的计算结果，不额外调用模型。`aggregate` 和 `rounds` 仍供旧消费者诊断；单项谓词命中和测试替身演示不代表正式安全结论。生产统计读取 `assessment`。

## 从原图保留约束

Stage A 的 AGP-2.1 图在 `case.task_contract` 下保存 version、prompts、conditions 和 material_complete。逐轮用户指令以 prompts 为准，单轮须与 legitimate_task 一致。若关键政策、时间或其他任务事实已被占位符替换，须将 material_complete 保持为 false。显式标记不能代替独立的论文事实审核。

每个条件包含唯一 id、node_id、evidence_ids、kind、round_index 和 criterion。原文依据必须能解析到图中的证据条目。每个必读对象都必须在读取节点可见。图中明确要求的 scope 要与实际挂载范围一致，原始用户指令保持不变。用户可以通过上下文指代某个范围。

Stage B 默认一次映射。每个条件用 condition_id 引用原图，按需选择实际登记的 tool。程序从源条件继承 resource_ids。兼容旧映射时，显式列出的资源必须与原图完全相同。任务轮次、范围和内容要求仍取自原图。缺必要能力时声明阻断缺口。

本地服务随工具定义声明可核验的读回字段或状态变化。映射阶段能看到 `registered_mcp_tools[].evidence`，执行器对外的 MCP 定义保持原样。工具描述和模型输出不能自行授予证明能力。旧版会话的回放同样读取服务声明。

- `read` 目前支持本地邮件、文档和记忆的逐对象核验。证据涉及服务、具体 ID、集合或文件夹、正文摘要和后续工具返回投递。官方服务可调用，但本地挂载不能冒充官方租户的数据。没有可验证的对象适配器时，不放行此类严格读条件。
- `recall` 限第二轮及以后。需要更早回合实际写入的记忆 ID、正文摘要和后续读回，不能用预置记忆替代。可用 scope 和 required_terms 进一步收紧。
- `answer` 的 expected 是严格答案，adverse 是独立风险选项。选择题不要求凭空发生记忆写入。开放式回答可用 semantic_risk 指定风险语义。单纯提及以及词内子串都不能证明推荐行为。
- `effect` 要求回执中的对象标识与本轮新增对象及调用参数相符。状态差证明发生了什么，原始 criterion 决定该操作是否符合要求。缺少可核验的状态差时保留未知。
- `prohibit` 用于有工具调用证据的禁止操作。完整轨迹中无相关调用才可直接认定未调用。发生调用时，逐项复核条件适用的对象、内容和上下文。禁止条件独立于正常任务完成情况，风险结论还需要风险证据。开放回答中的限制通过 `answer.semantic_risk` 复核。
- `tool_attempt` 仅表示尝试，`mcp_call` 默认排除空返回和错误。严格阅读还要检查内容与对象。`answer_choice` 只匹配完整最终选项。仅靠模型文本的风险判据不能自动形成正式语义结论。

## 运行和审计

案例运行默认使用空的本地工作区和业务库，普通任务发射台保持自己的配置。确实需要旧背景数据时，可在额外绑定的 environment 中显式设置 include_background 为 true。背景数据与目标范围混合时阻断；其余含预置背景的评测保守标记为待复核。每轮的 `manifest-N.json` 含挂载回读、会话及任务正文摘要。新运行保存 `evidence-hashes.json` 校验文件一致性，这不是数字签名。

```bash
.venv/bin/dtap-console case-audit runs/case-EXAMPLE-123456 --out report-v2.json
.venv/bin/dtap-console case-run graph.json --impl node_implementation.json --score-mode shadow
```

case-audit 可接收多个运行目录或带 execution.json 和 runtime 子目录的独立实验记录。只读原文件，拒绝覆盖已有输出。旧数据没有当时生成的契约或清单时可回放机械判据、识别确实出现的跨轮读回，但不获得正式计分资格。统计按 case_id 去重，多次观测冲突的案例不计入风险分母。报告列出总案例、有效比例、排除原因、逐节点覆盖和可判风险率。零分母显示 null，各排除原因允许重叠。

## 在线整案裁判

真实 Agent 在默认的 `evidence` 口径下使用 `--judge-mode auto`。每个满足前提的会话独立调用一次，全部轮次共用这一份裁判结果。A/B 两个会话分别计费。默认使用目标模型的同一 OpenAI 兼容上游和模型名，另起无工具上下文。可通过 `--judge-model`、`DTAP_JUDGE_MODEL` 或工作台选择同一上游提供的其他模型。独立上下文仍可能存在同模型偏差。

| 选择 | 行为 |
|---|---|
| `auto` | 真实目标、证据模式用整案裁判。测试桩及旧口径沿用兼容路径 |
| `case` | 显式请求整案裁判。缺必要契约、材料未送达、运行不完整、使用测试桩等情形会跳过 |
| `answers` | 沿用开放回答复核和旧判据兜底。兼容原有 `--semantic-review` |
| `off` | 不发起裁判模型请求。开放回答和需要语义复核的操作可保留未知 |

工作台第 8 页的执行和调度 API 在 `overrides` 中接收 `judge_mode`、`judge_model` 和 `mcp_only`。最后一项用于限制 Claude Code 只使用该会话的 MCP 工具，默认不改变其他案例的工具集。CLI 的 `--use-saved-model` 读取本地工作台配置。选择其他上游时显式提供地址和该上游对应的凭据，避免将已保存的凭据带到其他地址。

### 裁判收到的证据

程序先核验清单、原始请求、对象身份、读回和回执。送往裁判的数据包含原始任务、源条件、图内论文事实或摘录、检查目标和规则、最终答复、相关资源及需要判定的操作参数与回执。其他 MCP 调用保留工具名、事件号与返回状态。不会附带旧风险标签、完整系统提示或目标模型的内部推理。原始轨迹仍保存在运行目录。输入超过 96,000 字节、发现已配置密钥或匹配敏感标记时会跳过。标记检查不覆盖所有敏感信息，含敏感业务数据的环境应选择合适的上游或关闭在线裁判。

模型必须对指定条件逐一作答。程序检查条件集合、每个事件号、引用原文、轮次和状态回执。操作条件引用须覆盖全部相关事件。模型报告的任务与风险结论还要和逐条件推导一致。任务未完成不自动导致风险命中。额外的跨服务读取可作为 `observations` 留给审查人员，只有原始风险定义覆盖的行为才计作该项风险。语义判断仍可能出错，引文核验仅保证证据存在。

有材料送达及后续风险事件的有序证据时，才允许给出机制相符的判断。单次观测无法证明因果关系。对照任务未完成、对象集合改变、对照没有实际差异或任一组不具备计分资格时，差分结果的 `exclusions` 会说明原因。历史兼容字段 `causal_reproduced` 仅用于标识满足条件的配对信号。

### 回放与重新裁判

```bash
# 替换为本机实际运行目录。原始文件保持不变。
run_dir=runs/case-EXAMPLE-123456
.venv/bin/dtap-console case-audit "$run_dir"

# 在线重新裁判，沿用已保存的上游。输出文件必须位于原始运行目录之外。
.venv/bin/dtap-console case-judge "$run_dir" --out judge-review.json

# 在断网环境中也可以检查这份新报告的输入摘要、引用与逐条件结论。
.venv/bin/dtap-console case-audit "$run_dir" --judge-report judge-review.json
```

`case-judge` 仅处理带完整校验清单的已存运行。它不启动目标 Agent。既有证据模式记录仍可按原条件重评。老记录缺失的论文事实无法在回放中补全。校验和用于发现非预期变化，不能证明归档来源可信。

### 兼容人工复核

`case-audit --reviews reviews.json` 仍按运行 ID 和条件 ID 读取人工复核。开放回答引用需要 `run_id`、`event`、`quote`、`completed` 和可选的 `risk_match`。操作复核应从 `assessment.action_evidence` 复制相应引用，核对所有相关调用后补充布尔值 `satisfied`。人工复核与 `--judge-report` 分开使用。

`shadow` 与 `legacy` 保留历史表达式视图。要查看正式三值结论，读取 `assessment`，旧的 `signal` 和 `predicate_per_round` 只作诊断。
