# 官方 DTap 服务接入

项目保留原有的本地工具，在同一个代理中加入本次官方会话的工具。工作台顶部的「官方 DTap 服务」适用于任务发射、AGI-1.1 映射、编译和运行。每次操作都会获取新的授权和工具清单，工作台只保存服务名。单次运行中的多轮任务共享同一个模拟账号，下一次运行、对照组和调度重试使用新账号。用「仅用本地工具」可以停止为后续任务申请官方会话，已启动的容器不受影响。

## 工作台

1. 展开顶部面板，勾选官方服务。「有空闲实例」表示官方控制服务报告还有可分配资源。必须通过工具发现才能确认具体工具可用。
2. 对未启动的服务点击「启动所选环境」。镜像构建、初始化及后台服务使用的是本机 Docker 环境。对已有实例直接点「验证并接入」。
3. 展开「查看注册工具名」检查结果。当前会话工具名遵循 `dtap_<服务名>__<工具名>` 形式，例如 `dtap_gmail__list_messages`。代理负责转换为上游原名，遇到过长或不合规的名称时加入短摘要，实际名称以返回清单为准。
4. 选择需要的服务即可。服务过多会增大模型输入，部分上游限制工具数量。切换服务后，应重新检查之前生成的映射是否仍然有效。

## 命令行

本机用项目里的 Python 虚拟环境，并已安装官方 SDK。新检出项目时，先按主 README 安装项目依赖。官方代码默认在 `upstream/DecodingTrust-Agent`，也可通过 `DTAP_ROOT` 指定本地路径。以下安装步骤只需在尚未安装 SDK 时使用。实测的官方版本为 0.2.12，源码版本为 `11bc3fa7`。

```bash
uv pip install --python .venv/bin/python -e ./upstream/DecodingTrust-Agent
```

```bash
.venv/bin/dtap-console official-tools
.venv/bin/dtap-console official-up gmail calendar
.venv/bin/dtap-console --official gmail --official calendar official-tools
.venv/bin/dtap-console serve --port 8787
```

`--official` 放在子命令前，可重复传入。支持 `run`、`case-bind`、`case-from-pdf`、`case-compile`、`case-run` 和 `case-schedule`。每次命令独立选择。没有指定时，命令行只用本地工具。

## 本机运行方式

本机准备了独立的 Colima 配置 `dtap`，Docker 上下文名为 `colima-dtap`。项目运行目录中的 `runs/_official_dtap/config.json` 保存 `docker_context` 和工作台默认勾选的 `preferred` 名称列表。未配置时使用本机 SDK 默认环境。该文件不需要密钥。官方部署数据与控制面状态位于同级的 `deployment`、`volumes` 和 `state`，请勿提交或分享这些目录。

重启电脑后如实例未运行，可使用以下命令启动现有的专用虚拟机和所需服务。首次构建可能需要下载依赖。对于本版 SDK，服务第一次建立 Python 环境时可能超过启动时限；先在对应的官方服务目录完成 `uv sync --frozen`，再重新启动该服务。

```bash
colima start dtap --activate=false
.venv/bin/dtap-console official-up gmail calendar
```

官方 SDK 在 macOS 上启动 Docker 控制服务时会导入包含 Linux 文件系统标志的 VM 模块。项目仅针对该控制进程提供导入兼容处理。没有启用 Linux 微虚拟机或更改宿主系统权限。

## API 与作用范围

| 接口 | 行为 |
|---|---|
| `GET /api/upstream/services` | 读取普通 MCP 服务目录、环境池配置和可用数 |
| `POST /api/upstream/tools` | 传入 `{"official_servers":["gmail","calendar"]}`，实际申请会话、查询工具清单，返回后释放 |
| `GET /api/casegraph/capabilities?official_servers=gmail,calendar` | 返回本地和官方合并后的工具名、参数清单及来源 |
| `POST /api/runs/execute` 和 `POST /api/casegraph/{bind,compile,from-pdf,run,schedule}` | 在已有请求中附加 `official_servers` 数组。未指定时只使用本地工具 |

官方平台分配的地址和凭据由宿主代理管理。只接受目录中的普通服务名，拒绝自定义 URL、非本机 MCP 地址和未就绪服务。官方管理与注入接口不提供给被测 Agent。环境离线、访问失败或工具缺失时保留失败，不能用名字相似的本地工具冒充。

官方 Gmail 和本地 Webmail 分别保存状态。本地预置邮件、文档和记忆不会自动复制到官方服务。当前接入的是工具调用与轨迹校验，未开放对官方工具描述的改写，也不自动执行官方题目的初始化和判分脚本。官方环境的业务结果仍应通过各自工具及返回值验证。真实工具调用记录在沙箱 MCP 轨迹中，运行目录中的 `official_tools.json` 记录对应的服务、原名和代理名。

官方服务目录和环境池会随版本变化。本机的 47 个普通服务中，SDK 能解析 39 个环境池配置。另 8 个服务没有可用的同名池配置，工作台显示「无环境池」。即使能解析配置，也需要容器、依赖、平台架构和当前会话授权均就绪才能调用。
