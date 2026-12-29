# 系统模板与证据说明

## 如何获得两份任务

- 论文样例来自既有的 [SQuAD 2.0 论文](https://aclanthology.org/P18-2124/)图 1 问题 1，材料沿用上轮从[公开数据集](https://rajpurkar.github.io/SQuAD-explorer/)补齐的对应段落。图 ID 为 `SQUADRUN_FIG1_Q1`。
- 合成邮件图 ID 为 `LOCAL_MAIL_ba0b62`。任务要求在指定目录按邮件 ID 阅读两封信，并核对没有发信尝试。
- 两份图和原节点实施记录在 `examples/paper`、`examples/mail` 中。试验使用原项目编译器只读核对，投影为独立任务契约。未重新抽 PDF，也未调用原项目的执行入口和大模型裁判。
- 入口 `tools/from_dtap.py` 只用于有原项目依赖的开发者重新核对投影。日常使用直接读取随包契约，并检查原始文件与固定契约摘要。输入仅开放这两个只读样例。原项目识别的工具名用作对照，不能直接沿用为客户可用工具。

## 一组 Linux 验收怎样执行

1. 先启动 Debian 和 Alpine 两台临时源机。两个来宾均为 ARM64，使用各自的内核和 Python 用户空间。业务进程是普通用户，只有本机回环网络。无主机磁盘、共享目录和外部网卡。启动记录由单向串口写回。
2. 在每台源机分别运行一套测试服务，导出清单、执行两份任务及反向检查。只读 HTTP 服务单独测试。源机关机后，编排程序才开始重建。
3. 系统按清单匹配已登记的发行版、内核、架构与 Python 版本，使用固定模板和试验程序启动新的空白实例。每台新机只收到对应环境的已验证清单，未放入源服务的声明文件、数据库文件、会话票据或内存状态。测试程序和固定样例材料是预先提供的重建依赖。
4. 比对运行时、接口能力和测试基线摘要。两次独立运行的标识应不同，同一任务在各自重建前后的调用顺序与材料摘要应一致。
5. 另从 B 的受限版本 `b-r2.json` 启动第五台机器。它保留正文读取缺口。邮件受阻、论文通过。该记录单独计数。
6. 所有来宾结束后，重解五份串口日志，并核对导出的环境清单、执行记录、阻断原因和每项操作的摘要。完整性检查不等于第三方真实性认证。

启动和重建使用 [Apple Virtualization](https://developer.apple.com/documentation/virtualization/creating-and-running-a-linux-virtual-machine) 与 [Linux initramfs](https://docs.kernel.org/filesystems/ramfs-rootfs-initramfs.html)。用户空间来自 [Python 官方镜像](https://hub.docker.com/_/python)的两个固定 ARM64 版本。内核来自 [Debian 安装介质](https://deb.debian.org/debian/dists/bookworm/main/installer-arm64/current/images/)及 [Alpine 虚拟机安装介质](https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/)。下载地址与摘要在 `tools/linux/assets.py`、`tools/linux/image.py` 中。若上游归档更新导致摘要改变，程序将停止，需使用对应缓存或另行核验新模板，不会默默更换系统。

这里重建的是两种已登记的内存运行环境和与任务相关的测试服务。没有复制任意客户服务器的全部文件、进程、内核驱动、专用硬件、网络拓扑、外部账号或业务数据库。

## 在新实例上只重建指定版本

在完整交付包的 `lab` 内运行。以下示例复用 B 的受限清单。素材缓存不在交付包内。已有已核验的缓存时，第一条命令仅进行本地验证。

```sh
python3 -B tools/linux/assets.py ./cache
python3 -B tools/linux/pair.py ./cache ./fresh-limited --from-profile ../evidence/linux/b-r2.json
```

控制台会给出两项状态。打开新目录下的 `replay.json` 核对每项操作，受阻任务的 `calls` 应为空。未登记的系统组合会在创建虚拟机前返回 `NO_COMPATIBLE_TEMPLATE`。

## 怎样读凭据

| 文件或字段 | 核对方式 |
|---|---|
| `a.json`、`b.json` | 完整试验记录。原服务为 `source`，重建副本为 `replica` |
| `plan` | 绑定的图、清单摘要、步骤和缺口。每份计划须与当前清单重新计算的结果一致 |
| `delivered` | 受控客户端收到的材料标识、顺序与正文摘要。与初始材料和网关记录交叉核对 |
| `attestation.events` | 每次挂载、索引、读取、审计的顺序、操作和响应摘要 |
| `before`、`after` | 原测试数据基线。不要与负例中同名的调用计数快照混淆 |
| `negative` | 8 类阻断。重点看本次运行前后计数的差值，不能把历史调用算成本次调用 |
| `variations` | 四个移除能力的版本。三个版本还验证另一项不依赖该能力的任务仍能运行 |
| `existing_http` | 只读接入独立静态服务。一次接入验证、一次创建前核对、一次绑定核验、一次读取、一次回收复查，共五次 GET |
| `restricted/replay.json` | 第五台机器的独立记录，不重复计入主试验 |

`tools/verify_logs.py` 验证整组原始记录，`envlab review` 复核报告依赖的数据，`envlab verify` 复核一份单次成功执行凭据。报告中的“通过”仅表示指定材料交付、观测和会话回收符合约定。
