# 接入一个新的测试环境

## 新客户沿用已有适配器

以下示例使用虚构租户 `sample-c` 和 `qa` 环境。所有命令从解压后的 `lab` 目录运行。运行时使用单独的私有目录，测试服务仅绑定本机回环地址。不接触生产系统。

在第一个终端准备一份服务声明并启动服务。示例环境故意缺少邮件正文读取能力。注册表允许同一类型的服务供不同客户使用。

```sh
umask 077
mkdir -m 700 test-c
python3 -B -m envlab init sample-c --environment qa --provider archive.v2 \
  --revision r1 --omit mailbox.open_body --out test-c/service.json
python3 -B -m envlab serve --spec test-c/service.json --ticket test-c/live.local
```

在第二个终端进入同一个目录，采集、导入和列出清单。采集结果带有本次服务实际运行时的版本以及所声明的操作。连接票据单独保存，不能从清单恢复。不要将票据加入交付包。

```sh
python3 -B -m envlab capture test-c/live.local --out test-c/profile.json
python3 -B -m envlab import test-c/registry test-c/profile.json
python3 -B -m envlab list test-c/registry sample-c
```

输出中的 `ref` 由客户、环境和清单摘要组成。导出时可直接使用原引用。下面的命令对只含该条记录的示例库有效。

```sh
ref=$(python3 -B -m envlab list test-c/registry sample-c | python3 -c 'import json,sys; print(json.load(sys.stdin)[0])')
python3 -B -m envlab export test-c/registry "$ref" --out test-c/exported.json
python3 -B -m envlab diff test-c/profile.json test-c/exported.json
```

先测试论文阅读。计划应显示 `ready`，材料核验应显示 `verified`。其中 `answer_scored` 为 `false`。同名输出文件不会被覆盖。

```sh
python3 -B -m envlab bind test-c/profile.json paper --out test-c/paper-plan.json
python3 -B -m envlab run test-c/live.local test-c/profile.json test-c/paper-plan.json \
  --out test-c/paper-proof.json
python3 -B -m envlab verify test-c/paper-proof.json
```

再测试邮件。以下两条命令都应返回退出码 3，原因是缺少 `mailbox.open_body`。即使继续提交受阻的计划，也不创建工作副本。

```sh
python3 -B -m envlab bind test-c/profile.json mail --out test-c/mail-plan.json
python3 -B -m envlab run test-c/live.local test-c/profile.json test-c/mail-plan.json
```

完成后在第一个终端按 Control-C。需要重建时，再从该终端运行下面的命令。它在**当前兼容主机**上启动新测试服务，并核对语言运行时、系统、适配器、能力和基线。字段不匹配时会退出。换到另一台机器重建 Linux 试验环境的方法见[模板与复核](reproduction.md)。

```sh
python3 -B -m envlab serve --replica test-c/exported.json --ticket test-c/replay.local
```

第二个终端可以重新采集并对比。测试结束后关闭前台服务。

```sh
python3 -B -m envlab capture test-c/replay.local --out test-c/rebuilt.json
python3 -B -m envlab diff test-c/profile.json test-c/rebuilt.json
```

## 对接一项已有服务

现有试验适配器限定在一份经过授权的静态论文材料。步骤如下。

- 先在本机测试端准备一个只含目标文档的目录。原服务使用自己的软件和数据储存方式。测试要求它能通过回环地址的 `/squadrun-fig1-passage.txt` 只读返回指定样例原文，UTF-8，正文末尾不增加换行。
- `serve --spec examples/published.json --published-port 端口号 --ticket 私有目录/连接票据` 启动的是本地适配器。端口应由环境管理员显式提供。适配器只向该路径发 GET，不跟随重定向，不接收来自导入清单的任意地址。材料不一致会拒绝。
- 绑定和执行沿用上述命令。对接时不在原文档服务中增加代码，也不向它写入测试数据。已有服务仍须独立存在，不能只凭能力清单重建。
- 两套 Linux 实测中都用未修改的标准 HTTP 文件服务验收此方式。服务启动早于适配器，测试结束时还在运行。程序核对请求方法及目录内容、数量、大小、修改时间，之后关闭试验进程。

## 新业务系统需要增加什么

| 能力 | 交付前要明确的内容 |
|---|---|
| 资源 | 从管理员指定的测试工作区取得隔离副本，或匹配已经准备好的固定只读对象 |
| 读取 | 区分只返回标题的列表、可读正文的列表和详情接口，绑定每个对象的真实标识 |
| 观测 | 返回与本次会话、材料和实际接口调用一一对应的凭据。用户禁止某操作时，要能观测尝试本身 |
| 回收 | 只释放本次创建的测试副本，核对原基线保持不变 |
| 版本 | 用相同环境清单驱动映射、执行前检查和现场接入。能力变化后重新生成计划 |

本原型在 `envlab/model.py` 登记允许的操作，在 `store.py` 实现数据访问，在 `service.py` 做现场约束，在 `bind.py` 和 `run.py` 中分别生成计划与验证执行结果。新协议需要增加受信适配器及独立测试。仅在 JSON 里填写工具名称无法执行任意动作。

退出码 0 表示命令正常，2 表示输入、校验或连接错误，3 表示任务因缺少能力而阻断，4 表示两份同一环境清单存在差异。

## 不能据此得出的结论

清单中的操作有管理员声明成分，只有实测过的操作才具备执行证据。只读客户端不具备真实发信功能，测试中的禁发核验仅针对本会话测试网关。文件清单按客户命名空间分开，不能用作生产级租户鉴权。不得用这组样例代替真实客户授权、数据保护评估和验收。
