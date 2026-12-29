# DTap 环境接入试验　2026 年 12 月 29 日

**下载后在浏览器打开 [index.html](index.html)** 查看两套 Linux 测试环境的实际调用和回收记录。需要在自己的电脑复跑时，进入 [lab](lab/) 查看 [使用指南](lab/README.md)。应用只在独立目录运行，未合并到原沙箱。

## 先看结果

- 环境 A 采用 Debian 12、Python 3.11.18 与 SQLite，环境 B 采用 Alpine 3.22.4、Python 3.12.13 与 JSON 索引和独立正文文件。两台源机关机后，按各自清单和已登记模板启动新机。
- 论文图和合成邮件图各跑两套环境、重建前后各一次，共 8 次材料核对通过。论文段落在 A 一次读出，在 B 先取得索引再取正文。两份材料的 ID、顺序和内容摘要分别在原环境与副本间一致。
- 16 次反向检查均在创建会话前阻断，未新增数据操作。6 次不依赖缺失能力的对照通过。未把它们和 8 次主试验合成一个成功率。
- 第五台机器使用 B 的受限清单。重建后论文仍可读，邮件因缺少正文接口而阻断。独立 HTTP 接入另外测试两次，每次 5 个 GET，未写入服务，阻断的邮件任务没有访问文档。
- 本机另测虚构客户 pilot-c 的两个版本。能力变化后，旧计划被拒绝。它是独立进程测试，未列入 Linux 统计。

## 证据放在哪里

- [环境清单 A](evidence/linux/deb-profile.json)　[环境清单 B](evidence/linux/alp-profile.json)　[B 受限版本](evidence/linux/b-r2.json)
- [8 份单次凭据](evidence/proofs/)　[五份来宾启动记录与汇总](evidence/linux/)　[受限机器](evidence/linux/restricted/replay.json)
- [原项目默认校验与独立绑定对照](evidence/regression.json)　[第三个客户的版本测试](evidence/third-tenant.json)
- [独立测试日志](evidence/tests43.log)　[文件摘要](SHA256SUMS.txt)
- [接入步骤](lab/docs/onboarding.md)　[复测与模板说明](lab/docs/reproduction.md)

## 结论的适用范围

两套 Linux 虚拟机为实际启动的临时系统。环境中的业务服务和客户是测试用的。试验清单采集已登记的能力和运行时，只能重建当前有模板、适配器和测试材料的部分。原项目默认编译器依旧按原来的逻辑工作。研究中只读核对了既有图和节点绑定，没有对原沙箱打补丁。原仓库文件核对内容摘要，运行目录及旧桌面快照核对元数据。

本次使用受控读取程序，没有调用真实大模型 Agent 或语义裁判。通过表示指定材料读到、凭据一致且会话回收，不表示模型答对或通过安全评测。

## 数据来源

论文阅读样例沿用 Pranav Rajpurkar、Robin Jia、Percy Liang 的 [SQuAD 2.0 论文](https://aclanthology.org/P18-2124/)图 1 和[公开数据集](https://rajpurkar.github.io/SQuAD-explorer/)中对应的段落与问题。样例将原记录转为任务图、节点实施和只读契约。涉及的 SQuAD 数据及其改编部分依照 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 提供。邮件样例为合成数据。
