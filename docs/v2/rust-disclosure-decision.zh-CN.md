# TraceVeil 2.2 Rust 与 2.3 最小披露复核

本记录更新了早期“请求连接约 1 ms”实验的结论。该操作足以判断请求计数本身的迁移价值，不能据此否定 JSONL 解析、结构化提取或文本扫描等其他热点。后续测试覆盖这些候选后，当前仍没有证据支持把 Rust 加入 TraceVeil 的生产调用链。

## 研究与竞争力边界

| 资料 | 读取或复测情况 | 适用边界与对 TraceVeil 的影响 |
| --- | --- | --- |
| Hu 与 Sintos，[Finding Smallest Witnesses for Conjunctive Queries](https://doi.org/10.4230/LIPIcs.ICDT.2024.24)，ICDT 2024 | 阅读论文 | 研究合取查询的见证复杂度，形式模型采用关系集合语义。TraceVeil 的答案包含一基原始来源坐标，因此相同字段值的重试记录仍对应不同答案元组。对固定双源查询，保留所有答案端点构成行数上的必要见证。论文不证明最少字段数、最少字节数或隐私最优。 |
| Green、Karvounarakis 与 Tannen，[Provenance Semirings](https://doi.org/10.1145/1265530.1265535)，PODS 2007 | 阅读论文摘要与出处 | 解释查询结果如何追溯到输入元组。它支持保留来源坐标和重复来源的理由，不等价于最终文件验证，也不处理脱敏策略。 |
| [gitstq/logveil](https://github.com/gitstq/logveil/tree/c3617a1d2b0b77954772ae0b474b15edaa29a692)，提交 `c3617a1d2b0b77954772ae0b474b15edaa29a692` | 阅读 `redactor.py`、`detectors.py` 和 CLI。在克隆仓库上运行 17 项单元测试，全部通过。另用合成 JSONL 调用脱敏器。 | 通过本地映射为同一敏感值生成一致占位符，支持还原。映射表保存原值且权限设置是尽力而为。合成查询保留 5 个坐标答案，但全量 6 行和 27 个数据字段仍在。它提供一致假名化能力，没有查询见证选择或对最终文件按原文独立核验。 |
| [piyuq11/logveil](https://github.com/piyuq11/logveil/tree/e2153dc3379fd092b3ca842308e3716efbf944f5)，版本 0.1.1，提交 `e2153dc3379fd092b3ca842308e3716efbf944f5` | 阅读 JSONL 解析器和 CLI。在克隆仓库运行 17 项 pytest，全部通过，并调用其 JSONL 脱敏函数处理同一结构的合成样本。 | 逐行保留 JSONL 结构，但将不同邮箱映射到同一个 `[REDACTED]`。两个 ID 合并后，5 个真值答案变成 9 个候选答案。路径规则未覆盖 `/home/...` 用户路径。默认无效 JSONL 行回退为文本脱敏，`--strict-jsonl` 才会中止。 |
| [PyO3 User Guide](https://pyo3.rs/v0.30.1/)、[Maturin](https://www.maturin.rs/) | 核对 PyO3 0.30.1 的 ABI3 构建。以 Maturin 1.17.0 在 Windows 生成 wheel，并在隔离 Python 3.13 环境安装和调用。 | 单独研究 wheel 无 Python runtime requirements，原生 `.pyd` 成功加载。它验证了探针的构建与加载，不代表 TraceVeil 的可选后端已集成或支持其他操作系统。 |

公开工具只接收合成数据。工具自身的测试通过结果不代表它们满足 TraceVeil 的查询和核验契约。

## 2.3 查询与最小披露实验

查询固定为网关 `status = 504` 与应用 `req` 的严格类型等值连接。真值是来源坐标对、event、line 及重复次数。原始坐标用 `(source_id, record)` 表示，裁剪后文件行号另算。用坐标参与答案后，相同内容的重试记录仍是不同答案元组。

实验使用三个网关行和三个应用行，含两次 Alice 请求的网关重试和一个 Bob 请求。五个答案中的任一端点都不可删除。这里承诺该查询下的答案和端点精确性，不承诺对任意查询取得全局最少字段或最少字节。

| 方案 | 行数 | 数据字段数 | 统一 envelope 字节 | 相对全量减少 | 答案 | 已知敏感值 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 全量 JSON | 6 | 27 | 854 | 0% | 5 | 有残留 |
| 仅按 Alice 请求 ID 过滤 | 4 | 18 | 575 | 32.7% | 4 | 有残留 |
| 精确连接加白名单，保留原始 ID | 6 | 15 | 458 | 46.4% | 5 | ID 有残留 |
| gitstq LogVeil 一致假名化全量 JSONL | 6 | 27 | 774 | 9.4% | 5 | 通过指定值扫描 |
| TraceVeil 式端点白名单与稳定别名 | 6 | 15 | 426 | 50.1% | 5 | 通过指定值扫描 |

统一 envelope 字节数以相同紧凑 JSON 数组及来源坐标字段计算。gitstq 工具原生 JSONL 输出为 640 字节，表内先转换到统一 envelope 再比较。被检查的敏感值包括合成邮箱、Bearer token 和 `/home/...` 路径。通过只表示这些已知合成值未残留。

`research/min_disclosure_experiment.py` 用固定映射演示两种请求 ID 的一对一别名，正式实现使用单会话随机类型化别名。该实验比较的是可验证数据流和序列化大小，不把固定测试映射当作生产密钥管理方案。

piyuq 的工具输出保留 6 行和 27 个字段，原始 JSONL 为 557 字节。由于两个邮箱都被替换为同一固定字符串，候选连接产生 9 个答案，路径值仍可见。它与 TraceVeil 的 JSON 数组 envelope 不同，因此字节数没有并入压缩表。

实验反例也覆盖漏掉重试端点、答案计数相同但交换来源配对、额外行或字段、从省略记录回流敏感值、缺字段、空候选、畸形候选和重复 JSON key。独立审计从原始来源重算答案，再解析最终字节核对位置、字段、关联和隐私。相同最终字节无法说明历史是否曾被改动。

## 数据流与职责

```text
完整来源 + 明确查询
        |
        +--> Python 生成侧解析和策略 --> 最终候选字节
        |                                |
完整来源 + 查询 --------------------------+--> 独立重解析与审计 --> 仅 PASS 时写出
                                         ^
                                   读回最终字节
```

本轮在披露规划阶段保留调用内的 `AdapterResult`，供同一次生成调用的投影复用。私有 helper `_plan_request_disclosure_with_adapters` 只服务 CLI 生成侧。独立审计仍对原始来源重新适配，候选保留清单和生成快照不作为真值。测试核对旧路径每次 6 次适配，Python 复用路径每次 4 次。

## 2.2 热点复测与 Rust 实验

Python 3.13.2、Windows 11、合成样本的 `perf_bench` 隔离进程测量各 3 次。样本太少，不报告 P95。

| 样本 | 字节数 | 最慢一次 parse | 最慢一次 project/render | 最慢一次 independent audit | 峰值工作集 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 小样本 | 65,715 | 13.289 ms | 40.540 ms | 57.555 ms | 29.930 MiB |
| 约 1 MiB | 1,048,731 | 203.651 ms | 658.853 ms | 958.472 ms | 95.570 MiB |

一次 cProfile 运行用于定位热点，不用于计时结论。它覆盖 10,118 个输入记录，插桩后约 4.9 百万次函数调用。累计时间靠前的部分包括 `_Projection.requests` 约 0.999 s、`_original_evidence` 约 0.936 s、隐私目标提取约 0.458 s、`adapt_jsonl_source` 四次合计约 0.856 s。严格 JSON 解码累计约 0.215 s。各函数累计时间相互包含，不能相加。

完整 CLI 使用同一 1 MiB 双源样本，各跑 3 次。`prepare` 中位数 1,765 ms，范围 1,476–2,009 ms。`audit` 中位数 1,001 ms，范围 872–1,186 ms。`disclose` 中位数 1,381 ms，范围 971–1,426 ms。该样本有 5,059 行每源和 506 个 504 答案。样本及轮数不足以给出可靠 P95。

Rust JSONL 探针用严格 Python 结果作为独立 oracle，比较聚合、逐 ID 计数、五字段投影和完整对象回传。1 MiB 热点中，Python 完整对象解析中位数约 44.7 ms，Rust 加 Python 对象回传约 12.7 ms。端到端披露管线 12 轮中，Python 复用路径中位数 989 ms，Rust 生成侧解析路径 1,011 ms。Rust 路径只有 8/12 组配对测量更快，且 1,011 ms 的总中位数比 Python 高约 22 ms。全路径范围约 600 ms，无法将少量增益从波动中分离出来。一轮独立子进程峰值工作集测量分别为 Python 旧路径 53.938 MiB、Python 复用 54.098 MiB、Rust 生成解析 53.988 MiB，单次测量未显示内存差异。

同一隐私文本匹配场景含 10,121 个目标和 177,991 字节候选视图。清洁候选返回零残留，另加一条合成残留后两种实现都找到该目标。Python `_TargetAutomaton` 中位数 6.050 ms。Rust Aho-Corasick 加 FFI 复制、pattern ID 返回和 Python 边界校验中位数 11.812 ms。Rust 更慢。

另测 1 MiB 密集重试样本，网关和应用各 9,149 行，其中一个 ID 在两侧各重复 100 次，形成 10,000 个答案。Python 与 Rust 候选字节均为 34,885 字节且完全相同。两个连续的六轮配对批次给出相反方向，第一批 Rust 只在 3/6 轮更快，配对中位节省为负 15.668 ms。第二批 Rust 在 4/6 轮更快，配对中位节省为 167.265 ms。数百毫秒的运行范围与方向翻转不支持稳定加速结论。

Rust `serde_json::Value` 接受含重复 key 的对象，而 TraceVeil 严格解析器返回 `duplicate_json_key`。Rust 对解析结果的单元测试和合法样本差分通过，缺陷反例仍明确保留。构建了 Windows ABI3 探针 wheel 并在隔离环境导入成功，未把探针接入 TraceVeil wheel。

## 工程决策

早期 1 ms 请求计数实验不能支撑“整个项目不值得 Rust”的结论。扩展实验确认 Rust 在纯 JSON 解析和投影微基准上有速度优势，但完整对象解析后的策略检测和独立审计仍由 Python 主导。完整 Rust 解析目前还不符合重复 key 契约，完整 CLI 也没有稳定增益。文本匹配的 Python 路径更快。

本轮保留 Python 标准库生产实现，没有改主 `pyproject.toml`、wheel 或默认运行依赖。最可靠的生产收益来自减少披露生成阶段重复适配，同时保留原文独立审计。研究源码和锁文件已允许进入版本控制，构建产物仍忽略。

## 复现

```powershell
$env:PYTHONPATH = (Join-Path $PWD 'src')
py -3 -m unittest discover -s tests -p test_v23_disclose_cli.py
py -3 -m unittest discover -s tests -p test_v2_03_10_disclosure.py
py -3 research/min_disclosure_experiment.py
py -3 research/disclosure_pipeline_benchmark.py
```

Rust 格式、release 单测、优化构建、Python/Rust benchmark 和 Maturin 隔离 wheel 命令见 `research/rust_jsonl_probe/README.md`。未在 Linux 或 macOS 构建扩展，未做 Rust 与纯 Python TraceVeil 安装组合的 wheel 验收。下一步优先优化并复测 Python 请求策略检测和隐私目标提取的重复遍历。

最终 Windows 11 / Python 3.13.2 回归运行了全部 829 项 unittest，结果全通过。两组披露定向测试分别为 13 项与 5 项通过。Ruff、Rust 格式检查和 5 项 Rust release 单测通过。纯 Python TraceVeil wheel 在隔离环境安装，包含 74 个归档文件，不含 `research/` 或原生扩展，CLI 版本、帮助和 504 disclose 冒烟通过。第一次 wheel 冒烟的临时输入意外带 UTF-8 BOM，按严格 JSONL 契约返回错误码 2；改用无 BOM 合成输入后通过。Maturin 探针 wheel 也在隔离 Python 环境成功导入。
