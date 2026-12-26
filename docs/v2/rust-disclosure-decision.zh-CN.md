# TraceVeil 2.2 Rust 与 2.3 最小披露复核

> 本记录对应 `feature/v2.3-minimum-disclosure` 的后续复验。性能数字均
> 来自受控研究脚本，不构成对所有机器、输入或未来实现的保证。

本记录更新了早期“请求连接约 1 ms”实验的结论。该操作足以判断请求计数本身的迁移价值，不能据此否定 JSONL 解析、结构化提取或文本扫描等其他热点。当前证据仍不足以把 Rust 加入默认生产调用链，但文本匹配结论必须按输入分布和文本规模限定。大文本、高前缀多样性下的 Rust 优势已经得到复现，不能概括为“Python 文本匹配普遍更快”或“整个项目不值得 Rust”。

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

早期隐私文本匹配场景含 10,121 个目标、5 种四字符前缀和 177,991 字节候选视图。清洁候选返回零残留，另加一条合成残留后两种实现都找到该目标。Python `_TargetAutomaton` 中位数 6.050 ms，Rust Aho-Corasick 加 FFI 复制、pattern ID 返回和 Python 边界校验中位数 11.812 ms。这个实验只支持“低前缀多样性样本上 Rust 更慢”，不支持对高多样性路径作总体判断。

另测 1 MiB 密集重试样本，网关和应用各 9,149 行，其中一个 ID 在两侧各重复 100 次，形成 10,000 个答案。Python 与 Rust 候选字节均为 34,885 字节且完全相同。两个连续的六轮配对批次给出相反方向，第一批 Rust 只在 3/6 轮更快，配对中位节省为负 15.668 ms。第二批 Rust 在 4/6 轮更快，配对中位节省为 167.265 ms。数百毫秒的运行范围与方向翻转不支持稳定加速结论。

Rust `serde_json::Value` 接受含重复 key 的对象，而 TraceVeil 严格解析器返回 `duplicate_json_key`。Rust 对解析结果的单元测试和合法样本差分通过，缺陷反例仍明确保留。构建了 Windows ABI3 探针 wheel 并在隔离环境导入成功，未把探针接入 TraceVeil wheel。

## 工程决策

早期 1 ms 请求计数实验不能支撑“整个项目不值得 Rust”的结论。扩展实验确认 Rust 在纯 JSON 解析、投影和部分高多样性文本匹配微基准上有速度优势，但完整对象解析后的策略检测和独立审计仍由 Python 主导。完整 Rust 解析目前还不符合重复 key 契约，Rust 文本匹配的完整 CLI 收益也没有稳定达到接入门槛。具体实验结论见下方分布对照。

本轮保留 Python 标准库生产实现，没有改主 `pyproject.toml`、wheel 或默认运行依赖。最可靠的生产收益来自减少披露生成阶段重复适配，同时保留原文独立审计。研究源码和锁文件已允许进入版本控制，构建产物仍忽略。

## 2.3 后续热点复验

复核确认用户指出的 Rust 文本匹配遗漏是真实的。旧样本主要只有 5 种四字符前缀，无法触发高多样性路径。当前 P1 Python 在长目标上保留两类搜索策略。前缀组不超过 512 时用 `str.find` 和分组字典，更多前缀时先构造文本锚点集合。重复目标、重叠目标、Unicode、边界和类别策略仍由 Python 校验。

高多样性独立 matcher-stage 重跑保留了明显的 Rust 优势。

| 输入样本 | 目标数与前缀数 | Python P1 中位数 | Rust 中位数 | 结果 |
| --- | ---: | ---: | ---: | --- |
| 1 MiB 锁定样本，177,991 字节视图 | 10,121 / 5 | 5.0 ms | 12.1 ms | Python 更快 |
| 等字节高多样性样本，177,991 字节视图 | 10,121 / 5,063 | 62.3 ms | 17.2 ms | Rust 约快 3.6 倍 |
| 10,000 个短目标，177,991 字节视图 | 10,000 / 无四字符前缀 | 3.8 ms | 8.7 ms | Python 更快 |

UUID、2 MiB 视图的既有 matcher-only 数据仍表明 Rust 约快 5 倍。该证据适用于高多样性、大文本的匹配子任务，不能直接推导出 `disclose` 命令能有相同百分比收益。

进一步检查发现 Python 原实现还会在每次调用中遍历全部目标，即使预筛选只命中少数项目。当前只按候选命中项和需要忽略大小写复查的项目做策略验证。交错 20 轮中，锁定低多样性样本在零、单个和 64 个命中时快约 18–23%，每类至少 18/20 轮更快。高多样性样本只改善约 -1% 到 4%，说明它主要受前缀扫描成本限制。结果见 `research/results/traceveil-matcher-iteration-final.jsonl`。

短目标还出现了更严重的输入分布退化。对 10,000 个目标、178 KiB 视图，逐个执行 `value in text` 在 5,000 个短目标时，单个或 64 个命中约需 163–167 ms。在 10,000 个短目标时约需 310–319 ms。最终实现保留少量短目标的直接搜索；短目标达到 128 个后，按首字符分组，以 `str.find` 查找文本中实际出现的首字符，再按长度查表。当前文本中超过 512 个目标首字符同时出现时，才惰性构建短目标自动机做一次文本扫描。固定随机种子 12 轮阈值实验显示，混合样本 500–10,000 个短目标的单命中场景约为 9–10 ms，清洁零命中通常为 2.5–4.6 ms。首字符高度分散且全部命中的压力用例也通过自动机回退，避免分组查找的数百毫秒退化。阈值是本机合成样本的启发式值，不是跨平台最优常数。

## 解析与完整 CLI 对照

`research/parser_cli_benchmark.py` 测试 Rust JSONL 解码，文本匹配对照在 `traceveil-p0-p1-r-verified-batch1.jsonl` 和 `traceveil-p0-p1-r-verified-batch2.jsonl`。R 只替换残留扫描的原始命中来源，Python 继续执行边界和类别策略，原始来源仍独立重解析审计。高多样性完整命令两批的 P1 与 R 配对中位差分别为 -3.5 ms 和 -18.7 ms，Rust 各在 3/6 轮更快。该结果没有跨过原定 5/6 轮、50 ms 且 10% 的接入门槛。

新增独立短 ID CLI 样本含 1,500 个不同 Unicode 三字符请求 ID、3,000 条源记录和 1,500 个查询答案，源数据共 135,393 字节。两批六轮中，Python 中位数为 423.8 ms、405.0 ms，Rust 注入为 486.5 ms、437.4 ms。Python 两批各 4/6 轮更快。全部候选均通过 SQLite 真值重算、字段与别名检查以及独立原文隐私审计。这表明短目标路径优化后，Rust 注入也没有端到端优势。

近上限 UUID 样本为 2,084,893 字节、每源 7,000 条记录。完整六轮披露此前超过本机实用墙钟预算，未把未完成实验算作性能结果。匹配器独立基准覆盖 2 MiB 文本视图。高多样性 Rust 结果仍值得保留为可复现的热点证据，但完整 CLI 当前没有稳定受益。

## 当前决定与复现

保留 Python 生产后端，采用短目标分组查找、活跃首字符过多时的惰性自动机回退、512 前缀锚点策略和候选目标后滤。请求计数约 1 ms 的早期结果仍然过窄，不能否定 Rust 在高多样性、大文本匹配上的价值。当前不接入 Rust 默认生产路径的依据是两批完整命令没有稳定增益，加上当前证据由合成输入主导，且 Rust 解析器仍不符合 TraceVeil 的重复 JSON key 拒绝契约。

重新考虑默认 Rust 后端前，应当至少完成以下工作。使用能代表实际用户分布的高多样性和近上限完整 CLI 样本，跨独立进程重复配对测量，稳定达到每批至少 5/6 轮更快、中位绝对节省至少 50 ms、相对改善至少 10%。完整候选仍须通过严格重复 key、数值、Unicode、边界和独立原文审计。没有达到门槛之前，不为 matcher-only 加速引入默认原生依赖或跨平台 wheel 维护负担。

本轮性能实验仅在 Windows 11 / Python 3.13.2 上运行。没有 Linux、macOS 或其他 CPython 小版本的原生性能数据。重现研究与回归可用以下命令。

```powershell
$env:PYTHONPATH = (Join-Path $PWD 'src')
py -3 research/matcher_pipeline_benchmark.py --batch-1
py -3 research/matcher_pipeline_benchmark.py --batch-2
py -3 research/matcher_pipeline_benchmark.py --short-id-1
py -3 research/matcher_pipeline_benchmark.py --short-id-2
py -3 research/matcher_iteration_benchmark.py
py -3 research/short_target_threshold_benchmark.py
py -3 research/short_target_diversity_benchmark.py
py -3 -m unittest discover -s tests
```

Rust 格式、release 单测、优化构建和隔离 wheel 命令仍见 `research/rust_jsonl_probe/README.md`。本轮没有把研究扩展接入 TraceVeil wheel，也没有修改默认第三方运行依赖。

本轮最终在 Windows 11 / Python 3.13.2 上运行完整 unittest，共 837 项全部通过。`ruff check src tests research` 与 `git diff --check` 也通过。没有重新构建 wheel，因为本轮未改变打包配置或 Rust 生产依赖。
