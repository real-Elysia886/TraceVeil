# 2.2 混合加速与 2.3 最小披露记录

本记录对应 TraceVeil-Codex-v2.2-Rust-v2.3 后续任务。它描述已完成的离线研究和原型验证，不把研究原型当作产品依赖。

## 结论

对固定的 HTTP 状态查询，完整来源上的严格类型请求 ID 连接可以得到带原始来源坐标的答案多重集。保留所有答案端点，再按字段白名单投影，是当前可验证的见证。它不等同于全局最小字节数，也不证明未知检测器无法识别的秘密已经安全。

生成器从完整来源生成最终字节。审计器重新读取完整来源、查询和最终字节，独立重算答案、端点集合、字段集合和隐私残留。审计器不信任生成器的保留清单、缓存、候选自报范围或 PASS。原始来源坐标使用一基的 `(source_id, record)`，与候选文件行号分开。

## 最小实验

合成输入包含三个网关记录和三个应用记录，其中 `req-A` 有两次网关重试。固定 504 查询有 5 个答案。结果如下。

| 方案 | 行数 | 数据字段数 | 字节数 | 相对全量压缩 | 答案数 | 结论 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 全量输出 | 6 | 27 | 705 | 0% | 5 | 包含受保护值 |
| 只按请求 ID 过滤 | 4 | 18 | 473 | 32.9% | 4 | 漏掉无关请求的答案，且仍包含受保护值 |
| 精确连接加字段白名单 | 6 | 15 | 384 | 45.5% | 5 | 通过独立审计 |

反例已验证，漏掉重试、交换关联但保持命中数、添加无关行或字段、从省略记录回流敏感值、删除全部候选以及重复 JSON 键都会被拒绝。相同可见字节对应的不同历史无法仅凭最终字节区分。

## 2.2 Rust 决策

生产核验中的请求连接已经是带类型键的 Python 索引，复杂度为 `O(G + A + matches)`。PyO3 原型只接收已解析的 ID、状态和应用 ID，返回匹配数。一次 1 MiB 合成样本的交替调用结果为 Python 索引中位数约 0.912 ms，Rust 调用约 0.833 ms，包含 Python 列表转换约 1.099 ms。这个差异小于端到端命令的波动，也没有覆盖生产核验的字段、坐标、隐私和错误语义。

因此本轮不把 Rust 扩展加入 `pyproject.toml` 或 wheel。这样保留 Python 3.11+ 的零运行时依赖和离线路径，避免维护两套业务语义。研究原型位于 `research/rust_join_probe`，只承担可复现的微基准和两个契约单元测试。

## 公开研究核对

| 资料 | 版本或日期 | 解决的问题 | 本项目核对结果与限制 | 对 TraceVeil 的影响 |
| --- | --- | --- | --- | --- |
| Hu 与 Sintos，*Finding Smallest Witnesses for Conjunctive Queries*，ICDT 2024，DOI `10.4230/LIPIcs.ICDT.2024.24` | 2024 | 研究合取查询的最小见证与复杂度边界 | 论文中的关系模型不能直接替代本项目的来源坐标、重复记录和隐私投影。它支持区分“答案端点不可再删”和“全局最少字节”，不能证明本实现取得后者 | 只承诺答案多重集和端点集合的独立可验证性 |
| LogVeil 公共实现 | 公开仓库，检索于 2026-12-23 | 面向日志分享的脱敏和裁剪方向 | 只作为相关实现方向阅读，未把其输出或性能数字当作 TraceVeil 证据，也未引入其运行时依赖 | 保持生成器与原文审计器分离，重点验证最终字节 |
| PyO3 User Guide | 0.30 API 文档，检索于 2026-12-23 | Rust 扩展模块的 Python 边界和构建方式 | 原型使用 `abi3-py311`，确认了批量传参和单元测试路径，但端到端收益不足以覆盖 wheel、平台和双实现维护成本 | Rust 留在可复现实验，不进入默认安装路径 |

以上资料用于路线判断。公开资料的声明、读取源码的结论和本仓库亲自运行的结果分开记录。本文中的行数、字段数、字节数和耗时均来自合成样本与本机实验，不能外推到用户日志。

## 复现

```powershell
py -3.13 research/min_disclosure_experiment.py
$env:PYO3_PYTHON = 'C:\Path\to\python.exe'
cargo test --release --manifest-path research/rust_join_probe/Cargo.toml
$env:PYTHONPATH = (Join-Path $PWD 'src')
py -3.13 -m unittest discover -s tests -p 'test_v2_03_10_disclosure.py'
py -3.13 tools/min_disclosure_experiment.py
```

当前可运行的 CLI 入口是 `traceveil disclose`。它只接受 HTTP 状态查询，默认仍要求完整来源留在本机。只有独立审计返回 0 时才创建 `--out` 文件。

正式回归入口是 `python -m unittest discover -s tests -p 'test_v23_disclose_cli.py'` 与 `python -m unittest discover -s tests -p 'test_v2_03_10_disclosure.py'`。它同时验证 JSONL 和 Markdown 输出、无答案时的 review 退出码，以及审计失败时不产生可分享文件。可复现实验脚本位于 `tools/min_disclosure_experiment.py`。Rust 探针的源码、锁文件和构建说明位于 `research/rust_join_probe/`，构建产物仍被忽略，也不会进入发布包。

PyO3 官方文档用于核对扩展模块边界，Hu 与 Sintos 的 ICDT 2024 论文用于核对 witness 的理论限制，LogVeil 公共仓库仅作为相关实现方向参考。本轮没有上传真实日志，也没有把公开项目的未复现实验数字当作 TraceVeil 结果。

## 下一步

最值得做的下一步是扩大独立真值夹具，覆盖稀疏和密集重复连接、重复键、Unicode 字节偏移和字段缺失，再重新测量是否存在足够大的稳定热点。只有在端到端收益超过转换和分发成本时，才考虑迁移一个批量且语义稳定的底层操作。
