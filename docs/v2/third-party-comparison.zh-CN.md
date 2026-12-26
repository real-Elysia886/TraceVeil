# TraceVeil V2 · 第三方离线比较适配说明（`V2-06-08`）

## 1. 现状与诚实边界

- **通用适配器** [third_party_adapter.py](../../src/traceveil/v2/third_party_adapter.py) 的示例模式仍标记为 `pending_real_tool_run`。该状态仅适用于未提供实测证据的示例。
- **独立实跑** [HTTP 对照实验](handoff-bench.zh-CN.md) 使用版本固定的 LogVeil 1.0.0 源码，对八组公开合成案例分别实测默认及自定义规则。该结果只覆盖文中限定的请求日志、版本和配置。
- 单元测试中的手写候选结果严格标记为 `evidence_source = "stub_fixture"`，与真实本机工具运行结果（`evidence_source = "measured_local_tool"`）隔离。

## 2. 离线接入与复现步骤

1. 在本地离线安装任一获许可的文本/日志脱敏工具（如 Presidio CLI、scrubadub 或自定义脱敏脚本），并记录版本号与配置。
2. 对 `src/traceveil/v2/data/case504/{gateway,app}.jsonl` 或 `bench --suite dev` 合成输入执行离线脱敏。
3. 若工具输出保持逐行 JSONL 结构，调用 `adapt_jsonl_outputs_to_share_bytes(...)` 转为 `traceveil-share-v1` 字节（标记 `comparable_format=True`）；若工具仅输出纯文本，则直接传入原始字节（标记 `comparable_format=False`）。
4. 调用 `score_third_party_candidates(..., tool_version="<实测版本>", evidence_source="measured_local_tool")`，统一经 `audit_candidate` 独立评分并分开统计可比交集与不支持数量。
