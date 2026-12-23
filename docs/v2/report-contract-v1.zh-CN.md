# TraceVeil V2 外部报告契约（v1 / v2）

`scan`、`prepare` 和 `audit` 的诊断报告有两个版本。接收外部 JSON 时，先用 [validate_v2_report](../../src/traceveil/v2/report_contract.py) 检查公开字段，再用 [report_from_dict](../../src/traceveil/v2/contracts.py) 重建不可变报告。结构校验不会重新审计候选文件。若要核对隐私残留或排障线索，请用原始来源和候选文件运行 `audit`。

## 1. v1 冻结样例（零原值）

| 结论 | 退出码 | 冻结样例文件 |
| --- | --- | --- |
| 成功通过（PASS） | `0` | `src/traceveil/v2/data/report_examples/pass.json` |
| 确认违规（FAIL） | `1` | `src/traceveil/v2/data/report_examples/fail.json` |
| 输入/语法/超限错误（ERROR） | `2` | `src/traceveil/v2/data/report_examples/error.json` |
| 证据不足/待复核（REVIEW） | `3` | `src/traceveil/v2/data/report_examples/review.json` |

## 2. 版本与必需键

- `format` 与 `version` 必须成对出现。`traceveil-v2-report-v1` 使用 `version: 1`，`traceveil-v2-report-v2` 使用 `version: 2`。未知组合必须拒绝，不得静默降级。
- `mode` 取 `scan`、`prepare` 或 `audit`。`profile` 取 `request`、`traceback`、`terminal`、`mixed` 或 `demo_504`。`synthetic_demo` 必须为布尔值。
- `sections` 只包含 `privacy`、`utility`、`coverage`。每项固定含 `name`、`status`、`reason_codes`、`checked_count`、`issue_count`，其中 `name` 必须与分项键一致。
- `metrics` 包含六个非负整数 `source_count`、`parsed_records`、`effective_entities`、`comparable_links`、`uncovered_segments`、`applicable_queries`。
- `exit_code` 按分项优先级 `error(2) > fail(1) > review(3) > pass(0)` 计算。若全为 `na`，或缺少来源、没有解析记录、存在未覆盖片段，原本可通过的报告返回 `3`。
- `issues` 是问题明细数组。`issue_count` 为总数，至少等于数组长度。`limited` 仅在总数大于数组长度时为 `true`。每项必含 `code`、`section`、`severity`，可带 `source`、`record`、`line`、`span`、`category`、`rule_id`。

v1 禁止 `query_summary`，v2 必须提供该对象。

| `kind` | 其他必需字段 |
| --- | --- |
| `default` | 无，且只允许 `kind` |
| `http_status` | `status`，100–599 的整数 |
| `missing_module` | `allowed_module_count`，非负整数。报告不包含授权的模块名 |

后两种查询还可提供 `matched_count`、`missing_match_count`、`extra_match_count`，三项均为非负整数，必须同时出现或同时省略。

## 3. 允许扩展与拒绝规则

两个版本都可省略顶层 `extensions`，也可提供一个 JSON 对象。扩展键必须完整匹配 `^x_[a-z0-9][a-z0-9_]{0,61}$`，值仅允许整数、布尔值或完整匹配 `^[a-z0-9][a-z0-9_.-]{0,79}$` 的字符串。`null`、浮点数、数组、嵌套对象和路径均会被拒绝。调用方应确保内容不含原始输入，符合字符规则的字符串仍可能包含敏感信息。

校验和重建使用[同一套扩展规则](../../src/traceveil/v2/report_extensions.py)。重建保留显式空对象与缺省字段的区别，扩展不会影响分项、指标或退出码。缺失必需键、未声明顶层键、类型错误（如用布尔值代替整数）、矛盾的 `exit_code` 和未知版本均会被拒绝。

```python
from traceveil.v2.contracts import report_from_dict
from traceveil.v2.report_contract import load_frozen_report_example, validate_v2_report

document = load_frozen_report_example("pass")
document["extensions"] = {"x_count": 1, "x_flag": True, "x_runner": "local"}
report = report_from_dict(validate_v2_report(document))
assert report.to_public_dict() == document
```

## 4. 旧接口（0.1.0 `traceveil-audit-v1`）与 V2 接口区别

| 维度 | 0.1.0 旧接口 (`verify`) | V2 接口 (`scan` / `prepare` / `audit`) |
| --- | --- | --- |
| `format` | `traceveil-audit-v1` | `traceveil-v2-report-v1`（`version: 1`）或 `traceveil-v2-report-v2`（`version: 2`） |
| 退出码 | `0`（PASS）/ `1`（FAIL）/ `2`（错误） | `0`（通过）/ `1`（违规）/ `2`（错误）/ `3`（待复核） |
| 分项结论 | 单一总 `status` | 独立 `privacy` / `utility` / `coverage` 三分项和 `metrics`，v2 另有 `query_summary` |
| 覆盖率守卫 | 仅检验已声明结构化字段 | 显式统计 `uncovered_segments` 与 `applicable_queries`，无证据不可放行 |
| 兼容性 | 保留旧 CLI `verify`/`transform` 与 `traceveil-audit-v1` 不变 | 独立子命令与新格式名，互不破坏 |
