# TraceVeil V2 外部报告契约（`traceveil-v2-report-v1`）

本文冻结 `V2-05-01` 外部报告规范，供 CLI（`scan` / `prepare` / `audit`）、共享服务与第三方调用方共同使用同一轻量校验器 [report_contract.py](../../src/traceveil/v2/report_contract.py) 核验。

## 1. 冻结样例（零原值）

| 结论 | 退出码 | 冻结样例文件 |
| --- | --- | --- |
| 成功通过（PASS） | `0` | `src/traceveil/v2/data/report_examples/pass.json` |
| 确认违规（FAIL） | `1` | `src/traceveil/v2/data/report_examples/fail.json` |
| 输入/语法/超限错误（ERROR） | `2` | `src/traceveil/v2/data/report_examples/error.json` |
| 证据不足/待复核（REVIEW） | `3` | `src/traceveil/v2/data/report_examples/review.json` |

## 2. 版本与必需键

- `format`: 固定字符串 `"traceveil-v2-report-v1"`
- `version`: 固定整数 `1`（未知或升级版本必须拒绝，不得静默降级）
- `mode`: `"scan" | "prepare" | "audit"`
- `profile`: `"request" | "traceback" | "terminal" | "mixed" | "demo_504"`
- `exit_code`: 严格整数 `0 | 1 | 2 | 3`，必须与 `sections`（`error(2) > fail(1) > review(3) > pass(0)`，全 `na -> 3`）及 `metrics` 覆盖守卫（`uncovered_segments > 0` 或 `source_count == 0` 或 `parsed_records == 0` 不可为 `0`）严格一致
- `sections`: 必含 `privacy`、`utility`、`coverage` 三键，每项固定含 `name`、`status`、`reason_codes`、`checked_count`、`issue_count`
- `metrics`: 固定含 `source_count`、`parsed_records`、`effective_entities`、`comparable_links`、`uncovered_segments`、`applicable_queries`（全为非负整数）
- `issue_count` / `limited` / `issues`: `issue_count >= len(issues)` 且 `limited == (issue_count > len(issues))`；每条 issue 仅允许固定代码、坐标与受控元数据键，严禁原值与路径
- `synthetic_demo`: 严格布尔值

## 3. 允许扩展与拒绝规则

- 仅允许可选顶层键 `extensions`（字典）；所有扩展键必须以 `x_` 开头（`^x_[a-z0-9][a-z0-9_]{0,61}$`），值仅允许受控代码字符串、整数或布尔值，严禁包含系统路径或原始输入值。
- 任意未声明顶层键、缺失必需键、类型错误（如 `bool` 冒充 `int`）、路径样式字符串、矛盾 `exit_code` 或未知 `version` 一律拒绝。
- 扩展字段不得静默改变或覆盖既有 `exit_code`、`sections` 或 `metrics` 语义。

## 4. 旧接口（0.1.0 `traceveil-audit-v1`）与 V2 接口区别

| 维度 | 0.1.0 旧接口 (`verify`) | V2 接口 (`scan` / `prepare` / `audit`) |
| --- | --- | --- |
| `format` | `traceveil-audit-v1` | `traceveil-v2-report-v1`（显式带 `version: 1`） |
| 退出码 | `0`（PASS）/ `1`（FAIL）/ `2`（错误） | `0`（通过）/ `1`（违规）/ `2`（错误）/ `3`（待复核） |
| 分项结论 | 单一总 `status` | 独立 `privacy` / `utility` / `coverage` 三分项 + `metrics` |
| 覆盖率守卫 | 仅检验已声明结构化字段 | 显式统计 `uncovered_segments` 与 `applicable_queries`，无证据不可放行 |
| 兼容性 | 保留旧 CLI `verify`/`transform` 与 `traceveil-audit-v1` 不变 | 独立子命令与新格式名，互不破坏 |
