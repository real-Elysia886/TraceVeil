# TraceVeil V2.1 阶段收尾与交接报告（2026-12-18）

> 历史复跑命令中的 `<repo-root>` 是占位符，运行前应替换为本地克隆目录。

- **项目目录**：`<repo-root>`
- **父任务 ID**：`task-20261217-123027-i7ok`（归属 `human:launcher`，本轮严格未修改或关闭）
- **协作角色**：
  - Tech Lead / 规格与独立对抗验收：`antigravity:9b79ecfd`
  - 代码实现与自测：`codex:traceveil-v21-20261217`（Phase 01–02 全部 12 张 I 卡完成）→ 接班只读会话 `codex:f7c6e341`（参与 Phase 03 首卡协议对齐与本轮收尾复核）
- **收尾原因**：任务负责人于 `2026-12-18 17:31 (+08:00)` 下达结束开发、整理收尾文档的指令；工作区在 `V21-02-05-I` 通过 422/422 全量单测后保持完整冻结，未引入未验收代码。

---

## 1. 总体完成度（严格区分规格准备与独立通过）

| 维度 | 完成数 / 总数 | 占比 | 说明 |
| --- | --- | --- | --- |
| **`T` 规格卡片（设计 + 修前探针 + 验收边界）** | **30 / 30** | **100%** | `V21-01-01-T` ~ `V21-06-04-T` 已全部完成并结单 |
| **`I` 实现并独立对抗验收通过（PASS）** | **12 / 30** | **40%** | **Phase 01（7/7）与 Phase 02（5/5）100% 闭环** |
| **剩余未实现 `I` 卡片（冻结待下轮）** | **18 / 30** | **60%** | Phase 03（5 张）、Phase 04（4 张）、Phase 05（5 张）、Phase 06（4 张） |

> 重要区分：本报告严格区分“规格已备齐（30/30）”与“代码实现并经独立对抗验收通过（12/30）”，不将未实现卡片、模拟机制测试或未测平台计作已完成或可发布。

---

## 2. 已独立验收通过的 12 张 `I` 卡片明细（Phase 01 & Phase 02）

每张卡片均经历：修前复现 → Codex 实现与单测 → 工作区冻结 → Antigravity 核对前后 SHA-256 + 独立对抗探针 + 定向/邻接回归 + 全量 `unittest` + `scripts/ci_local.py` → 发现缺陷则记录 Finding 并 `decline` 返工，全部通过后 `accept` + `finish_work(complete)`。

### Phase 01 · 核心正确性、安全护栏与桌面端闭环（7/7 完成）

| 卡片 ID | 状态 / 返工轮次 | 核心交付与验收要点 |
| --- | --- | --- |
| `V21-01-01-I` | PASS（v5，0 次返工） | 桌面端异步修订失效防护与旧快照撤销、控件兼容契约锁定（`tests/test_v21_01_01_desktop.py`）。 |
| `V21-01-02-I` | PASS（v8，1 次返工） | 终端同行多组诊断保留重数与顺序、歧义同行拦截为 `REVIEW`、禁止静默覆盖（`tests/test_v21_01_02_terminal.py`）。 |
| `V21-01-03-I` | PASS（v8，1 次返工） | Python 异常链与 `[Previous line repeated N more times]` 边界处理、悬空连接词与超限重复拦截（`tests/test_v21_01_03_traceback.py`）。 |
| `V21-01-04-I` | PASS（v5，0 次返工） | 隐私残留审计覆盖动态额外键、围栏外自由文本、短标识上下文判别与 JSON Unicode 转义（`tests/test_v21_01_04_privacy.py`）。 |
| `V21-01-05-I` | PASS（v8，finding #82 返工） | `release_gate.py` 严格按同候选版本/摘要聚合全量记录、防后通过覆盖前失败、拦截 `clean_install=False`/非法类型/NaN/负值（`tests/test_v21_01_05_release_gate.py`）。 |
| `V21-01-06-I` | PASS（v9，finding #86 返工） | 桌面端真实 Tk 控件输入编辑/多来源切换/显式文件选择/清空失效与 CLI 一致性，超限 2 MiB 清理旧快照（`tests/test_v21_01_06_desktop_input.py`）。 |
| `V21-01-07-I` | PASS（v11，findings #91/#92 返工） | 桌面端待确认列表、人工删段与 CRLF 绝对偏移附加遮盖、重验后独占另存、剪贴板风险提示、三方 UTF-8 逐字节一致与外部 CLI `audit` 返回 0（`tests/test_v21_01_07_desktop_export_review.py`）。 |

### Phase 02 · 独立评测可信度、基准修正与留出隔离（5/5 完成）

| 卡片 ID | 状态 / 返工轮次 | 核心交付与验收要点 |
| --- | --- | --- |
| `V21-02-01-I` | PASS（v8，finding #97 返工） | `bench_eval_e.py` 移除对 `candidate_parser`/`verify_*` 的依赖，改用纯标准库独立最终字节判卷器；覆盖转义子串与 Windows 路径残留、3 来源多租户作用域、opaque `file_id` 双射、有上限重复帧展开与连续 `frame_index`、全行逐记录保留字段核对（`tests/test_v21_02_01_eval_e_grader.py`）。 |
| `V21-02-02-I` | PASS（v8，finding #102 返工） | `bench_pair_cd.py` 与 `bench_runner.py` 消除字符串拼接，改用 JSON 对象赋值 + 单字段差异回读校验，并对 JSONL 转义凭据先还原逻辑值再序列化；验证集 4/4 Windows 路径 `fault_residual` 全部为合法 JSON 且 `audit_candidate` 返回 `exit=1`（隐私原因，`fault_errors=0`）；单独破损 JSON 对照仍返 `exit=2` 不计检出；`DEFAULT_BENCH_SEED=20261216` 分母与指纹不变（`tests/test_v21_02_02_windows_residual.py`）。 |
| `V21-02-03-I` | PASS（v12，findings #106/#109 返工） | `adapter_terminal.py` / `service.py` / `desktop_app.py` 零模板硬编码攻克带 ANSI 颜色/中文/emoji/CRLF 的 `val_term_ansi`（**0/10 → 10/10**，验证集 Group E **20/20** 零残留）；先执行完整隐私扫描，保守删除结构化 TSV 日志前缀与非诊断消息列（剥离控制序列防第 2 列诊断 token 误删、按最早 `=`/`:` 守卫敏感键、裁剪纯空白片段、`severity="info"` 不污染桌面端待确认列表）；严守 `test_v2_02_04:74`、`question`、未闭合 PEM 块与未知正文仍返 `REVIEW`（`tests/test_v21_02_03_terminal_ansi.py`）。 |
| `V21-02-04-I` | PASS（v5，0 次返工） | 统一生成器、评测器与策略对 `filename` 与 `path_prefix` 的分类（`v2.1-basename-split`），完整保留原口径（`v2.0-basename-merged`）的 50 个 dev FP 与 30 个 validation FP 逐族逐类解释及可手算混淆矩阵（绝不删误报）；扩展 `bench_secrets.py` 至 **1,134 个唯一合成凭据标记**（1,234 次出现、100 次重复、0 遗漏，覆盖快照/报告/stdout/stderr/异常全通道零残留）；并顺带收紧 `verify_privacy.py` 多视图短标识检查使 `fail > review`（`tests/test_v21_02_04_basename_secrets.py`、`tests/test_v2_06_02_families_extra.py`）。 |
| `V21-02-05-I` | PASS（v8，finding #119 返工） | 按 split 延迟生成使 `dev`/`validation` 调用冻结族生成器次数严格为 `0`（保持 `120/60/20/40` 与 `manifest_fingerprint=94a3b8351b10c5c8` 并新增 `split_content_digest`）；`release_bench.py` 强制 6 类内容摘要（精确绑定 CRLF/LF 源码、真值、查询、策略、候选文件、工具）与非空 `history_dir`，执行前原子独占占位且保留 `failed`/`interrupted` 记录禁止复用同版本；`release_gate.py` 仅将当前版本实测清洁通过的非模拟记录记为 `official_frozen_evidence=True`，且非模拟失败/泄漏永不降级。全部为临时模拟测试，未触碰正式冻结集（`tests/test_v21_02_05_release_isolation.py`、`tests/test_v2_08_01_release_bench.py`）。 |

### 逐卡交审候选摘要与独立验收回执附表（直接取自 Concord handoff 与交审消息，绝不从当前工作区倒推）

| 卡片 ID | 组合候选摘要（Concord 记录） | 交审时逐文件 SHA-256（来自该卡 Concord handoff / 交审消息） | 独立验收测试回执 |
| --- | --- | --- | --- |
| `V21-01-01-I` (v5) | 未记录 | `desktop_app.py=2F6BB452...FB88`；`test_v21_01_01_desktop.py=A8479FE2...AAC2` | 定向 4/4 + 桌面 8/8 + `replay.py --gui` + 独立对抗 + 全量 **323 OK** (`165.402s`) + `ci_local` 5/5 |
| `V21-01-02-I` (v8) | 未记录 | `adapter_terminal.py=ED274F98...75B3`；`service.py=52F1ADD7...5591`；`test_v21_01_02_terminal.py=73A917CE...FB5A` | 定向 9/9 + 4/4 + 4/4 + `replay.py` + 8 项对抗 + 全量 **332 OK** (`167.137s`) + `ci_local` 5/5 |
| `V21-01-03-I` (v8) | 未记录 | `adapter_traceback.py=06D379EE...6E25`；`verify_traceback.py=9D031A4E...82A7`；`service.py=6A33D670...A590`；`test_v21_01_03_traceback.py=3C2B3467...F678` | 定向 6/6 + 3/3 + 2/2 + 4/4 + 独立对抗 + 全量 **338 OK** (`124.082s`) + `ci_local` 5/5 |
| `V21-01-04-I` (v5) | `c6e27252d86820f85eec8b3c0358b1f43018e851a7a10ed6eb7517daf05c7658`（204 文件 manifest） | `verify_privacy.py=a5e1a228...2e49`；`test_v21_01_04_privacy.py=028824d5...6a8b` | 204 文件 manifest + 定向 8/8 + 4/4 + `replay.py --gui` + 独立对抗 + 全量 **346 OK** (`111.133s`) + `ci_local` 5/5 |
| `V21-01-05-I` (v8) | 未记录 | `release_gate.py=B2E526DC...4BA6D`；`test_v21_01_05_release_gate.py=87091555...49C1` | 定向 11/11 + 2/2 + `replay.py` + 25 轮乱序对抗 + 全量 **357 OK** (`173.730s`) + `ci_local` 5/5 |
| `V21-01-06-I` (v9) | 未记录 | `desktop_app.py=7654C6DE...0F1C`；`test_v21_01_06_desktop_input.py=250F3E31...91C8` | 定向 10/10 + 4/4 + 5/5 真 Tk 探针 + `replay.py --gui` + 全量 **367 OK** (`110.948s`) + `ci_local` 5/5 |
| `V21-01-07-I` (v11) | 未记录 | `desktop_app.py=6554521D...378E`；`desktop_bundle.py=A8B4C98A...15DC`；`test_v21_01_07_desktop_export_review.py=D89A69D9...758B` | 定向 9/9 + 10/10 + 4/4 + 3/3 真 Tk 探针 + `replay.py --gui` + 全量 **376 OK** (`111.044s`) + `ci_local` 5/5 |
| `V21-02-01-I` (v8) | 未记录 | `bench_eval_e.py=52E8519E...4E45`；`test_v21_02_01_eval_e_grader.py=A0445EB8...A4C3`（完整 64 位记于 handoff & 消息 `fc3c92ac`） | 定向 9/9 + 3/3 + 2/2 + 6/6 对抗探针 + 标准库回读交叉核对 + 全量 **385 OK** (`110.931s`) + `ci_local` 5/5 |
| `V21-02-02-I` (v8) | 未记录 | `bench_runner.py=BB19F3E0...DCB4`；`bench_pair_cd.py=2CA55681...A7B6`；`test_v21_02_02_windows_residual.py=C27FDAEE...F87B`（handoff 记缩略，完整 64 位记于交审消息 `87d751d6`） | 定向 4/4 + 3/3 + 2/2 + 独立探针 + 全量 **389 OK** (`110.478s`) + `ci_local` 5/5 |
| `V21-02-03-I` (v12) | 未记录 | `adapter_terminal.py=A464CAAB...112E`；`service.py=7EF589B8...2E5A`；`desktop_app.py=1FB55A01...7EBE`；`test_v21_02_03_terminal_ansi.py=1AC0538A...2C8E`（handoff 记缩略，完整 64 位记于交审消息 `9fc6450c`） | 定向 13/13 + 邻接 22/22（35/35）+ 7/7 对抗探针 + 全量 **402 OK** (`176.968s`) + `ci_local` 5/5 |
| `V21-02-04-I` (v5) | `90a1ee967d601c951f7b4cf38f6a9f65e7f8bac560b71781a624907a24249408`（7 文件组合摘要） | 交审消息 `c58fffa1` 记 7 文件完整 64 位：`bench_eval_e.py=2DF0CE6F...D4EF`、`bench_families_core.py=B8E754E2...02B8`、`bench_families_extra.py=A9E01DB9...BF66`、`bench_secrets.py=F9FF88B8...6976`、`verify_privacy.py=D57EED63...A1CC`、`test_v21_02_04_basename_secrets.py=C07D59F2...4F9C`、`test_v2_06_02_families_extra.py=162EF3F5...35EE` | 定向 8/8 + 邻接 28/28（36/36）+ 4/4 对抗探针 + 全量 **410 OK** (`186.137s`) + `ci_local` 5/5 |
| `V21-02-05-I` (v8) | `ca95037d2f83434ae5594f6086025109b7122898a063232cd1b997590dc83ebd`（8 文件组合摘要） | 交审消息 `eb33d701` 记 8 文件完整 64 位：`bench_families_core.py=c9e35cc2...f6b1`、`bench_families_extra.py=3199df42...ea02`、`bench_runner.py=b2f0ec85...2531`、`release_bench.py=fe68fd90...e4df`、`cli.py=37fa5827...b3fc`（未改）、`release_gate.py=fc55d7f0...b59d`、`test_v2_08_01_release_bench.py=f8b52927...5bee`、`test_v21_02_05_release_isolation.py=00ec1586...9d52` | 定向 12/12 + 邻接 16/16（28/28）+ 6/6 对抗探针 + 全量 **422 OK** (`175.967s`) + `ci_local` 5/5 |

---

## 3. 本机最新独立复验基线（当前冻结工作区）

- **验证环境**：本机 `Windows NT 10.0.26300` / `Python 3.13.2`（离线合成数据；Antigravity 独立验收命令在 Windows PowerShell 5.1 下执行，Codex 收尾只读复核环境为 PowerShell 7.7.0；注：`scripts/ci_local.py` 报告中的 `local_cell: "windows-latest:py3.13"` 仅为本机映射标签，**并非** GitHub Actions 远端 runner 实测）
- **基线命令与实测结果**（最近一次全量复验于 `V21-02-05-I` 结单完成，之后 `src/` 与 `tests/` 零改动）：
  1. `$env:PYTHONPATH = "<repo-root>\src"; py -3.13 -m unittest discover -s tests -q` → **Ran 422 tests in 175.967s · OK**
  2. `py -3.13 scripts/ci_local.py` → **`passed: true`（5/5：`legacy_regression` 61 tests、`bundled_demo`、`v2_dev_bench`、`smoke_prepare`、`smoke_audit`）**
  3. `$env:PYTHONPATH = "<repo-root>\src"; py -3.13 scripts/test_v21_tasks.py` → **Ran 7 tests · OK**
  4. `git diff --check` → **exit 0，无空白错误，仅含 2 条既定 CRLF→LF 提示（`.gitignore` 与 `src/traceveil/v2/release_gate.py`）**
- **基准回归实测指标**（`DEFAULT_BENCH_SEED=20261216`，`manifest_fingerprint=94a3b8351b10c5c8`，`frozen_accessed=false`）：
  - **dev（60 例）**：支持例完成 **40/40**、精确查询 **40/40**、20 个证据不足例 **0 误放**、残留 **0**；`v2.0-basename-merged` 保留 50 FP 解释，`v2.1-basename-split` `filename` 50 TP / 0 FP / 0 FN；`paired_cd` 有效拦截 15/15 确定故障、5/5 截断归 `REVIEW`、0 误拦、0 错误。
  - **validation（20 例）**：支持例完成 **20/20**、精确查询 **20/20**（`val_tb_same_basename` 10/10、`val_term_ansi` 10/10）、残留 **0**；`v2.0-basename-merged` 保留 30 FP 解释，`v2.1-basename-split` `filename` 30 TP / 0 FP / 0 FN；`paired_cd` 4/4 Windows 路径 `fault_residual` 均合法 JSON 且 `exit=1`（隐私原因）、10/10 拦截、0 错误。
  - **合成凭据回归**：**1,134 个唯一标记** / 1,234 次出现 / 100 次重复 / 0 遗漏；153 成功 / 10 拒绝 / 5 错误；已导出残留 **0 / 1,074**（`exported_residual_rate = 0.0`），快照字节/文本、公开报告、stdout/stderr/异常零泄漏。

---

## 4. 当前冻结工作区终态文件与 SHA-256 快照（未提交本地状态）

> 注：本节记录 12 张卡片全部合入后的**当前工作区终态文件 SHA-256**（供下轮恢复校验基线）；各卡片独立验收当时各自对应的历史交审候选摘要见第 2 节附表，两者严格区分、不互相替代。当前仓库改动均保留在本地工作区（严格未执行 `git commit` / `git push`）。

### 已修改产品文件（15 个 `src/traceveil/v2/*.py`，`src/traceveil/cli.py` 未改）

| 文件 | SHA-256 |
| --- | --- |
| `src/traceveil/v2/adapter_terminal.py` | `A464CAAB351148B4EC85E75AAFE490F8137265553B458FE9F0A7DC4B415C112E` |
| `src/traceveil/v2/adapter_traceback.py` | `06D379EE024B08A6C583014C4406E76F06C71C49E784BEECBE0A969247386E25` |
| `src/traceveil/v2/bench_eval_e.py` | `2DF0CE6F3069565FA1A3B5EC1D11124873738E8EA14324FF5199C61F7823D4EF` |
| `src/traceveil/v2/bench_families_core.py` | `C9E35CC2E426ACE8F3CF78157F73D52C41E927F15BCADA8C982FE1E17E2AF6B1` |
| `src/traceveil/v2/bench_families_extra.py` | `3199DF423BD4476F8CBA52859D8241E87E2483BE4AE4EDFC2FB4FF88CD13EA02` |
| `src/traceveil/v2/bench_pair_cd.py` | `2CA55681AC60220F0630E885F9CE0E2E03561CB1838342C697151DBAFE64A7B6` |
| `src/traceveil/v2/bench_runner.py` | `B2F0EC85BCA5113D193595580EF9435B4DD2944189BC46EB6B9FA9DD64B22531` |
| `src/traceveil/v2/bench_secrets.py` | `F9FF88B838489126B332B602164D19796DE477A624EF320B3CA4D113B5D26976` |
| `src/traceveil/v2/desktop_app.py` | `1FB55A01DFB4F0AA0277330CD0D7D1D389EAA52BC285365F4B84BBDF10D87EBE` |
| `src/traceveil/v2/desktop_bundle.py` | `A8B4C98A562CE39D9B9CC8D90670A1BC210CBA75CB1EA1A69B68326E18D915DC` |
| `src/traceveil/v2/release_bench.py` | `FE68FD90CAB4CD99021706C8CA51F20015F5F57E4A746835B4C3087AD646E4DF` |
| `src/traceveil/v2/release_gate.py` | `FC55D7F0901B0B23380AEE16F1124DEF9A2734986B40310665FFEDD09FA0B59D` |
| `src/traceveil/v2/service.py` | `7EF589B8F8B8E3015C95EC0D67689637BA603950C30A89119D4C46B144B52E5A` |
| `src/traceveil/v2/verify_privacy.py` | `D57EED63CAF1F298931A5D25FEA0243D610D2D1FBBE6253F5C7AD1E1D6F9A1CC` |
| `src/traceveil/v2/verify_traceback.py` | `9D031A4E5C02C7D34AC0133BB327C5398EBDA8B44F47F5187D918E6E5E1582A7` |

### 新增与修改测试文件（12 个新增 `test_v21_*.py` + 2 个同步更新测试）

| 文件 | SHA-256 |
| --- | --- |
| `tests/test_v21_01_01_desktop.py` | `A8479FE2211EBF807906D3FDA9A03EF2D5AA940183554DBB59C54C50A1B3AAC2` |
| `tests/test_v21_01_02_terminal.py` | `73A917CE977FC714A6EBCD738B94C15E956A8C3CFB06FAB88ADCAAAC05ACFB5A` |
| `tests/test_v21_01_03_traceback.py` | `3C2B3467793D221C40738EA41C3102746CB0AC023233B957C9EC165E5471F678` |
| `tests/test_v21_01_04_privacy.py` | `028824D55FF03CD3C87D084AC2751EDF9C613974C00D265D21DC35910CBA6A8B` |
| `tests/test_v21_01_05_release_gate.py` | `870915551E395954003B733999FE2B9319A83B0184FADC79901027D6E4D949C1` |
| `tests/test_v21_01_06_desktop_input.py` | `250F3E31E63ECF47519C1D1CC5B90DD4076C800A351227D706EF959FA2D091C8` |
| `tests/test_v21_01_07_desktop_export_review.py` | `D89A69D9ADC007FE8A3022D0BA7FA139993E555CB047A62593B3CEE0E895758B` |
| `tests/test_v21_02_01_eval_e_grader.py` | `A0445EB8EBFB29B0CBF39A5977DA7868E3CB1E704852E1F5FEDE91AEC078A4C3` |
| `tests/test_v21_02_02_windows_residual.py` | `C27FDAEE08EA55A96D9EB2AE21C06893E8FE477198D867F605AD104DBDDEF87B` |
| `tests/test_v21_02_03_terminal_ansi.py` | `1AC0538ACDA523BC7F61E599DD249A7C4B02E35749111A3E31F795AB22B22C8E` |
| `tests/test_v21_02_04_basename_secrets.py` | `C07D59F2FE128E10BEAF670A470AD52A20021B8FE31447E018142402B0294F9C` |
| `tests/test_v21_02_05_release_isolation.py` | `00EC15864CEB8C28C0F0B5FA9238150B6330C50CA0353DBA14A98F2337509D52` |
| `tests/test_v2_06_02_families_extra.py` | `162EF3F5A6247AA7762BEAF9659DF8A6AB86906903D842181C7B57D1A76235EE` |
| `tests/test_v2_08_01_release_bench.py` | `F8B52927E0F55A26850D428ECE1CDD5032385FDA6F379F5D8916F49A47EB5BEE` |

其他本地未跟踪文件：`.gitignore`（+1 行）、`docs/TraceVeil-v2.1-plan.zh-CN.md`、`docs/v2.1/*`（含本收尾报告）、`scripts/v21_tasks.py`、`scripts/test_v21_tasks.py`。

---

## 5. 未实现项、未验边界与诚实缺口

1. **未实现的 18 张 `I` 卡片（`T` 规格均已在 Concord 完备并结单，下轮可直接续接）**：
   - **Phase 03（5 张）**：`V21-03-01-I`（本地可信问题协议与 v1/v2 兼容；**本轮已与 `codex:f7c6e341` 敲定独立 v2 格式标识 `traceveil-share-v2`+`2` 与 `traceveil-v2-report-v2`+`2` 路线**）、`V21-03-02-I`（`--status N` 100..599）、`V21-03-03-I`（`ModuleNotFoundError` 严格解析与 `--allow-module`）、`V21-03-04-I`（桌面端问题选择与本地差异隔离）、`V21-03-05-I`（外部第三方分享文件先全量审计再映射）。
   - **Phase 04（4 张）**：`V21-04-01-I` ~ `V21-04-04-I`（1,048,731 字节样本锁定、解析/生成/核验性能优化与独立 30 轮隔离进程 P95/峰值内存测量）。
   - **Phase 05（5 张）**：`V21-05-01-I` ~ `V21-05-05-I`（离线 wheel 哈希清单与干净 venv 隔离验证、公平第三方对比入口、精简上手文档与采用回执、最小下游助手、竞赛证据与贡献台账）。
   - **Phase 06（4 张）**：`V21-06-01-I` ~ `V21-06-04-I`（复跑 A–E 与 2 个独立未公开合成挑战族、实际安装候选全链路与真窗口冒烟、3 分钟离线可质询答辩脚本、最终发布就绪度与缺口报告）。
2. **明确未验证项（严禁宣称通过）**：
   - **跨平台与远端 CI 矩阵**：仅实测本机 `Windows NT 10.0.26300` / `Python 3.13.2`；本机未测 `Python 3.11`、Linux、macOS；远端 GitHub Actions CI **未触发**，其全部矩阵单元格（含 `windows-latest:py3.13`、`windows-latest:py3.11`、`ubuntu-latest:py3.11`、`ubuntu-latest:py3.13` 远端 runner）均**未验证**。
   - **正式冻结评测**：`--suite release` 对真实冻结集严格保持锁定且**从未执行**；`V21-02-05` 仅使用临时模拟 suite 验机制。
   - **性能 30 轮、离线 wheel 干净安装、外部真实采用与竞赛资格**：均**未在本轮完成**，技术发布门禁当前处于未就绪状态。
3. **单列 `V21-03-01-I` 当前交接状态（不计入通过、不计入返工）**：
   - **`V21-03-01-T`**：已完成并结单（`complete`）；且双方（`antigravity:9b79ecfd` 与 `codex:f7c6e341`）已提前敲定协议架构路线：采用独立 v2 格式标识 + 配对整数版本号（`traceveil-share-v2`+`2` 与 `traceveil-v2-report-v2`+`2` 解耦），100% 保持 v1 字节与行为兼容，新增 `query_summary` 仅落在 report-v2，严格拒绝跨配/未知版本及候选中伪造的 `query`/`status_filter`/`allowed_modules`/`verdict` 字段。
   - **`V21-03-01-I`**：**未开始实现、零产品改动**，不计入通过也不计入返工。Concord 中该卡当前仍为 `active / version 1`（由中断前的旧会话 `codex:traceveil-v21-20261217` 于 `09:09:41Z` 认领）；接班会话 `codex:f7c6e341` 严格遵守归属冲突保护，全程保持只读、未修改任何产品或测试文件。
   - **`codex:f7c6e341` 只读修前基线记录**：修正测试导入路径与环境变量后，只读复测既有基线均通过——`test_v2_01_01_contracts`（9）、`test_v2_03_05_candidate_parser`（8）、`test_v2_03_10_service`（4）、`test_cli`（12）（注：初次调用报错系测试导入路径/环境配置所致，不构成产品缺陷）。
   - **下轮交接路径**：待旧会话 `codex:traceveil-v21-20261217` 过 Concord stale 窗口后，使用 `transfer_work(action="reassign", force=True)` 将 `V21-03-01-I` 移交给新 Codex 会话即可按上述已敲定协议直接开工。
4. **Concord 父任务与结单状态**：
   - 父任务 `task-20261217-123027-i7ok` 归属 `human:launcher`，保持未修改、未关闭；
   - 全部 `V21-*-T`（30/30）与 `V21-01-01-I`..`V21-02-05-I`（12/12）均已正式 `complete`。

---

## 6. 下轮快速复跑与恢复命令

```powershell
# 1. 复跑全量单测（预期 422 tests OK）
$env:PYTHONPATH = "<repo-root>\src"
py -3.13 -m unittest discover -s tests -q

# 2. 复跑本地离线 CI（预期 5/5 passed）
py -3.13 scripts/ci_local.py

# 3. 复跑 V2.1 任务结构校验（预期 7/7 OK）
$env:PYTHONPATH = "<repo-root>\src"
py -3.13 scripts/test_v21_tasks.py

# 4. 核对 dev / validation 基准（严禁触碰真实冻结集）
$env:PYTHONPATH = "<repo-root>\src"
py -3.13 -m traceveil bench --suite dev --seed 20261216
py -3.13 -m traceveil bench --suite validation --seed 20261216
```
