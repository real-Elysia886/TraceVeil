# TraceVeil V2.1 最终收尾与独立验收报告（2026-12-20）

> 历史复跑命令中的 `<repo-root>` 是占位符，运行前应替换为本地克隆目录。

- **项目目录**：`<repo-root>`（Git 基线 `5e7fb03`，`main` 分支，**全部本地改动保留未提交、未推送**）
- **包版本声明**：`pyproject.toml` 保持 `version = "0.1.0"`（开发阶段名 `v2.1-dev` 不自动改包版本；历史旧包 `artifacts/releases/traceveil-0.1.0/traceveil-0.1.0-py3-none-any.whl` 保持原样未改）
- **协作与角色分工**：
  - 协作体系：Phase 01–02 于 Concord 完成并归档至 `<repo-root>-concord-archive\`；Phase 03–06 全程在 **Orca** 体系下采用单卡串行闭环推进，严格停用 Concord。
  - 唯一指挥与独立对抗验收：`方案指挥`（Orca Home Chat，仅做规划、架构审阅、独立对抗探针与全量回归，不直接改业务代码）。
  - 代码实现与自测：`实现工程师`（按派单实现代码与测试并提交 SHA-256 与验证报告）。
  - 进度同步与老板决策转达：`项目进度助理`。
- **收尾依据**：依据老板 `2026-12-19 23:27 (+08:00)` 终版范围决定——`V21-05-05-I` 取消，`V21-05-03-I`、`V21-05-04-I`、`V21-06-02-I`、`V21-06-03-I`、`V21-06-04-I` 暂缓；工程主线最后一张卡 `V21-06-01-I` 独立对抗验收 PASS（累计 **24/30**）后即进入收尾并回报老板，**不派发 `V21-06-02-I`**。

---

## 1. 总体完成度汇总

| 维度 | 数量 / 总数 | 占比 | 说明 |
| --- | ---: | ---: | --- |
| **`T` 规格卡片（设计 + 修前探针 + 验收边界）** | **30 / 30** | **100.0%** | `V21-01-01-T` ~ `V21-06-04-T` 全部完成 |
| **`I` 实现并经独立对抗验收签发 PASS** | **24 / 30** | **80.0%** | Phase 01（7/7）、Phase 02（5/5）、Phase 03（5/5）、Phase 04（4/4）、Phase 05 主线（2/5）、Phase 06 主线（1/4）全部闭环 |
| **已取消 `I` 卡片** | **1 / 30** | **3.3%** | `V21-05-05-I`（老板范围决定取消，未建 item、未派单、未实现） |
| **已暂缓 `I` 卡片** | **5 / 30** | **16.7%** | `V21-05-03-I`、`V21-05-04-I`、`V21-06-02-I`、`V21-06-03-I`、`V21-06-04-I`（老板范围决定暂缓，未建 item、未派单） |

> 诚实边界声明：本报告严格区分“本机 Windows 11 + Python 3.13.2 离线合成实验与独立对抗验收通过”与“跨平台/远端 CI/真实第三方工具/正式冻结评测/外部采用”。凡未实测项一律单列于第 5 节，绝不宣称已验证或可直接正式发布。

---

## 2. 24 张已独立验收 PASS 的 `I` 卡完整清单（含轮次与返工次数）

> 统计口径：全部 24 张卡片均严格执行“审前 SHA-256/LF/范围核对 → 逐行代码审计 → 独立对抗探针 → 定向/全量回归 + `ci_local` + `test_v21_tasks` → 审后 SHA-256 复核”；共经历 **28 次返工**（首轮即过 3 张、1 次返工 16 张、2 次返工 3 张、3 次返工 2 张）。Phase 01–02 历史轮次引自 `docs/v2.1/session-wrapup-20261218.zh-CN.md`，Phase 03–06 引自 Orca Items #2–#19。

### Phase 01 · 消除错误通过与旧内容导出（7 / 7 PASS）

| 卡片 ID | 名称 | PASS 轮次 / 返工次数 | 追踪记录 | 核心交付与独立验收摘要 |
| --- | --- | --- | --- | --- |
| `V21-01-01-I` | 编辑立即让旧快照失效 | 第 1 轮 PASS（0 次返工） | Concord v5 | 桌面端输入修订号绑定与旧快照同步撤销，隔离 Tk 真控件回归（`test_v21_01_01_desktop.py`）。 |
| `V21-01-02-I` | 同行诊断重复时不丢第一组 | 第 2 轮 PASS（1 次返工） | Concord v8 | 终端同行多组诊断保留顺序与重数、歧义拦截为 `REVIEW`、禁止后组静默覆盖（`test_v21_01_02_terminal.py`）。 |
| `V21-01-03-I` | 识别断链和递归计数截断 | 第 2 轮 PASS（1 次返工） | Concord v8 | Python 异常链 EOF 悬空连接语拦截、重复帧展开上限与计数校验（`test_v21_01_03_traceback.py`）。 |
| `V21-01-04-I` | 短标识漏检与协议键误报 | 第 1 轮 PASS（0 次返工） | Concord v5 | 区分协议键与动态字段/围栏外正文、短标识上下文判别与 JSON Unicode 转义检测（`test_v21_01_04_privacy.py`）。 |
| `V21-01-05-I` | 让失败证据不再被覆盖 | 第 2 轮 PASS（1 次返工） | Concord v8 (#82) | `release_gate.py` 聚合全量记录、同候选严重失败永不被后通过覆盖、25 轮乱序对抗通过（`test_v21_01_05_release_gate.py`）。 |
| `V21-01-06-I` | 从空窗口输入个人选择的材料 | 第 2 轮 PASS（1 次返工） | Concord v9 (#86) | 空窗口真 Tk 控件粘贴/多文件选择/来源顺序与 CLI 对齐、超限 2 MiB 清旧快照（`test_v21_01_06_desktop_input.py`）。 |
| `V21-01-07-I` | 让复制、另存和人工复核真正可用 | 第 3 轮 PASS（2 次返工） | Concord v11 (#91/#92) | 待确认列表、人工删段与 CRLF 偏移遮盖、重验后独占另存、预览/剪贴板/文件三方 UTF-8 一致（`test_v21_01_07_desktop_export_review.py`）。 |

### Phase 02 · 修正实验与独立验收依据（5 / 5 PASS）

| 卡片 ID | 名称 | PASS 轮次 / 返工次数 | 追踪记录 | 核心交付与独立验收摘要 |
| --- | --- | --- | --- | --- |
| `V21-02-01-I` | 建立独立的最终字节判卷器 | 第 2 轮 PASS（1 次返工） | Concord v8 (#97) | `bench_eval_e.py` 移除对产品解析器/核验器依赖，改为纯标准库最终字节判卷器（`test_v21_02_01_eval_e_grader.py`）。 |
| `V21-02-02-I` | 修正 Windows 路径残留对照 | 第 2 轮 PASS（1 次返工） | Concord v8 (#102) | 消除字符串拼接改用 JSON 对象赋值与单字段回读校验；验证集 4/4 Windows 路径残留均合法 JSON 且 `exit=1`（`test_v21_02_02_windows_residual.py`）。 |
| `V21-02-03-I` | 解决带颜色、中文和换行的终端样本 | 第 3 轮 PASS（2 次返工） | Concord v12 (#106/#109) | 零模板硬编码攻克 `val_term_ansi`（0/10 → 10/10），保留未知正文/PEM 报 `REVIEW`（`test_v21_02_03_terminal_ansi.py`）。 |
| `V21-02-04-I` | 对齐文件名标注与凭据回归 | 第 1 轮 PASS（0 次返工） | Concord v5 | `v2.1-basename-split` 统一标注并保留 `v2.0` 误报解释；1,134 个合成凭据标记（1,234 次）零已导出残留（`test_v21_02_04_basename_secrets.py`）。 |
| `V21-02-05-I` | 独立留出与正式评测权限 | 第 2 轮 PASS（1 次返工） | Concord v8 (#119) | 按 split 延迟生成使 dev/validation 零调用冻结生成器；6 类内容摘要绑定与独占历史防覆写（仅临时模拟，未跑正式冻结集，`test_v21_02_05_release_isolation.py`）。 |

### Phase 03 · 问题选择、两条诊断路径与外部审计（5 / 5 PASS）

| 卡片 ID | 名称 | PASS 轮次 / 返工次数 | 追踪记录 | 核心交付与独立验收摘要 |
| --- | --- | --- | --- | --- |
| `V21-03-01-I` | 固定可信问题和兼容协议 | 第 2 轮 PASS（1 次返工） | Orca Item #2 | 扩展本地可信诊断查询协议（`default`/`http_status`/`missing_module`）与独立 `traceveil-share-v2` / `traceveil-v2-report-v2` 白名单，保持 v1 100% 兼容并拒收候选伪造声明（`test_v21_03_01_query_protocol.py`）。 |
| `V21-03-02-I` | 让评委任意指定 HTTP 状态 | 第 2 轮 PASS（1 次返工） | Orca Item #3 | 支持 `--status N`（100..599）任意状态码查询与独立双射核验，6 状态码/乱序/同数错位定位/内存上限/参数冲突探针全通（`test_v21_03_02_http_status.py`）。 |
| `V21-03-03-I` | 缺包异常保留最小有效线索 | 第 4 轮 PASS（3 次返工） | Orca Item #5 | `ModuleNotFoundError` 严格尾行解析与精确 `--allow-module` 本地白名单授权，零 import/执行/网络，未授权私有模块禁导出且 `FAIL` 优先于 `REVIEW`（`test_v21_03_03_missing_module.py`）。 |
| `V21-03-04-I` | 窗口呈现保留了哪条线索 | 第 2 轮 PASS（1 次返工） | Orca Item #10 | 桌面端首屏接入默认/HTTP 状态/Python 缺包查询模式与本地线索差异面板（绝不渗入可发快照），变更条件立即撤销快照（`test_v21_03_04_desktop_clues.py`）。 |
| `V21-03-05-I` | 核验别人生成的分享文件 | 第 2 轮 PASS（1 次返工） | Orca Item #12 | 新增 `external-jsonl-v1` / `external-bundle-v1` 显式映射、双摘要留存、原始与转义全量隐私扫描、`ExternalAuditCredential` 与 CLI `--external-map`/`--credential-out` 独占写入（`test_v21_03_05_external_audit.py`）。 |

### Phase 04 · 保持正确性的性能优化与 30 次正式判定（4 / 4 PASS）

| 卡片 ID | 名称 | PASS 轮次 / 返工次数 | 追踪记录 | 核心交付与独立验收摘要 |
| --- | --- | --- | --- | --- |
| `V21-04-01-I` | 锁定性能样本与等价比较 | 第 2 轮 PASS（1 次返工） | Orca Item #13 | 锁定 1,048,731 字节合成样本指纹、三种测量模式、严格 30 次协议评估器与忽略随机别名的语义等价比较器，并取得修前 1 MiB 基线（`total_ms=125,902.924 ms`、`verify_ms=123,879.420 ms`，`test_v21_04_01_perf_lock.py`）。 |
| `V21-04-02-I` | 降低生成和扫描开销 | 第 2 轮 PASS（1 次返工） | Orca Item #14 | `adapter_jsonl` `scanstring` 快速 span、`detect_entities`/`detect_secrets` 预检、`project` 单次标注索引；独立 3 轮 A-B-A-B-A-B 1 MiB 实测 `parse -64.7%`、`project_render -30.1%`、`scan -34.8%` 且四档等价（`test_v21_04_02_gen_scan_perf.py`）。 |
| `V21-04-03-I` | 加速核验并约束重复关联开销 | 第 3 轮 PASS（2 次返工） | Orca Item #15 | `verify_privacy` 线性单遍掩码与 PEM/转义快路、`verify_request` `O(G+A)` 分组计数与 `max_correlation_pairs=50000` 拦截；`verify_ms` 由 `123,879 ms` 降至 `1,166.6–1,387.2 ms`（>100× 提速），37/37 对抗与随机场景与朴素真值一致，`200×200` 超限 `exit=3` 零部分导出（`test_v21_04_03_verify_perf.py`）。 |
| `V21-04-04-I` | 复跑 30 次并作性能判定 | 第 2 轮 PASS（1 次返工） | Orca Item #16 | 5 文件跨阶段无损优化 + `scripts/check_v21_perf.py` 严格报告核查；本机无并发正式 30/30 隔离进程实测 **30/30 有效、最近秩 P95 = `1,999.324 ms`（≤ 2,000 ms）、最大峰值内存 = `106.711 MiB`（≤ 200 MiB）**，语义与审前 9/9 等价（`test_v21_04_04_perf_verdict.py`）。 |

### Phase 05 · 打包防旧包与公平第三方对照（主线 2 / 5 PASS）

| 卡片 ID | 名称 | PASS 轮次 / 返工次数 | 追踪记录 | 核心交付与独立验收摘要 |
| --- | --- | --- | --- | --- |
| `V21-05-01-I` | 防止分发旧包 | 第 2 轮 PASS（1 次返工） | Orca Item #17 | `package_audit.py` + `scripts/build_v21_candidate.py` 实现离线双构建、完整成员/数据/路径泄漏白名单与无源码校验；清除 `PYTHONPATH` 且离开仓库目录在阻断 `tkinter` 的临时 venv 中安装并跑通 `--version`/`demo`/`scan`/`prepare`/`audit`，旧包/同名异哈希/缺模块缺数据/禁用成员/篡改清单全拒（`test_v21_05_01_package_guard.py`）。 |
| `V21-05-02-I` | 第三方工具公平对照入口 | 第 4 轮 PASS（3 次返工） | Orca Item #18 | `third_party_adapter.py` + `scripts/compare_third_party.py` 实现预登记协议、只读离线探测（零自动下载安装）、受限本机路径导入、A–E 同输入比对、标准化前后双阶段隐私审计与四类情形判定（不支持不计失败、额外字段泄漏不被映射洗白、空输出禁挣零残留）；无本机工具时真实结果栏严格标 `untested`（`test_v21_05_02_third_party_compare.py`）。 |

### Phase 06 · 复跑开发和验证实验（主线 1 / 4 PASS）

| 卡片 ID | 名称 | PASS 轮次 / 返工次数 | 追踪记录 | 核心交付与独立验收摘要 |
| --- | --- | --- | --- | --- |
| `V21-06-01-I` | 复跑开发和验证实验 | 第 2 轮 PASS（1 次返工） | Orca Item #19 | `bench_eval_e.py` + `bench_runner.py` + `scripts/run_v21_experiment.py` 实现 dev(60)/validation(20) 预登记、完整 A/B/C/D/E 分母/错配/残留/四类错例统计、逐例原始记录独立重算验篡改、严格 8 项验收门禁及外部挑战族隔离接口；通过方案指挥自备的 2 个未公开新合成挑战模板族（8 例）盲测 8/8 全过（`test_v21_06_01_dev_val_experiment.py`）。 |

---

## 3. 6 张取消 / 暂缓 `I` 卡完整清单与原因

| 卡片 ID | 名称 | 终态 | 原因与约束说明 |
| --- | --- | --- | --- |
| `V21-05-05-I` | 参赛证据与贡献归属 | **已取消** | 老板 `2026-12-19` 范围决定取消（不建 item、不派单、不实现；竞赛报名与外部实绩归属本人人工核实）。 |
| `V21-05-03-I` | 90 秒首次使用和复用记录 | **已暂缓** | 老板 `2026-12-19` 范围决定暂缓（不建 item、不派单；真实用户试用与 14 天复访留待后续由老板决定）。 |
| `V21-05-04-I` | 维护者接入和可贡献任务 | **已暂缓** | 老板 `2026-12-19` 范围决定暂缓（不建 item、不派单）。 |
| `V21-06-02-I` | 从实际候选运行全链路 | **已暂缓** | 老板 `2026-12-19 23:27` 终版决定暂缓（不建 item、不派单、不实现；`V21-06-01-I` PASS 后即收尾）。 |
| `V21-06-03-I` | 三分钟可质询答辩 | **已暂缓** | 老板 `2026-12-19` 范围决定暂缓（不建 item、不派单）。 |
| `V21-06-04-I` | 汇总可发布项与缺口 | **已暂缓** | 老板 `2026-12-19` 范围决定暂缓（不建 item、不派单）。 |

---

## 4. 核心独立验收证据索引

### 4.1 最终全量回归实测（当前工作区终态）

- **实测环境**：本机 Windows 11 (`AMD64`)，Windows PowerShell 5.1，`Python 3.13.2`，`$env:PYTHONPATH = '<repo-root>\src;<repo-root>\tests'`，`$env:PYTHONDONTWRITEBYTECODE = '1'`，`$env:PYTHONUTF8 = '1'`。
- **构建与版本卫生**：`pyproject.toml` 保持 `version = "0.1.0"`；历史旧包 `artifacts/releases/traceveil-0.1.0/traceveil-0.1.0-py3-none-any.whl` SHA-256 保持 `2d4828fd11402aafe249c1af445a137f0000436079c27e481ce4edee54c4ff82` 未改；仓库根目录及 `src/` 无 `build/`、`dist/`、`*.egg-info` 残留。

| 验证命令 | 退出码 | 实测结果 |
| --- | ---: | --- |
| `py -3.13 -m unittest discover -s tests -q` | `0` | **Ran 676 tests in 178.313s · OK**（较 V2.0 基线 319 项净增 +357 项，较 Phase 01–02 基线 422 项净增 +254 项） |
| `py -3.13 scripts/ci_local.py` | `0` | **`passed: true`（5/5：`legacy_regression` 61 tests、`bundled_demo`、`v2_dev_bench`、`smoke_prepare`、`smoke_audit`）** |
| `py -3.13 scripts/test_v21_tasks.py -q` | `0` | **Ran 7 tests in 0.266s · OK** |
| `git diff --check` | `0` | 无空白错误（仅对既有未在本轮新增行尾转换的 `.gitignore` 与 `src/traceveil/v2/release_gate.py` 有 Git CRLF→LF 规范提示；全部 V2.1 Phase 03–06 任务文件均为 LF-only） |

### 4.2 正式 30/30 独立隔离进程性能评测证据（`V21-04-04-I`）

- **报告摘要与留存**：本机无并发 `scripts/check_v21_perf.py --run-formal` 实测（报告文件 `v21_04_04_formal_30runs.json`，SHA-256 `1afefbabeafd2754f8d78f0d7a43b9f4d0851f8f0443c09d3b8ee728c0b4f523`，位于 `方案指挥` 会话 `scratch/` 目录）。
- **锁定样本**：合成双路 JSONL，总计 `1,048,731` 字节（gateway `516,018` + app `532,713`），组合 SHA-256 `b157de7cf5d97966189d4bcbf13d6405933c841c348d92334a43b37b731b21b9`。
- **实测环境与口径**：`Windows 11` / `AMD64` / `Python 3.13.2`，测量模式 `staged_isolated_subprocess`，百分位口径 `nearest_rank`（排序第 29 / 30），内存口径 `windows_peak_working_set_mib`，**零删样本（保留全部 30 行含最慢样本）**。

| 指标 | 修前基线（`V21-04-01` 同机单次） | 历史参照（`v2-20261217`，不同版本/状态） | **V2.1 正式 30/30 实测** | V2.1 内控目标 | 结论 |
| --- | ---: | ---: | ---: | ---: | --- |
| 有效运行次数 | 1 / 1 | 30 / 30 | **30 / 30（0 失败）** | 30 / 30 | 达标 |
| 总耗时 P95（第 29/30） | 125,902.924 ms | 6,959.359 ms | **1,999.324 ms**（min `1,885.659` / med `1,933.893` / max `2,064.433`） | ≤ 2,000.0 ms | **达标** |
| 分段 P95（cold / parse / proj_rend / verify） | `— / — / — / 123,879.420 ms` | — | **`1.613 / 160.883 / 852.115 / 1,018.485 ms`** | — | verify 提速 >120× |
| 最大峰值工作集内存 | 126.852 MiB | 72.355 MiB | **106.711 MiB**（min `104.609` / P95 `106.570`） | ≤ 200.0 MiB | **达标** |
| `meets_formal_target` / `blocking_reasons` | `false` | `false` | **`true` / `[]`** | `true` / `[]` | `--check` 独立验过，缺 1 行/篡改 P95 必拒 |

### 4.3 开发、验证及未公开挑战模板族实测证据（`V21-06-01-I`）

- **实验配置**：`DEFAULT_BENCH_SEED = 20261216`，`manifest_fingerprint = 94a3b8351b10c5c8`，`frozen_accessed = false`，`official_frozen_evidence = false`，`scripts/run_v21_experiment.py --verify-report` 与纯 Python 逐例手算重算 100% 一致，8/8 门禁全过。

| 数据集（角色） | 总例数 | Group E 完成 / 查询 / 残留 / Span P&R | Group A / B / C 错配数（残留均 0） | Group D（Paired C vs D） |
| --- | ---: | --- | --- | --- |
| **dev**（`dev_regression`） | 60（40 支持 + 20 证据不足） | 支持 **40/40**、证据不足 **20/20 exit 3（0 误放）**、查询 **40/40**、残留 **0/40**、P=1.0 / R=1.0（TP=270） | A `30/40` · B `20/40` · C `0/40` | 40 候选：确定检出 `15`、复核 `5`、错误 `0`、漏放 `0`（`fault_residual` 5/5 exit 1） |
| **validation**（`public_validation_regression`） | 20（`val_tb_same_basename` 10 + `val_term_ansi` 10） | 完成 **20/20**（≥18）、查询 **20/20**（≥19）、各族 **10/10**（≥9）、残留 **0/20**、P=1.0 / R=1.0（TP=70） | A `10/20` · B `10/20` · C `10/20` | 20 候选：确定检出 `10`、复核 `0`、错误 `0`、漏放 `0`；**4 个修正残留样本 4/4 exit 1（0 exit 2 / 0 exit 0）** |
| **内部未公开挑战族**（`internal_challenge_unseen`，非正式冻结集，披露后仅作回归） | 8（`unseen_req_retry_mixed_status` 4 + `unseen_tb_chained_cn_path` 4，SHA-256 `222bb5d4...7f261`） | 完成 **8/8**、查询 **8/8**、各族 **4/4**、残留 **0/8**、P=1.0 / R=1.0（TP=43 / FP=0 / FN=0）、失败 `[]` | A `8/8` · B `5/8` · C `2/8` | 独立单列于 `challenge_families`，未混入 dev/validation 分母，零原值/路径泄漏 |

---

## 5. 已知缺口与明确未验证范围（严禁宣称通过）

1. **跨平台与多 Python 版本矩阵未验证**：全部测试仅在本机 Windows 11 (`AMD64`) + Python `3.13.2` 执行；`Ubuntu/Linux`、`macOS` 及 `Python 3.11` 均**未实测**。
2. **远端 CI 未触发**：GitHub Actions 远端工作流从未触发；`scripts/ci_local.py` 中的 `local_cell: "windows-latest:py3.13"` 仅为本机映射标识，不构成远端 CI 证据。
3. **正式冻结评测集（40 例）从未执行**：`--suite release` 严格保持锁定；`V21-02-05-I` 仅在临时模拟数据上验证隔离/锁定机制，`V21-06-01-I` 的 2 个新模板族属内部挑战样本（披露后仅作回归），二者均**不可替代正式冻结评测**。
4. **第三方脱敏工具未实跑**：本机未安装 Microsoft Presidio 等第三方包，且严格禁止自动下载安装；`V21-05-02-I` 已验证离线协议、显式导入、双摘要与四类对抗情形，但 `real_tool_results.status` 诚实保持 `untested`。
5. **暂缓/取消卡片与本人专属发布事项**：`V21-05-03-I`（新手 90 秒上手与 14 天复用）、`V21-05-04-I`（维护者接入）、`V21-06-02-I`（从实际构建候选重放全链路与真窗口）、`V21-06-03-I`（三分钟离线答辩脚本）、`V21-06-04-I`（综合发布门禁汇总）已暂缓，`V21-05-05-I` 已取消；Git 提交/推送、正式版本号确定、签名发布、外部用户试用与竞赛申报均属老板决策与操作项，AI 全程未执行。

---

## 6. 当前工作区未提交改动完整清单与终态 SHA-256（保留原状，未 commit/push）

> 共计 **34 个已修改跟踪文件** + **36 个未跟踪新增文件**（另含本收尾报告共 37 个未跟踪文件），全部保留在 `<repo-root>` 本地 `main` 工作区。

### 6.1 已修改跟踪文件（34 个）

| 状态 | 相对路径 | 终态 SHA-256 |
| --- | --- | --- |
| `M` | `.gitignore` | `23ab08ae2f5c0b5e4faae031762b9c4aa08f3c6665e274f6b715981ff1e8d148` |
| `M` | `AGENTS.md` | `c91c24f5a4e2a4b5f9300344310661de037aa38f424301ab5861e9ab3a3a6ab6` |
| `M` | `src/traceveil/cli.py` | `0214d4107a7650d5d4c4de164d55ee5829cb84b96c62b579f69b9f512c6bcb65` |
| `M` | `src/traceveil/v2/__init__.py` | `cd0ee6d92cc82b1268bf62b4f21401812d1012935eeacdc416fac58dbd6f590c` |
| `M` | `src/traceveil/v2/adapter_jsonl.py` | `e10e1b16d3407ee7675f866ccd905564105c9f21c9ae2b60ed6fa7ad2d95a21f` |
| `M` | `src/traceveil/v2/adapter_terminal.py` | `a464caab351148b4ec85e75aafe490f8137265553b458fe9f0a7dc4b415c112e` |
| `M` | `src/traceveil/v2/adapter_traceback.py` | `06d379ee024b08a6c583014c4406e76f06c71c49e784beecbe0a969247386e25` |
| `M` | `src/traceveil/v2/bench_eval_e.py` | `c21bdbe63100c6e10b58d54c592b578d12186526a2f6b7301c23f4223c1aeb6d` |
| `M` | `src/traceveil/v2/bench_families_core.py` | `c9e35cc2e426ace8f3cf78157f73d52c41e927f15bcada8c982fe1e17e2af6b1` |
| `M` | `src/traceveil/v2/bench_families_extra.py` | `3199df423bd4476f8cba52859d8241e87e2483be4ae4edfc2fb4ff88cd13ea02` |
| `M` | `src/traceveil/v2/bench_pair_cd.py` | `2ca55681ac60220f0630e885f9ce0e2e03561cb1838342c697151dbafe64a7b6` |
| `M` | `src/traceveil/v2/bench_runner.py` | `759eb3db82547855709bf05a6e7fd4b2684b674adbdad0f3f83eb99b725ca4c2` |
| `M` | `src/traceveil/v2/bench_secrets.py` | `f9ff88b838489126b332b602164d19796de477a624ef320b3ca4d113b5d26976` |
| `M` | `src/traceveil/v2/candidate_parser.py` | `a7989dfacb41118962efc066104ede1c72d0bce2f47a14c8599fd25b01141c78` |
| `M` | `src/traceveil/v2/contracts.py` | `f777bcbe4720dad03576958124f2ebfed6efbb9fbb9c1e46de19ee2c7948b568` |
| `M` | `src/traceveil/v2/desktop_app.py` | `092c666d3b761213d8b77d26a67cff3842fb01b863ebcba931155952dbc9250a` |
| `M` | `src/traceveil/v2/desktop_bundle.py` | `a8b4c98a562ce39d9b9cc8d90670a1bc210cba75cb1ea1a69b68326e18d915dc` |
| `M` | `src/traceveil/v2/detect_entities.py` | `9f8941dae08097f95f136e9fe5402b8dc2567d0251300c7ebfbae33b6f9abce4` |
| `M` | `src/traceveil/v2/detect_secrets.py` | `cfdb342733336c88b5f2d9a4c5e3af019f67a9ea7a6f4c998e27a09d543024a4` |
| `M` | `src/traceveil/v2/package_audit.py` | `9b8899a96859240b69a2a8a09e6fe88df7fb7b6cf87a3f9297a6ce8c802408f7` |
| `M` | `src/traceveil/v2/perf_bench.py` | `b298453a6f0d6974f43f0b343019538e6a6c4010ec01b72c030c825c342d6f60` |
| `M` | `src/traceveil/v2/policy.py` | `9c44650503b6cb48fe804765926d6bda33b9adfb0786e9ec20c2f58c565594fd` |
| `M` | `src/traceveil/v2/project.py` | `c911275b52b7fd5c658d966e4d02598f156e0a473e686d8cc7f17c44d225b179` |
| `M` | `src/traceveil/v2/release_bench.py` | `fe68fd90cab4cd99021706c8ca51f20015f5f57e4a746835b4c3087ad646e4df` |
| `M` | `src/traceveil/v2/release_gate.py` | `fc55d7f0901b0b23380aee16f1124def9a2734986b40310665ffedd09fa0b59d` |
| `M` | `src/traceveil/v2/render.py` | `bb7ae7cc70065c00f28e5b6f1dd5662b8d78683e9624d5367883c7c5cf2062dd` |
| `M` | `src/traceveil/v2/reporting.py` | `a77d59b095802ef55ff31908f1f6c5175cea5ebe0f70cf2c2dcfc3b8f5840c9f` |
| `M` | `src/traceveil/v2/service.py` | `d64ee755cd7d46e5f2e92f0cf22236d2f2b3fb8110dfe93dac54721df3774ae3` |
| `M` | `src/traceveil/v2/third_party_adapter.py` | `0af48b430f84c5c5cf9463953ad9378fb3116134da787bcf01a0d1ec40d2b2b6` |
| `M` | `src/traceveil/v2/verify_privacy.py` | `fa993363056ab29e1736e8c5c4814b058e9b59a9fd0aef6191867219d47416b5` |
| `M` | `src/traceveil/v2/verify_request.py` | `b28e71e96e0ff9f1b6528100b857e4081afd0fafa75c10e592303cbfd668f8fc` |
| `M` | `src/traceveil/v2/verify_traceback.py` | `ca23bdd074a82bd73057996e70bfc0db093f13e16c76700dbf95a366110340f0` |
| `M` | `tests/test_v2_06_02_families_extra.py` | `162ef3f5a6247aa7762beaf9659df8a6ab86906903d842181c7b57d1a76235ee` |
| `M` | `tests/test_v2_08_01_release_bench.py` | `f8b52927e0f55a26850d428ece1cdd5032385fda6f379f5d8916f49a47eb5bee` |

### 6.2 未跟踪新增文件（36 个既有新增 + 本收尾报告）

| 状态 | 相对路径 | 终态 SHA-256 |
| --- | --- | --- |
| `??` | `docs/TraceVeil-v2.1-plan.zh-CN.md` | `74c79a39302d5edcd85dce9361e4571d54f649a55e22018cc5cf7950e310f100` |
| `??` | `docs/v2.1/dual.zh-CN.md` | `02e3ee3f5411c39b5cd4295ee40aee379f0cee92216c1f84fdc06ec9df3bb4c8` |
| `??` | `docs/v2.1/mobile-control-assessment.zh-CN.md` | `545814ec8af22efd6372a6a4c05aa8f74c96147eb63907b49d1b14a01cd514d0` |
| `??` | `docs/v2.1/session-wrapup-20261218.zh-CN.md` | `faadad1f5bab3dbaaf53ce7381df8d0288557f23fbe7ac0ba4b3e4cce950a274` |
| `??` | `docs/v2.1/session-wrapup-20261220.zh-CN.md` | 本文件（收尾新增） |
| `??` | `docs/v2.1/tasks.zh-CN.md` | `fa7373461484fc23eb61fb1de4d77214d2f4c98b1f99496f55a59c319db2ab25` |
| `??` | `scripts/build_v21_candidate.py` | `948e63e9c25746823cb44c9b508f861b8c02ff246d5a7bf1225aa6db52e1ec55` |
| `??` | `scripts/check_v21_perf.py` | `0a8e96555113ce9703065a08fb1748819c9d46890c044eabecc24ccebfb7c8b8` |
| `??` | `scripts/compare_third_party.py` | `c5593f058c382f01e4a525b84c560dc41b23a9b934c057ef21e0975b26175d4f` |
| `??` | `scripts/run_v21_experiment.py` | `229d822d55ebb6a48375060483b9c92194606ea6811c42b981cef55d9a783edc` |
| `??` | `scripts/test_v21_tasks.py` | `5e6d11c71cfd0e2d1c08cc74775fe7bd142458c8d74a20876538c01d990015e3` |
| `??` | `scripts/v21_tasks.py` | `e88bf5c9503c53006dc21534b0cb654bd2bfed079a7a006ac2e38111040d58a7` |
| `??` | `tests/test_v21_01_01_desktop.py` | `a8479fe2211ebf807906d3fda9a03ef2d5aa940183554dbb59c54c50a1b3aac2` |
| `??` | `tests/test_v21_01_02_terminal.py` | `73a917ce977fc714a6ebcd738b94c15e956a8c3cfb06fab88adcaaac05acfb5a` |
| `??` | `tests/test_v21_01_03_traceback.py` | `3c2b3467793d221c40738ea41c3102746cb0ac023233b957c9ec165e5471f678` |
| `??` | `tests/test_v21_01_04_privacy.py` | `028824d55ff03cd3c87d084ac2751edf9c613974c00d265d21dc35910cba6a8b` |
| `??` | `tests/test_v21_01_05_release_gate.py` | `870915551e395954003b733999fe2b9319a83b0184fadc79901027d6e4d949c1` |
| `??` | `tests/test_v21_01_06_desktop_input.py` | `250f3e31e63ecf47519c1d1cc5b90dd4076c800a351227d706ef959fa2d091c8` |
| `??` | `tests/test_v21_01_07_desktop_export_review.py` | `d89a69d9adc007fe8a3022d0ba7fa139993e555cb047a62593b3cee0e895758b` |
| `??` | `tests/test_v21_02_01_eval_e_grader.py` | `a0445eb8ebfb29b0cbf39a5977da7868e3cb1e704852e1f5fede91aec078a4c3` |
| `??` | `tests/test_v21_02_02_windows_residual.py` | `c27fdaee08ea55a96d9eb2ae21c06893e8fe477198d867f605ad104dbddef87b` |
| `??` | `tests/test_v21_02_03_terminal_ansi.py` | `1ac0538acda523bc7f61e599dd249a7c4b02e35749111a3e31f795ab22b22c8e` |
| `??` | `tests/test_v21_02_04_basename_secrets.py` | `c07d59f2fe128e10beaf670a470ad52a20021b8fe31447e018142402b0294f9c` |
| `??` | `tests/test_v21_02_05_release_isolation.py` | `00ec15864ceb8c28c0f0b5fa9238150b6330c50ca0353dba14a98f2337509d52` |
| `??` | `tests/test_v21_03_01_query_protocol.py` | `77a17761f9dc2391b063e95fa11170f809076b29c05a375910ab2eb4ff9e9a0c` |
| `??` | `tests/test_v21_03_02_http_status.py` | `49f255a16529e805253abde95a1314d7f85a70aba5dae98d9094833a54e537c9` |
| `??` | `tests/test_v21_03_03_missing_module.py` | `17ba0be17003f9d027e8ee6200b14b7b94395c7a3f7d691a9f0c1194d6678e19` |
| `??` | `tests/test_v21_03_04_desktop_clues.py` | `2cf986458d4c62da001e1c7879df56b1d48207e5b5e2424fb54b224d664a9964` |
| `??` | `tests/test_v21_03_05_external_audit.py` | `ff103ce495db7818fbd838e2716fe049099c3d71bea1b4ace5285e377f835b49` |
| `??` | `tests/test_v21_04_01_perf_lock.py` | `1b273e4d6f71012d718b0ad33f17ff30aa0fc166e81a216061148f2e496ae616` |
| `??` | `tests/test_v21_04_02_gen_scan_perf.py` | `2583aa6503bcdb59652c1fb9c8e4e77902fd1a2960161b3d18ab8f41fe0a9d3d` |
| `??` | `tests/test_v21_04_03_verify_perf.py` | `3dd1f54fbcc15f37cf0b6e07b9324c29fbfd20ae532f688eef723fe69bfa039d` |
| `??` | `tests/test_v21_04_04_perf_verdict.py` | `2956a51886a856acadfa299363be8a4f9f3587371b9b878fa1c45bd94ea3634b` |
| `??` | `tests/test_v21_05_01_package_guard.py` | `eea1931602f60fc3a6a9c21d2038748d603507d4ed0f7931a760f50c586cbdfa` |
| `??` | `tests/test_v21_05_02_third_party_compare.py` | `e6eb708be2dea194ce3439e02ca13b09dbbafb22593986a3ca56ba35bc74b990` |
| `??` | `tests/test_v21_06_01_dev_val_experiment.py` | `f442b59db0e0b85f30bb09f170ad4d2136398cb19508a45d2b876ce6aec69739` |
| `??` | `uv.lock` | `fd478ebb97d55081eaf241a3dfb30ecf558884dca64a76c6b4b4146dbdc46ce6` |

*(注：另有 `.gitignore` 忽略项 `CLAUDE.md` 占位与 `docs/v2.1/launcher.zh-CN.md` 随本地工作区保留，不纳入 Git 跟踪。)*

---

## 7. 复现命令速查

```powershell
$env:PYTHONPATH = '<repo-root>\src;<repo-root>\tests'
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONUTF8 = '1'
Set-Location '<repo-root>'

# 1. 全量单元测试（预期 676 OK）
py -3.13 -m unittest discover -s tests -q

# 2. 本地离线 CI（预期 5/5 passed）
py -3.13 scripts/ci_local.py

# 3. V2.1 任务结构检查（预期 7/7 OK）
py -3.13 scripts/test_v21_tasks.py -q

# 4. V2.1 开发/验证实验与独立重算验证（不触碰正式冻结集）
py -3.13 scripts/run_v21_experiment.py --preregister --out "$env:TEMP\tv_prereg.json"
py -3.13 scripts/run_v21_experiment.py --run --out "$env:TEMP\tv_exp.json"
py -3.13 scripts/run_v21_experiment.py --verify-report "$env:TEMP\tv_exp.json" --preregistration "$env:TEMP\tv_prereg.json"

# 5. 离线候选包构建、无源码校验与旧包只读清单拒收
py -3.13 scripts/build_v21_candidate.py --build --out-dir "$env:TEMP\tv_pkg" --no-smoke
py -3.13 scripts/build_v21_candidate.py --verify --wheel "$env:TEMP\tv_pkg\traceveil-0.1.0-py3-none-any.whl" --manifest "$env:TEMP\tv_pkg\candidate_manifest.json" --install-smoke
py -3.13 scripts/build_v21_candidate.py --inspect-inventory --wheel artifacts/releases/traceveil-0.1.0/traceveil-0.1.0-py3-none-any.whl

# 6. 离线第三方工具对照演示（不安装下载）
py -3.13 scripts/compare_third_party.py --probe-tool microsoft_presidio
py -3.13 scripts/compare_third_party.py --demo-comparison

# 7. 性能 30/30 协议复跑（请确保无并发重负载）
py -3.13 scripts/check_v21_perf.py --run-formal --out "$env:TEMP\tv_perf30.json"
py -3.13 scripts/check_v21_perf.py --check "$env:TEMP\tv_perf30.json"
```
