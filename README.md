# TraceVeil

[![CI](https://github.com/real-Elysia886/TraceVeil/actions/workflows/ci.yml/badge.svg)](https://github.com/real-Elysia886/TraceVeil/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](pyproject.toml)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**在本地脱敏故障日志，并独立核验最终分享文本是否保留了正确的排障线索。**

TraceVeil 面向需要把报错、请求日志或 Python 堆栈发到 Issue、工单、外部分析工具或 AI 对话中的开发者与维护者。它识别凭据、路径和身份实体，生成可分享的 Markdown / JSONL，再从原始输入与最终字节重新核验隐私残留、请求关联和异常链。处理过程在本机完成，无遥测、无运行时网络请求，不自动读取剪贴板。

V2 是当前功能阶段的名称；包版本仍为 **`0.1.0`**。项目使用 Python 3.11+ 标准库，`dependencies = []`。安装和构建工具需要单独准备，桌面界面需要 Tkinter。

[English quickstart](docs/v2/quickstart.en.md) · [中文快速开始](docs/v2/getting-started.zh-CN.md) · [90 秒演示](docs/v2/90s-walkthrough.zh-CN.md) · [V2 开发计划与当前状态](docs/TraceVeil-v2-plan.zh-CN.md)

## 为什么需要它

把所有请求 ID 都换成 `[REDACTED]` 会把不同请求合并；逐文件独立改名会切断跨文件关联。更隐蔽的错误是：脱敏前后都找到一条 504 相关记录，但脱敏后指向了另一个请求和错误的代码行。

TraceVeil 的离线 504 演示比较四种结果：统一打码命中两条、逐文件改名没有命中、交换别名命中错误的 `A2 / 88`，一致改名才命中正确的 `A1 / TimeoutError / 42`。核验关注具体关联和诊断字段。

## 当前能力

- 摄入明确选取的请求 JSONL、Python Traceback 和终端文本；支持文件、标准输入和桌面粘贴。
- 检测高危凭据与实体，执行删除、掩码和 HMAC 别名策略；高危凭据不能通过 `KEEP` 策略放行。
- `prepare` 生成候选后，独立解析候选最终字节，分别报告 **privacy / utility / coverage**。
- 只有核验通过的不可变快照可复制或另存；输入或策略修订后，旧快照失效。
- `audit` 可独立审计候选；无法充分判断的第三方文本返回人工复核状态。
- 保留旧版 `verify` / `transform` 与 Sysmon、Suricata 合成示例；支持合成基准、隔离 wheel 核查和 Windows 桌面构建。

当前代码属于 V2 功能阶段，Python 包版本仍为 `0.1.0`。V22-01 至 V22-04 已集成并完成项目终验；正式发布证据仍未满足，当前候选不应称为正式安全发布。

## 从源码开始

先安装 Python 3.11 或更高版本。以下命令从**仓库根目录**执行。源码演示不需要 `pip install` 或第三方包。

```bash
git clone https://github.com/real-Elysia886/TraceVeil.git
cd TraceVeil
```

Windows PowerShell：

```powershell
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONPATH = Join-Path $PWD 'src'
python -m traceveil --version
python -m traceveil demo
```

Linux / macOS：

```bash
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD/src"
python3 -m traceveil --version
python3 -m traceveil demo
```

下文使用 `python`；若系统仅提供 `python3`，请替换命令名。`demo` 预期退出码为 `0`；加 `--json` 可输出机器可读摘要。

也可以在虚拟环境中安装本地源码，获得 `traceveil` 命令：

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux / macOS: source .venv/bin/activate
python -m pip install .
traceveil demo
```

`pip install .` 的构建环境需要 `setuptools>=77.0.3`，默认构建隔离可能下载它。完全离线安装请提前准备构建工具和 wheel，参见[本地安装候选说明](docs/v2/local-install-candidate.zh-CN.md)。示例中的源码相对路径需要保留 checkout 并在根目录执行。

## 生成并核验一个分享文件

以下完整示例使用仓库内的**合成数据**，不会读取真实日志或凭据。每条命令都可直接粘贴到 PowerShell 或 POSIX shell：

```bash
python -m traceveil scan src/traceveil/v2/data/case504/gateway.jsonl --kind request-jsonl
python -m traceveil prepare --source src/traceveil/v2/data/case504/gateway.jsonl --source src/traceveil/v2/data/case504/app.jsonl --kind request-jsonl --format markdown --out share.md
python -m traceveil audit --source src/traceveil/v2/data/case504/gateway.jsonl --source src/traceveil/v2/data/case504/app.jsonl --kind request-jsonl --candidate share.md --profile request
```

上面的 `scan` 示例检测到原文风险，预期退出码为 `1`；这表示检测生效。`prepare` 和 `audit` 预期退出码均为 `0`。**分享内容写入 `share.md`，标准输出是诊断报告**；未指定 `--out` 时只输出报告。`--out` 仅在通过核验后独占创建新文件，拒绝覆盖已有文件；再次运行请更换输出名。

核验修改后的候选时，保留原始 `--source`，把 `--candidate` 指向修改后的文件。报告将分别说明隐私、线索与覆盖情况，具体字段见[报告契约](docs/v2/report-contract-v1.zh-CN.md)。原始输入请保留在本机。

Python 堆栈示例（将 `traceback.txt` 替换为你明确选择的本地文件）：

```bash
python -m traceveil prepare --source traceback.txt --kind python-traceback --format markdown --out traceback-share.md
python -m traceveil audit --source traceback.txt --kind python-traceback --candidate traceback-share.md --profile traceback
```

## CLI 与退出码

| 命令 | 用途 |
| --- | --- |
| `demo [--json]` | 离线 504 关联错配演示 |
| `scan [SOURCE] --kind KIND` | 扫描单个源；省略路径或用 `-` 从标准输入读取 |
| `prepare --source PATH --kind KIND --format markdown|jsonl [--out NEW_FILE]` | 生成并核验候选；可选保存已核验字节 |
| `audit --source PATH --kind KIND --candidate PATH [--profile PROFILE]` | 独立核验最终候选 |
| `bench --suite dev` | 运行公开合成开发集 |
| `verify BEFORE AFTER --schema SCHEMA` | 旧版 JSONL 字段契约与关联核验 |
| `transform INPUT --schema SCHEMA --output NEW_FILE` | 旧版参考实体改名 |

`--source` 可重复指定，`--kind` 可统一使用一个类型，或逐源指定。支持类型为 `request-jsonl`、`python-traceback`、`terminal-text`；审计 profile 包括 `request`、`traceback`、`terminal`、`mixed`、`demo_504`。运行 `python -m traceveil COMMAND --help` 查看完整参数。

| 退出码 | `scan` / `prepare` / `audit` 的含义 |
| --- | --- |
| `0` | 本次声明的检查通过；`scan` 通过不等于最终分享候选已完成独立审计 |
| `1` | 检查确认失败，例如隐私残留或排障线索不一致 |
| `2` | 参数、输入格式、资源上限、I/O 或内部处理错误 |
| `3` | 证据不足、类型未知或覆盖不完整，需要人工复核 |

CI 或自动分享流程只应接受 `0`。旧版 `verify` 使用 `0`（PASS）、`1`（FAIL）、`2`（错误）；`transform` 成功写入时返回 `0`，参数、输入或 I/O 错误按 CLI 错误路径返回 `2`。`bench` 命令成功执行的退出码不代表每个实验组都合格，应读取其结果指标。

`bench --suite dev` 运行公开合成开发集。`--suite release` 需要显式批准的 release manifest 和历史目录，并受正式评测门禁约束。当前 `--help` 将 `--history-dir` 标为可选，但 release 实现会拒绝缺少该目录的调用。`bench` 进程退出码 `0` 表示运行器完成，不代表每个实验组通过，必须读取输出的分组状态和指标。

分享格式包括 `traceveil-share-v1` 与 `traceveil-share-v2`。报告生产者根据是否包含 query summary 输出 `traceveil-v2-report-v1` 或 `traceveil-v2-report-v2`。审计报告分区状态包括 `pass`、`fail`、`review`、`na`、`error`，总退出码按错误、失败、待复核、通过的顺序计算。

## 仓库结构与 V2 模块

```text
.github/workflows/   GitHub Actions 工作流
docs/v2/             V2 用户指南与集成说明
docs/v2.1/           V2.1 阶段资料与历史验证记录
docs/v2.2/           V2.2 计划、规则、测试与交接文档
examples/            合成输入与集成示例
schemas/             旧版 JSONL 契约 schema
scripts/             本地验证、构建和实验工具
src/traceveil/       CLI 与 Python 包源码
tests/               unittest 回归与契约测试
```

V2 主数据流为 `ingest` → `adapter_*` → `project` / `policy` → `render` → 独立 `candidate_parser` → `verify_*` → `reporting`。`prepare` 只在最终候选字节通过审计后创建不可变快照；`audit` 从显式来源与候选字节重新判断。`scan_service` 提供只读扫描路径。

### `src/traceveil/v2` 模块职责

| 模块 | 职责 |
| --- | --- |
| `__init__.py`, `contracts.py` | 导出 V2 契约；定义数据类型、限制、状态码、格式和 JSON 编解码规则。 |
| `ingest.py` | 显式读取文件、标准输入或粘贴文本，并执行输入边界检查。 |
| `adapter_jsonl.py` | 将请求日志 JSONL 解析成带来源位置的结构化记录。 |
| `adapter_traceback.py` | 逐行解析 Python traceback，不执行代码或访问引用文件。 |
| `adapter_terminal.py` | 解析受限终端诊断语法并标记未覆盖文本。 |
| `detect_secrets.py` | 检测高风险凭据、密钥块与认证字段。 |
| `detect_entities.py` | 检测路径、主机、邮箱、IP 与显式身份字段。 |
| `policy.py`, `aliasing.py` | 决定重叠 finding 的处理动作；生成单次分享范围内的类型化别名。 |
| `project.py` | 把适配器、检测结果和策略组装成字段白名单投影。 |
| `render.py` | 将允许的投影序列化为 Markdown 或 JSONL 分享候选。 |
| `candidate_parser.py` | 独立解析最终候选字节并核对来源对齐。 |
| `verify_privacy.py` | 从原始来源独立检查最终候选中的隐私残留。 |
| `verify_request.py` | 核对跨来源请求关联及诊断查询结果。 |
| `verify_traceback.py` | 核对 traceback 帧顺序、重复次数、路径身份和异常链。 |
| `scan_service.py` | 组合现有适配器与检测器执行只读扫描。 |
| `service.py` | 编排 `prepare` / `audit`，管理已验证快照和修订失效。 |
| `reporting.py`, `report_contract.py` | 汇总隐私、线索与覆盖结果；提供轻量报告结构校验。 |
| `safe_io.py` | 对已验证字节执行独占新建写入。 |
| `case504_query.py`, `demo_sample.py`, `demo.py` | 建立合成 504 查询对照、生成固定演示候选并核对离线演示结果。 |
| `desktop_proto.py`, `desktop_app.py`, `desktop_bundle.py` | 提供可测试桌面原型、Tk 应用控制器和 Windows 构建/冒烟工具。 |
| `bench_spec.py` | 定义合成基准真值清单、分组与隔离规则。 |
| `bench_families_core.py`, `bench_families_extra.py` | 生成请求、traceback、终端与证据不足合成样例。 |
| `bench_secrets.py` | 生成扩展的合成凭据回归样例。 |
| `bench_baselines.py`, `bench_pair_cd.py` | 计算独立基线及候选成对对照。 |
| `bench_eval_e.py`, `bench_runner.py` | 评估 Group E 并汇总 A–E 基准结果。 |
| `third_party_adapter.py` | 对第三方候选执行离线适配和独立评分。 |
| `perf_bench.py` | 测量代表性合成工作负载与性能分段。 |
| `provenance_sig.py` | 验证带领域分离的 Ed25519 发布证据签名；当前有未解决的 identity-point 信任锚风险。 |
| `release_bench.py`, `release_gate.py` | 执行受授权清单约束的正式基准，并汇总发布证据门禁。 |
| `package_audit.py`, `wheel_check.py` | 在隔离临时环境构建、检查、重建并安装 wheel。 |
| `manifest.py`, `coldstart.py` | 定义公开文件白名单并在干净临时副本中复现启动链。 |
| `offline_audit.py`, `final_acceptance.py` | 执行离线集成审计与干净副本验收流程。 |
| `adoption_kit.py`, `contest_checklist.py` | 聚合匿名化采用观察并检查本地申报门槛。 |
| `contribution_ledger.py`, `repro_catalog.py` | 汇总匿名贡献记录、复现条目和本地材料草案。 |
| `defense_rehearsal.py`, `preflight_check.py` | 执行离线演示排练与只读提交前检查。 |

## 桌面原型

在已设置 `PYTHONPATH` 或安装包的环境中运行：

```bash
python -m traceveil.v2.desktop_bundle
```

需要 Tkinter 和图形会话；Linux 发行版可能需要另行安装 Tk。界面支持选取或粘贴输入、离线加载演示、预览、复制与另存，修订后需要重新核验。CLI 在无头环境中不导入 Tkinter。

Windows 独立桌面构建与真实窗口冒烟：

```powershell
python scripts/build_windows_desktop.py --check
python scripts/build_windows_desktop.py --smoke
```

独立 EXE 构建需要额外准备 PyInstaller；构建工具缺失时支持隔离 wheel / venv 启动器路径。产物须写入仓库外目录；当前没有已签名的正式安装包。参见[Windows 桌面打包说明](docs/v2/windows-desktop-packaging.zh-CN.md)。

## 兼容旧版安全日志核验

```bash
python -m traceveil verify examples/sysmon.before.jsonl examples/sysmon.valid.jsonl --schema schemas/sysmon.json
python -m traceveil verify examples/sysmon.before.jsonl examples/sysmon.split.jsonl --schema schemas/sysmon.json
python -m traceveil verify examples/suricata.before.jsonl examples/suricata.valid.jsonl --schema schemas/suricata.json
```

预期退出码分别为 `0`、`1`、`0`。`verify` 检查按顺序对齐的 JSONL、同一 namespace 中的一对一改名、声明的保留字段与关系，以及 `scan_text_fields` 中的原始实体字面残留。字段契约示例见 [Sysmon schema](schemas/sysmon.json) 与 [Suricata schema](schemas/suricata.json)。

`transform` 是参考实体改名器，**不会清理自由文本字段**；需要在转换后另跑 `verify`。旧版审计格式为 `traceveil-audit-v1`。

## 验证与 GitHub Actions

在上述源码环境中运行：

```bash
python scripts/v2_tasks.py check
python scripts/ci_local.py
python -m unittest discover -s tests -q
python scripts/test_v21_tasks.py -q
python -m traceveil.v2.coldstart .
python -m traceveil.v2.final_acceptance
python -m traceveil bench --suite dev
```

全量回归包含隔离打包与安装检查，需要预先准备构建工具：

```bash
python -m pip install "setuptools>=77.0.3" wheel build
```

[GitHub Actions](https://github.com/real-Elysia886/TraceVeil/actions/workflows/ci.yml) 在 push、pull request 和手动触发时执行 **Ubuntu / Windows × Python 3.11 / 3.13** 四组任务，运行全量测试、任务图检查和本地等价合成冒烟，归档每组摘要。工作流使用只读仓库权限。依赖准备需要网络，项目测试和演示处理合成数据。

2026-12-22 记录的 Windows 11 / Python 3.13.2 V2.2 集成结果为 726/726 测试通过、`ci_local` 5/5、V2.1 任务检查 7/7。该记录是本机结果；远端矩阵的实际结果以 Actions 运行记录为准。CI 的 Windows 测试不等同于用户桌面环境中的签名安装包验证。

## 当前边界

- 所有现有基准均为合成实验室数据，尚无真实第三方用户采纳或真实外部脱敏工具实跑背书。
- V2 最多 5 个输入源，合计 2 MiB，每行 1 MiB，候选最多 8 MiB。旧版 `verify` 限制独立，见源码中的 CLI 常量。
- 请求 JSONL 默认识别 `request_id` / `req`、`status`、`event`、`line`；任意 JSONL 或终端文本不保证具备同等排障语义覆盖。
- `PASS` 仅覆盖已实现检测与明确输入的证据，不能证明通用匿名性、抗重识别、任意编码敏感信息清除或故障语义完全等价。
- 已复现的边界：短请求 ID 在自由文本问题描述中可能漏检；折叠 traceback 超过 500 帧会进入人工复核且不生成快照。请人工检查这两类输入；详见[只读审查记录](docs/v2/github-review-2026-12-16.zh-CN.md)。
- 锁定合成样例的 Windows 11 / Python 3.13.2 隔离子进程实测 P95 为 7,651.263 ms，高于 2,000 ms 预算；这是该环境和样例的记录，不是所有机器的性能承诺。
- V22-04 集成终验已通过，但正式发布证据仍 blocked：缺少负责人批准的真实 Ed25519 公钥，且 R2-02 性能 P95 超预算；V22-05 与 V22-06 尚未启动。`--suite release` 保持锁定，需要负责人批准的 manifest；开发集不能代替正式冻结评测。
- 2026-12-22 只读安全复核确认，Ed25519 验签对 identity-point 可信公钥存在未解决的伪造签名风险；完成独立修复和负向测试前，不应依赖 V2.2 provenance signature 作为安全保证。复核还发现 Group E 证据与候选最终字节绑定不足、报告 v1/v2 校验器不一致，这些问题没有在本次上传改动中修复。
- macOS 与非 Windows 桌面仍需独立实测。远端 GitHub Actions 只有推送后才能观察结果。

## 集成与贡献

[维护者集成示例](examples/maintainer_integration/README.md) · [下游 CI 示例](examples/downstream_ci/downstream-ci-snippet.yml) · [10 分钟实验](docs/v2/classroom-10min-lab.zh-CN.md)

欢迎提供合成正反例、适配器改进、跨平台复现与性能优化。请保留零第三方运行时依赖边界，并为行为变化提供相关测试。提交 Issue 时使用[反馈模板](docs/v2/feedback-template.zh-CN.md)，避免附带生产日志、真实凭据或个人路径。

## License

[MIT](LICENSE)
