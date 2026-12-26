# TraceVeil

[![CI](https://github.com/real-Elysia886/TraceVeil/actions/workflows/ci.yml/badge.svg)](https://github.com/real-Elysia886/TraceVeil/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](pyproject.toml)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**发给 AI 或维护者之前，核对脱敏日志还能否定位同一处故障。收到回复后，逐项核对引用和诊断字段。**

TraceVeil 面向需要把报错、请求日志或 Python 堆栈发到 Issue、工单、外部分析工具或 AI 对话中的开发者与维护者。它识别凭据、路径和身份实体，生成可分享的 Markdown / JSONL，再从原始输入与最终字节重新核验隐私残留、请求关联和异常链。处理过程在本机完成，无遥测、无运行时网络请求，不自动读取剪贴板。

V2 是当前功能阶段的名称；包版本仍为 **`0.1.0`**。项目使用 Python 3.11+ 标准库，`dependencies = []`。安装和构建工具需要单独准备，桌面界面需要 Tkinter。

[English quickstart](docs/v2/quickstart.en.md) · [中文快速开始](docs/v2/getting-started.zh-CN.md) · [当前路线图](ROADMAP.md) · [八组可复现实验](docs/v2/handoff-bench.zh-CN.md) · [2.3 开发交接与验收](https://github.com/real-Elysia886/TraceVeil/blob/feature/v2.3-minimum-disclosure/docs/v2/development-handoff-2026-12-25.zh-CN.md)

日志字段分散在嵌套对象里，或者不同服务复用了相同的请求 ID 时，可以用 [`--layout` 选择字段和来源组](docs/v2/http-layout.zh-CN.md)。四文件示例同时覆盖重试、点分键和跨服务错联。

**先判断日志能否回答问题。** 两份日志里的请求 ID 都是 `[REDACTED]`，不能据此判定同一请求。即使只读扫描没有发现隐私残留，关联核验也会提示补齐原文。查看[71 个固定用例和复跑方法](docs/v2/evidence-bench.zh-CN.md)。

复验旧文件时，如果原文缺了请求 ID，程序会标明应补齐的位置。若另有可确认的行号冲突，两项会一起报告。查看[92 项旧文件复验](docs/v2/recheck-bench.zh-CN.md)和[三分钟演示与自动演练](docs/v2/defense-3min-script.zh-CN.md)。

**一条日志缺了 ID，另一条引用却跨了服务。** 复验会同时标出可确认的冲突和待补的原文。用[一分钟示例和 56 项前后对照](docs/v2/roundtrip-bench.zh-CN.md)查看何时拦截、何时转人工。

## 一分钟试用

已有 Windows 试用包可按[随包说明](docs/v2/trial.zh-CN.md)直接打开桌面程序。命令行用户可从空目录开始[核对一份回复](docs/v2/90s-walkthrough.zh-CN.md)，先拦截错行，再确认更正。

想先看“同样命中 1 条，为什么第 42 行变成了第 88 行”，可在源码仓库根目录运行下列命令，双击生成的 `traceveil-lab.html`。它只包含预先核验的合成示例和公开实验数据，可离线切换状态码、下载摘要、重放反例和核对四种模拟回复。详见[现场演示](docs/v2/handoff.zh-CN.md)。

```powershell
$env:PYTHONPATH = Join-Path $PWD 'src'
python -m tools.handoff_lab --out traceveil-lab.html
```

安装后，或在仓库根目录设置下文的 `PYTHONPATH` 后，运行以下命令。无需联网、模型、密钥或真实日志。输出路径必须是新文件。

```bash
python -m traceveil brief --demo --out sample-504.md
python -m traceveil audit --brief --demo --candidate sample-504.md
```

打开 `sample-504.md`，里面只有固定问题、位置说明和下表。终端上的 JSON 是本地核验结果。手工把文件中的代码行改成 88，保留 UTF-8 和 LF 换行，再跑第二条命令，核验应以退出码 1 拦截。

| 请求记录 | 应用记录 | 事件 | 代码行 |
| --- | --- | --- | ---: |
| S1#1 | S2#1 | `TimeoutError` | 42 |

`S1#1` 指第一份原始输入的第一行。原文、请求 ID、凭据、应用路径和日志消息均不写进摘要。分享前请确认事件名、行号和关联位置适合公开。工具不会自动发送内容。

| 需要解决的问题 | 生成 | 用相同原文和条件复验 |
| --- | --- | --- |
| 仅需给出 HTTP 关联答案或已批准的 Python 缺包名 | `brief` | `audit --brief` |
| 接收者要自行重做 HTTP 关联查询 | `disclose` | `audit --disclosure` |
| 逐条核对完整脱敏记录、堆栈或第三方结果 | `prepare` 或本地已有候选 | `audit` |

桌面用户可运行 `python -m traceveil.v2.desktop_bundle`，选择“加载 504 合成示例”后打开“AI / Issue 摘要”。[排障分享与错联复现实操](docs/v2/handoff.zh-CN.md) 介绍自有日志、授权范围、常见拦截和 `explain` / `replay`。Windows 日志含中文路径时可用“按编码打开”或 [`--source-encoding`](docs/v2/handoff.zh-CN.md#windows-日志和中文路径) 显式指定编码。

## 收到回复后

从源码仓库运行以下两条命令。第二条会指出模拟回复第 3 行的 `Line` 列与原文冲突，返回 1。换成 `verified.md` 可验证正确答案，换成 `extra-text.md` 可看到表内吻合但附加推测需人工判断。

```bash
python -m traceveil brief --demo --ask-table --out to-maintainer.md
python -m traceveil audit --brief --demo --ask-table --candidate to-maintainer.md --reply examples/replies/wrong-line.md
```

桌面用户勾选“请对方按表回复”，点击“核对回复…”。[事实表约定与 93 份合成回复对照](docs/v2/reply.zh-CN.md)说明怎样核对事件、行号、请求数、导入名和逐条引用。核验只覆盖表内事实，根因和处理建议仍需人工判断。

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

当前版本用于本地验证。正式发布所需的评测和审批尚未完成。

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
python -m traceveil disclose --source src/traceveil/v2/data/case504/gateway.jsonl --source src/traceveil/v2/data/case504/app.jsonl --kind request-jsonl --status 504 --format jsonl --out witness.jsonl
python -m traceveil audit --disclosure --source src/traceveil/v2/data/case504/gateway.jsonl --source src/traceveil/v2/data/case504/app.jsonl --kind request-jsonl --status 504 --candidate witness.jsonl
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
| `brief [--demo] [--source PATH] (--status N 或 --allow-module NAME) [--lang zh/en] [--out NEW_FILE]` | 生成面向 AI 对话或 Issue 的受限 Markdown。内置样例默认查询 504 |
| `audit --brief (--demo 或 --source PATH) --candidate PATH ...` | 复查摘要中的每个位置和答案。语言、授权、状态码及输入顺序需与生成时一致 |
| `explain --source PATH --status N --candidate PATH [--json] [--replay-out NEW_FILE]` | 定位完整候选的 HTTP 关联差异，满足条件时导出合成反例。退出码沿用完整核验结果 |
| `replay FILE` | 仅使用合成反例，同时复验错联版和修正版。复现成功为 0 |
| `scan [SOURCE] --kind KIND` | 扫描单个源；省略路径或用 `-` 从标准输入读取 |
| `prepare [--source PATH] --kind KIND [--format FORMAT] [--out NEW_FILE]` | 生成并核验候选，支持 `markdown`（默认）和 `jsonl` |
| `audit --source PATH --kind KIND --candidate PATH [--profile PROFILE]` | 独立核验最终候选 |
| `audit --disclosure --source PATH --kind request-jsonl --status STATUS --candidate PATH [--question TEXT]` | 独立复验披露见证、查询答案和本地预期标题 |
| `disclose --source PATH --kind request-jsonl --status STATUS [--format FORMAT] [--out NEW_FILE]` | 为 HTTP 状态查询生成并独立核验最小披露见证 |
| `bench --suite dev` | 运行公开合成开发集 |
| `verify BEFORE AFTER --schema SCHEMA` | 旧版 JSONL 字段契约与关联核验 |
| `transform INPUT --schema SCHEMA --output NEW_FILE` | 旧版参考实体改名 |

`prepare` 省略 `--source` 时读取标准输入。`audit` 要求至少一个 `--source` 和一个 `--candidate`，只有一个输入可使用 `-`。`--kind` 可为全部来源指定同一类型，也可按 `--source` 顺序逐一指定。可选 `request-jsonl`、`python-traceback`、`terminal-text` 或 `unknown`，也接受下划线拼写。

`prepare` 和 `audit` 使用相同的本地查询参数。排查 HTTP 状态时，在两条命令中都加 `--status 502`（范围 100–599）。排查 Python 缺包时，用 `--allow-module requests` 明确授权可保留的模块名，可重复指定。两类查询互斥。第三方候选的映射选项见 `python -m traceveil audit --help`。

普通 `audit` 继续要求覆盖完整原始来源。`disclose` 会生成经过裁剪的请求见证，复验这种文件时必须显式加 `audit --disclosure`，并再次提供同一 HTTP 状态查询和本地 `--question`（如果生成时使用了问题标题）。披露查询对原文答案与候选答案共用 50,000 对关联预算，超过限制会拒绝放行。

| 退出码 | `scan` / `prepare` / `audit` 的含义 |
| --- | --- |
| `0` | 本次声明的检查通过；`scan` 通过不等于最终分享候选已完成独立审计 |
| `1` | 检查确认失败，例如隐私残留或排障线索不一致 |
| `2` | 参数、输入格式、资源上限、I/O 或内部处理错误 |
| `3` | 证据不足、类型未知或覆盖不完整，需要人工复核 |

自动分享前应确认 `prepare` 或 `audit` 返回 `0`。旧版 `verify` 使用 `0`（PASS）、`1`（FAIL）、`2`（错误）。`transform` 成功写入时返回 `0`，参数、输入或 I/O 错误返回 `2`。

`bench` 默认运行合成开发集 `dev`，另有 `validation` 验证集。`--suite release` 要求提供经批准的 `--release-manifest` 和 `--history-dir`。退出码 `0` 仅表示基准运行完成，各组是否达标需查看结果指标。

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
tools/               仓库维护与验收代码，不随 wheel 安装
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
| `reporting.py`, `report_contract.py`, `report_extensions.py` | 汇总分项结论，校验外部报告及扩展字段。 |
| `disclosure.py` | 按请求关联选择 HTTP 查询所需的最少字段，并从原始来源核对结果。 |
| `brief.py`、`brief_desktop.py` | 构造中英文固定格式摘要，独立复算答案，按修订版本控制桌面预览、复制和保存。 |
| `diagnosis.py`、`replay.py` | 区分内容改变与位置错联，提取三条合成记录，并用对应原文和候选复核反例结构。 |
| `safe_io.py` | 对已验证字节执行独占新建写入。 |
| `case504_query.py`, `demo_sample.py`, `demo.py` | 建立合成 504 查询对照、生成固定演示候选并核对离线演示结果。 |
| `desktop_proto.py`, `desktop_app.py`, `desktop_bundle.py` | 提供桌面适配器、控制器、Tk 界面和窗口冒烟检查。 |
| `bench_spec.py` | 定义合成基准真值清单、分组与隔离规则。 |
| `bench_families_core.py`, `bench_families_extra.py` | 生成请求、traceback、终端与证据不足合成样例。 |
| `bench_baselines.py`, `bench_pair_cd.py` | 计算独立基线及候选成对对照。 |
| `bench_eval_e.py`, `bench_runner.py` | 评估 Group E 并汇总 A–E 基准结果。 |
| `third_party_adapter.py` | 对第三方候选执行离线适配和独立评分。 |
| `perf_bench.py` | 测量代表性合成工作负载与性能分段。 |
| `provenance_sig.py` | 验证带领域分离的 Ed25519 发布证据签名；当前有未解决的 identity-point 信任锚风险。 |
| `release_bench.py`, `release_gate.py` | 执行受授权清单约束的正式基准，并汇总发布证据门禁。 |

### 仓库维护工具

`tools/` 保存只在源码仓库中使用的 wheel 检查、离线审计、项目验收、竞赛清单、贡献台账和复现材料工具。它们不进入用户安装的 Python 包。公开 `traceveil` CLI 与 `traceveil bench` 所需模块仍位于 `src/traceveil/`。
其中 `tools/manifest.py`、`tools/coldstart.py` 和 `tools/bench_secrets.py` 分别负责公开文件清单、干净副本冷启动复现和扩展合成凭据样例。

```bash
python -m tools.package_audit .
python -m tools.final_acceptance
```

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

独立 EXE 使用 PyInstaller 的 `onedir` 模式，需要保留同目录的配套文件。也可使用隔离 wheel / venv 启动器。`--smoke` 默认清理临时产物。若要保留产物，请使用 `--build --out-dir` 并指定仓库外的新目录或空目录。参见[Windows 桌面打包说明](docs/v2/windows-desktop-packaging.zh-CN.md)。

## 兼容旧版安全日志核验

```bash
python -m traceveil verify examples/sysmon.before.jsonl examples/sysmon.valid.jsonl --schema schemas/sysmon.json
python -m traceveil verify examples/sysmon.before.jsonl examples/sysmon.split.jsonl --schema schemas/sysmon.json
python -m traceveil verify examples/suricata.before.jsonl examples/suricata.valid.jsonl --schema schemas/suricata.json
```

预期退出码分别为 `0`、`1`、`0`。`verify` 检查按顺序对齐的 JSONL、同一 namespace 中的一对一改名、声明的保留字段与关系，以及 `scan_text_fields` 中的原始实体字面残留。字段契约示例见 [Sysmon schema](schemas/sysmon.json) 与 [Suricata schema](schemas/suricata.json)。

`transform` 是参考实体改名器，**不会清理自由文本字段**；需要在转换后另跑 `verify`。旧版审计格式为 `traceveil-audit-v1`。

## 验证与 GitHub Actions

完成源码环境设置后，运行 `python scripts/ci_local.py` 可检查兼容性测试、离线演示、合成开发集和 `prepare` → `audit` 工作流。开发集检查覆盖样本数量、成对候选的误拦和漏放、支持案例完成率、残留率、查询精确匹配率以及证据不足时的复核结果。

如需在本机复现 CI 的完整回归，请先准备隔离打包与安装检查所需的构建工具。

```bash
python -m pip install "setuptools>=77.0.3" wheel build
python scripts/v2_tasks.py check
python scripts/ci_local.py --full --summary-out ci-summary.json
```

`--full` 会执行一次完整的 `unittest` 发现。单独运行测试可用 `python -m unittest discover -s tests -q`。`python -m tools.coldstart .` 可在干净的临时副本中复现启动和兼容性检查。

[GitHub Actions](https://github.com/real-Elysia886/TraceVeil/actions/workflows/ci.yml) 在 push、pull request 和手动触发时执行 **Ubuntu / Windows × Python 3.11 / 3.13** 四组任务，运行全量测试、任务图检查和本地等价合成冒烟，归档每组摘要。工作流使用只读仓库权限。依赖准备需要网络，项目测试和演示处理合成数据。

`ci-summary.json` 记录本次运行的实际平台和 Python 版本，并单列测试通过、失败、错误和跳过次数。只有 Actions 环境与矩阵配置相符且完整回归通过时，该任务才会在摘要中标记为已验证。其他任务的结果请查阅各自的 Actions 运行记录。

## 当前边界

- [公开对照](docs/v2/handoff-bench.zh-CN.md)在 8 组合成请求上实跑了 LogVeil 1.0.0 的默认与定制配置。尚无真实用户采纳或独立留出实验背书。不能由合成样例推断实际风险降低幅度或大模型回答质量。
- `brief` 仅接受同一类型的输入。HTTP 事件须在内置或显式批准的标识符清单内，缺包名须逐个授权。最多 100 条答案，Markdown 要求 UTF-8 无 BOM、LF 和原始行序。状态查询只表达关联，不能证明故障根因。
- V2 最多 5 个输入源，合计 2 MiB，每行 1 MiB，候选最多 8 MiB。旧版 `verify` 限制独立，见源码中的 CLI 常量。
- 请求 JSONL 默认识别 `request_id` / `req`、`status`、`event`、`line`；任意 JSONL 或终端文本不保证具备同等排障语义覆盖。
- `PASS` 仅覆盖已实现检测与明确输入的证据，不能证明通用匿名性、抗重识别、任意编码敏感信息清除或故障语义完全等价。
- 短请求 ID 的识别依赖字段和上下文。请人工检查自由文本中的短数字，尤其是与状态码、行号相同的值。Traceback 的单个折叠标记声明重复超过 500 次时，`prepare` 返回待复核且不生成快照。
- 性能协议要求在固定约 1 MiB 的样本上完成至少 30 次有效的隔离分段测量，P95 预算为 2,000 ms，峰值内存预算为 200 MiB。分段测量仅在解析和投影之间传递记录，核验会独立重读原文。分段使用 `client.py` 文件名白名单，端到端 `prepare` 使用默认策略，耗时还包括进程启动和文件写入。两种计时分开报告。
- 正式发布仍需经批准的清单、可信公钥和冻结评测证据。既有安全复核记录的签名信任锚与 Group E 证据绑定问题仍需单独复核。请勿仅凭合成开发集或本地签名报告作出发布决定。
- macOS 与非 Windows 桌面仍需独立实测。远端 GitHub Actions 只有推送后才能观察结果。

## 集成与贡献

[维护者集成示例](examples/maintainer_integration/README.md) · [下游 CI 示例](examples/downstream_ci/downstream-ci-snippet.yml) · [10 分钟实验](docs/v2/classroom-10min-lab.zh-CN.md)

欢迎提供合成正反例、适配器改进、跨平台复现与性能优化。请保留零第三方运行时依赖边界，并为行为变化提供相关测试。提交 Issue 时使用[反馈模板](docs/v2/feedback-template.zh-CN.md)，避免附带生产日志、真实凭据或个人路径。

## License

[MIT](LICENSE)
