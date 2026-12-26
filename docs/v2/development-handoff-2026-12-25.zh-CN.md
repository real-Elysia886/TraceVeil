# TraceVeil 2.3 开发交接 · 2026 年 12 月 26 日

**从[三分钟演示](defense-3min-script.zh-CN.md)开始。** 同一条 HTTP 504 在两种脱敏结果中各命中一次，排障行号却分别是 42 和 88。先让原文持有人复查发出的摘要，再核对收件人回复的引用和行号。根因推测与修复建议仍需人工判断。

## 1. 从哪里接手

- 在 `feature/v2.3-minimum-disclosure` 分支上，产品基线为 [52f2e05](https://github.com/real-Elysia886/TraceVeil/commit/52f2e052ed41eb79a8ad84b47074516b435b529e)。Python 包版本仍为 `0.1.0`。只拿到仓库时，在根目录运行第 2 节的 PowerShell 示例即可。
- 已有本地总包时，先核对下表指纹，解压到新目录，然后按[交接指南](../../handoff/v2.3/TraceVeil-Handoff.md)执行只读校验。清单列出 40 个文件，另有清单本身。原审阅包、离线可执行文件和开发者本机恢复副本均未随 Git 提交。
- 重建总包需要[构建脚本](../../handoff/v2.3/build_handoff.py)和原始 `TraceVeil-Review-20261226.zip`。总包保留原审阅包中的三件产品交付物。275 个源码包文件与产品基线对应文件相比，264 个完全相同，11 个仅有换行差异。运行时源码逐字节相同。

| 文件 | 用途 | SHA-256 |
| --- | --- | --- |
| `TraceVeil-Final-20261226.zip` | 最终交接总包，13,983,134 字节 | `93f53591ef9867fae65601a1bf342824110e5254480df4c825a8f4d6451d155f` |
| `TraceVeil-Review-20261226.zip` | 重建时使用的原审阅包 | `a6f35ed29c4d8435bf58d27617589ffbbbb26ca275d0d0d1740223c12536edfd` |
| `TraceVeil-Win64.zip` | Windows x64 试用包，解压后读 `TraceVeil/先读我.md` | `9e2f969d9f7533fa36011a2ea4fa23c146d0bdfc161dc2020fcf8a9317ffc87c` |
| `TraceVeil-Source.zip` | 可复跑源码 | `75703d6809ede97e28f995125b031109d57e0eb617c94f839a808c13f5d9302a` |
| `TraceVeil-Lab.html` | 单文件离线演示 | `e945586d7557fb20ebb7f2054ab6472cc34a78b3b303da78f68605bb0a1ee569` |

压缩包尚未签名。以上指纹用于比对内容。仓库的[远端构建记录](https://github.com/real-Elysia886/TraceVeil/actions/workflows/ci.yml?query=branch%3Afeature%2Fv2.3-minimum-disclosure)需按提交号核对，归档内保存的是本机记录。

## 2. 三分钟演示和验收

1. **先看错联。** 打开离线网页，选 HTTP 504。应用记录的别名交换后，命中数仍是 1，原本的 `S2#1` 变成 `S2#2`。改为共享别名，确认回到 `TimeoutError` 第 42 行。再选 HTTP 200，正确答案为 `RetryOK` 第 88 行。`S2#1` 表示第二份输入的第一行，42 和 88 是日志记载的代码行号。
2. **再看真正的复验。** 从解压目录启动 `TraceVeil\desktop\traceveil-desktop.exe`，保留同目录的 `_internal`。点击“加载 504 合成示例”，打开“AI / Issue 摘要”，勾选“请对方按表回复”。另存到新文件。复验原文件应通过，单独修改副本最后一行的 42 为 88，保持 UTF-8 无 BOM 和 LF 后复验应被拦截。
3. **核对对方的说法。** 重新生成正确摘要，点“核对回复…”，选“填入错行示例”后点“核对表格”。回复第 3 行应被标出。换成正确示例再核对，然后在表格外追加一句推断，观察结果从通过变成需人工复核。
4. **验证过期保护。** 修改主窗口问题或来源，确认原预览失效、旧快照不能复制或另存。磁盘原文被其他程序改动后要主动重新加载，桌面程序使用内存中的已加载内容。
5. **定位缺失证据。** [三种恢复案例](handoff.zh-CN.md#缺少证据时怎样恢复)分别定位到 `S1#2` 的请求、`S2#2` 的应用记录和 `S1#9` 的异常。补齐可信原文或核实授权后重新生成。若摘要核验未通过，程序不会判断回复是否正确。

### PowerShell 独立复现

以下命令在源码目录运行，使用 Windows Python 启动器和 Python 3.13。每次新建临时目录，避免覆盖已有文件。命令会故意产生非零退出码，保留整段输出方便核查。

```powershell
$env:PYTHONPATH = "$PWD\src;$PWD\tests"
$env:PYTHONUTF8 = '1'
$run = Join-Path $env:TEMP ('TraceVeil-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $run | Out-Null
$brief = Join-Path $run 'sample.md'
$packet = Join-Path $run 'switch.json'
py -3.13 -m traceveil brief --demo --ask-table --out $brief
Get-Content -LiteralPath $brief -Encoding UTF8
foreach ($name in 'verified', 'wrong-line', 'extra-text') {
    py -3.13 -m traceveil audit --brief --demo --ask-table --candidate $brief --reply "examples/replies/$name.md"
    Write-Output "$name = $LASTEXITCODE"
}
py -3.13 -m traceveil explain --demo --replay-out $packet
Write-Output "explain = $LASTEXITCODE"
py -3.13 -m traceveil replay $packet --demo --status 504
Write-Output "replay = $LASTEXITCODE"
```

| 操作 | 退出码 | 检查点 |
| --- | ---: | --- |
| 生成摘要 | 0 | `brief_verified`，只列出一条关联 `S1#1 -> S2#1`，代码行 42 |
| `verified.md` | 0 | `reply_verified`，表内事实吻合 |
| `wrong-line.md` | 1 | `reply_fact_mismatch`，`reply_line` 为 3，引用正确但行号冲突 |
| `extra-text.md` | 3 | `reply_unverified_text`，表外内容待人工复核 |
| `explain` | 1 | 拦截故意构造的错联，同时写出合成反例 |
| `replay` | 0 | `reproduced` 和 `local_check.matches_reduction` 均为真 |

退出码 2 表示输入、参数或运行错误。遇到摘要复验失败，先检查来源顺序、语言、`--ask-table`、字段配置、查询条件及文件换行。网页下载的普通摘要未使用 `--ask-table`，请按网页给出的命令核验。

## 3. 维护时从哪里查起

| 需要改动或排查的地方 | 实现与测试 | 必须保留的行为 |
| --- | --- | --- |
| 参数、文件和文本输入 | [cli.py](../../src/traceveil/cli.py)、[ingest.py](../../src/traceveil/v2/ingest.py)、[编码测试](../../tests/test_source_encodings.py) | 默认严格 UTF-8。显式指定编码后在内存转换，原文件不变。拒绝超限或无法逐字节还原的输入 |
| 多服务、重试与字段映射 | [http_layout.py](../../src/traceveil/v2/http_layout.py)、[disclosure.py](../../src/traceveil/v2/disclosure.py)、[分组样例](http-layout.zh-CN.md) | 仅在同组内关联，保留请求键类型、重复次数和原始记录位置。样例按组应有 3 条，去掉分组后为 6 条 |
| 发出前核验 | [brief.py](../../src/traceveil/v2/brief.py)、[verify_privacy.py](../../src/traceveil/v2/verify_privacy.py)、[摘要测试](../../tests/test_brief.py) | `prepare` 输出完整脱敏记录，`disclose` 输出可重做 HTTP 查询的必要证据，`brief` 输出可读答案。对最终文件用对应的 `audit` 模式复验 |
| 收到回复后核验 | [reply.py](../../src/traceveil/v2/reply.py)、[回复测试](../../tests/test_reply.py) | 先用原文复查摘要，再逐项核对分组、计数、引用和事实。HTTP 按组统计不同请求位置，缺包按异常出现次数统计。重复、漏引和错配均不能放行 |
| 解释和重放 | [diagnosis.py](../../src/traceveil/v2/diagnosis.py)、[replay.py](../../src/traceveil/v2/replay.py)、[重放测试](../../tests/test_replay.py) | 只有满足条件的等数错联才生成合成反例。不得把反例当成原文真实性证明 |
| 缺口定位与恢复 | [提示](../../src/traceveil/v2/query_guidance.py)、[跨入口测试](../../tests/test_evidence_guidance.py) | 公开明细只显示有限条数。诊断使用完整核验结果，缺失原文时不能把局部一致当作完整通过，也不能导出反例。候选存在独立错误时保留失败结论 |
| 桌面交互和安装包 | [desktop_app.py](../../src/traceveil/v2/desktop_app.py)、[brief_desktop.py](../../src/traceveil/v2/brief_desktop.py)、[desktop_bundle.py](../../src/traceveil/v2/desktop_bundle.py)、[布局测试](../../tests/test_desktop_layout.py) | 新增粘贴来源打开空白输入框，确认才加入。修改输入撤销旧授权。复验磁盘文件只给核验结论，不直接赋予复制权限 |

### 数据边界

- 最多 5 份来源，总量 2 MiB，单行 1 MiB。编码转换前后分别计算上限。命令行 `--source-encoding` 或桌面“按编码打开”支持 GBK、GB18030、带 BOM 的 UTF-8 和 UTF-16。字符集选错有时也能往返还原，仍需核对来源设置。
- 摘要最多 100 条答案、64 KiB。回复最多 64 KiB、512 行，只核对约定格式的单张 Markdown 表。表外内容须人工判断。`root_cause_verified` 和 `recommendations_verified` 始终为假。
- 缺包摘要仅支持可识别的 Python `ModuleNotFoundError`。用 `--allow-module` 逐个批准完整导入名。导入名不能直接推出应安装的发行包。HTTP 关联只证明所选分组中请求键匹配，无法证明因果关系或真实业务边界。
- 真实输入、路径、字段配置和本地报告留在本机。程序不会自动发送日志或调用模型。已批准的事件名、模块名和行号仍可能暴露业务信息，分享前须人工检查。复制内容可能由系统剪贴板历史或同步服务保留。

## 4. 合并验收和复跑

| 检查 | 观测结果 | 证据 |
| --- | --- | --- |
| 占位请求 ID | 早期版本把 `-`、空白、`[REDACTED]` 各错联到两条应用记录。合并版三个入口均返回 3，不导出局部答案。整数 0 与字符串 "0" 仍分别判断 | [四组对照](../../handoff/v2.3/evidence/integration/request-ids.json) |
| Windows 全量回归 | Python 3.11 与 3.13 各通过 969 项 | [3.11](../../handoff/v2.3/evidence/integration/merge-win311.json) · [3.13](../../handoff/v2.3/evidence/integration/merge-win313.json) |
| 冷启动与离线演练 | 复制 275 个公开文件，11 步均符合预期。监测范围限于受测 Python 进程 | [冷启动](../../handoff/v2.3/evidence/integration/merge-cold.json) · [演练](../../handoff/v2.3/evidence/integration/merge-defense.json) |
| 四组固定基准 | 证据 71 项、回复 93 项、复核 92 项、交接 56 项。样本已参与开发 | [证据](evidence-bench.json) · [回复](reply-bench.json) · [复核](recheck-bench.json) · [交接](roundtrip-bench.json) |
| 缺包异常链 | 3 组原文、24 份回复。通过 3、拦截 12、人工复核 9。离线复跑报告 SHA-256 为 `efad967421d81027a852df9b31a2c666205cfa9ff01a4e0e8222914a876ddae4` | [预期](../../handoff/v2.3/evidence/module-evaluation/expected.json) · [结果](../../handoff/v2.3/evidence/module-evaluation/results.json) |
| SQLite 独立推导 | 种子 51855 至 51878，每组 5 份来源、9 条关联。96 项 CLI 判定符合预期 | 总包内 `evidence/independent_order.py` 与 `evidence/order-result.json` |

以上均为合成输入。原审阅包另含 WSL2 上两版 Python 各通过 968 项、跳过 1 项的记录。开发者自测和远端 CI 均无法替代首次用户试用、外部留出集或正式报名证明。

### 复跑检查

先执行第 2 节的 PowerShell 脚本，沿用 `$run`。开发环境需要 Tk、Ruff、`setuptools>=77.0.3`、`wheel` 和 `build`。在 Python 3.11 环境复跑时将 `py -3.13` 换为对应解释器。回归、打包和基准输出使用新目录或新文件名。

```powershell
ruff check handoff/v2.3 src tools scripts tests traceveil_review_tests.py
git diff --check
py -3.13 scripts/ci_local.py --full --summary-out "$run/ci.json"
py -3.13 -m tools.handoff_bench --out "$run/http.json"
foreach ($suite in 'evidence', 'reply', 'recheck', 'roundtrip') {
    py -3.13 -m "tools.${suite}_bench" --out "$run/$suite.json"
    if ($LASTEXITCODE) { throw "Failed benchmark $suite" }
}
```

需要重新构建时，在准备好 PyInstaller 的 Windows 开发环境中执行以下命令。第一条创建 wheel，第二条创建桌面程序并运行真机窗口检查。完整试用包的构建方法见[试用说明](trial.zh-CN.md)。

```powershell
py -3.13 scripts/build_v21_candidate.py --build --out-dir "$run/wheel"
py -3.13 scripts/build_windows_desktop.py --smoke --mode pyinstaller --build --out-dir "$run/desktop"
```

## 5. 竞赛材料可以引用哪些结果

**建议用“命中数相同也会定位错行”开场。** 从 LLMGuard 方案借鉴短演示、可读报告和可扩展用例，从 Sentinel 借鉴按证据给出放行、拦截或复核的决策。TraceVeil 的展示重点是同一份日志从分享前到收到回复后的两次核验。GitHub 活跃度不作为产品验收指标。

| 问题 | 观测结果 | 结论边界 |
| --- | --- | --- |
| 脱敏后只核对条数够吗 | [8 组公开合成 HTTP 案例](handoff-bench.zh-CN.md)中，逐文件分配别名有 4 组命中数相同却答案错误。跨文件共享别名、定制 LogVeil、`disclose` 与 `brief` 均答对 8 组 | 这些正例无法证明 TraceVeil 的准确率高于所有其他方案 |
| 最少披露减少了什么 | 相比共享别名基线，`disclose` 的业务字段总数从 242 减至 62。文件从 3,658 增至 5,126 字节。`brief` 总计 3,242 字节 | 协议头和位置需要空间。字段数下降不能换算成隐私风险下降比例 |
| 分享文件被改过能发现吗 | `brief` 的 32 份改动和 `disclose` 的 27 份改动均被明确拦截 | 实验脚本人为修改副本，两种格式的变体不同，不能把篡改归因于上游工具 |
| 回复带引用就可靠吗 | [93 份合成回复](reply-bench.json)中，16 份正确表格通过、61 份事实冲突被拦截、16 份转人工。冲突中 42 份引用总数正确，34 份连引用组合与次数都正确 | 模型调用次数为 0。不能用该组数据估计真实模型错误率、用户成功率或根因判断能力 |

外部对照使用 LogVeil 1.0.0 的特定修订，复现条件与未测项详见[第三方对照说明](third-party-comparison.zh-CN.md)。

## 6. 下一轮优先级

1. **P0**　先在未参与修复的新样本上写定预期，分别核对错联、错误放行、正常误拦、无法处理及人工复核。优先修复会影响事实或泄露数据的缺陷。
2. **P1**　取得参与者同意后，分发[任务单](../../handoff/v2.3/trial/participant.md)，由观察员单独保管[空白记录表](../../handoff/v2.3/trial/observer.md)。记录首次完成用时、返工与后续复用。当前没有真实试用记录。
3. **P2**　现有流程的高影响问题解决后，根据重复出现的实际需求选择一种新格式或集成。取舍依据见[路线图](../../ROADMAP.md)。
