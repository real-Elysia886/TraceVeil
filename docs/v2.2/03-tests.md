# 03　验证手册与测试分层

**决策**　保留现有保护范围，改变触发时机。V2.2 核心按“最小复现 → 相关回归 → 独立验收 → 整批集成”执行。下面的命令均为将来明确启动之后的操作。历史数字来自本机既有材料，本次编制计划没有重跑产品。

## 1. 哪些成本值得省

Windows、Python 3.13.2 旧版单次逐项计时共 676 个测试方法，含启动 213.922 秒。另一次常规执行为 164.216 秒。负载不同，两次数字不能相减当作优化收益。

| 旧数据 | 决定 |
|---|---|
| 450 项各少于 10 ms，合计约 0.593 秒 | 删掉它们收益极低。保留能区分边界的断言 |
| 最慢 5 项共 120.893 秒，涉及两代安装、旧版整体验收、CLI 构建和 Windows 桌面包 | 日常不重复启动。动到打包、依赖、入口、真实窗口和资源时定向加回，批次集成仍执行 |
| 676 项通过后，16 组等价转义残留仍有 11 组误放 | 每次修复保留最小失败例和相邻成功例，独验另选未公开变体 |
| 判卷曾接受 20 条错行和 10 条关系颠倒 | 保留一组原始正控，加两次在判卷前做的故障注入。比较每条真值和最终门禁，不能只比总分 |

本机资料均位于 `artifacts/reviews/v21-20261220/`。`timing.json` 记录按方法计时，`test-budget.zh-CN.md` 有分布与优化建议。`review.zh-CN.md`、`results.json`、`equivalent_json.py`、`replay.py` 给出修前结果和构造方法。`aliases.json`、`alias_comparison.py`、`three_rows.py` 供有条件实验参考。它们受 Git 忽略。附件未包含这些材料，缺失时按卡片重建合成样本。禁止让产品或默认测试反向依赖该目录。

## 2. 首次写入前的基线检查

执行人是 01 的实现 Worker。在已授权的现有工作区核对绝对路径、HEAD、状态和全部文件内容。已核对的 V2.1 为 34 个修改、37 个新增未跟踪。收尾表列 70 项，另加收尾文件自身。下面是 Windows PowerShell 只读检查，整段只用于**第一次**写入前。之后用本轮候选记录接班。

```powershell
if (-not (Test-Path -LiteralPath 'pyproject.toml')) { throw '请从仓库根目录运行' }
$head = git rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $head -ne '5e7fb0351281f88bcf2cd0949e4cf0b0563e9b66') { throw '基线 HEAD 不匹配' }
$wrap = 'docs/v2.1/session-wrapup-20261220.zh-CN.md'
$known = '7c8fc704cf06cb9fd83c7d01bfb82af60eb650441521a80c7ba57434ef60458b'
if ((Get-FileHash -LiteralPath $wrap -Algorithm SHA256).Hash -ne $known) { throw '收尾文件有变化' }
$lines = @(git status --porcelain=v1 -uall)
if ($LASTEXITCODE -ne 0 -or $lines.Count -ne 71) { throw '文件集合有变化' }
$expected = @("?? $wrap")
foreach ($line in (Get-Content -LiteralPath $wrap -Encoding UTF8)) {
    if ($line -match '^\| `(M|\?\?)` \| `([^`]+)` \| `([0-9A-Fa-f]{64})` \|') {
        $state, $rel, $want = $Matches[1], $Matches[2], $Matches[3]
        $prefix = if ($state -eq 'M') { ' M ' } else { '?? ' }
        $expected += $prefix + $rel
        if ((Get-FileHash -LiteralPath $rel -Algorithm SHA256 -ErrorAction Stop).Hash -ne $want) {
            throw "基线内容已变 $rel"
        }
    }
}
if ($expected.Count -ne 71 -or (Compare-Object $expected $lines -CaseSensitive)) { throw '索引与 Git 状态不一致' }
'V2.1 baseline 71/71'
```

有偏差先区分本人后续有效修改、换工作区、已完成的本轮工作和未知覆盖风险。保留所有现状并报告差异，不能以清理、强制切换、stash、重置、覆盖或提交修复。已知本轮改动按最新授权记录继续。需本人决定基线归属时只询问一次。

**候选身份**　第一次核对后，为每次交审固定一份允许文件清单。以受版本管理的工程输入加本轮明确纳入的未跟踪源码、测试、数据、脚本、锁文件和工程文档为准。排除私有目录、真实日志、密钥、缓存、虚拟环境、构建输出、`.concord/`、`collaboration/` 和作者的 `artifacts/`。不要递归扫描用户目录或跟随外部链接。

将相对路径统一为 `/`，按区分大小写的序排序。每行写小写 SHA-256、两个空格、相对路径、LF。删除的原文件用 `deleted` 代替文件摘要。整个清单用 UTF-8 无 BOM 计算 SHA-256。另记 HEAD、Python、系统、依赖、测试命令、外部夹具和预登记摘要。独验前后重算，身份变化则暂停并换新候选。指挥记录完整摘要，简报可给前 12 位。原始基线和交审清单均只作本地只读证据。

## 3. 何时跑什么

| 层级 | 责任人与触发时机 | 工作量和判断 |
|---|---|---|
| L0 最小反例 | 实现者每次改关键判断 | 目标 1–5 秒。修前失败、修后通过、相邻正常可用。改变一个条件，其余相同 |
| L1 相关回归 | 实现者准备交审时 | 目标约 30 秒内给出首批有效结果。只选下表当前行，加本次新增或受影响的独有检查。慢组另报，超时不算通过 |
| L2 独立验收 | 新 Worker 收到稳定候选后 | 第一个未公开变体、一个只改一处的负控、相邻正常例，检查真实用户入口和最终字节。可由同一对样本承担多项判断。禁止重复实现者整套测试充当独立性：实现者测试只能定位风险与补充覆盖，不能替代独验者预先固定并亲自运行的用例。若黑盒运行因环境/入口信息不完整返回 2/3，记独验阻塞或待证据，补齐公开运行信息后重跑。最低独立证据：候选 SHA-256 测试前后一致；预期先于实现说明形成；每例给出输入摘要、确切命令与环境、退出码、最终文件 SHA-256 或未生成的检查、独立读回的关键字段/字节；仅实现者测试结果无独立用例证据时为待证据 | 规则五补充（v1.5）：独验第二段逐行审新增/改动测试有无占位（expected 回填 actual、预置字典、只断言行数）、独立抽跑至少 2 行取真实退出码、独立重算分母、据此判定测试真实性。
| L3 批次集成 | 04 的一个指定执行者，独验审证据 | 同一核心候选默认一轮全量和一次本地 CI。失败后先定向复现，再给修复后的新候选一次复跑额度。仍失败记未集成，禁止为刷绿反复执行 |

**例外**　改动多个公共契约、包构建、CLI 注册或平台入口则提前跑对应跨模块或安装组。若无法靠局部检查判定严重的跨模块风险，可提前跑一次全量，记录原因。早期通过不能覆盖后续变更。核心批次集成默认一轮全量加一次本地 CI；失败后先定向复现，再给修复后的新候选一次复跑，仍失败记未集成并继续排查修复，不得跳过最终候选的验证再称集成完成。（人时上限已取消：规则版本 v1.5）研究 05、06 默认不改产品，未触及实现则只做实验检查。

### 定向选择表

数字从旧计时逐项相加，仅含方法体，不含启动、类准备、新增测试和其他成本。每行独立选取，不能直接累加当成不重复覆盖数。

| 卡 | 主要检查 | 原有方法数 | 历史用时 |
|---|---|---:|---:|
| 01 | 隐私、文件名、外部审计、导出复核 | 67 | 3.27 s |
| 02 | 堆栈、缺包、桌面线索 | 42 | 2.07 s |
| 03 | 判卷、实验、查询协议、HTTP 和缺包 | 73 | 10.21 s |
| 04 | 发布门禁、证据隔离、计时锁定、性能裁决 | 65 | 6.45 s |
| 05 | 第三方对照和外部审计，按影响选 | 78 | 2.63 s |
| 06 | HTTP 和外部审计，按影响选 | 54 | 3.15 s |

同一候选上核心四组去重为 226 项、约 20.85 秒。六组去重为 262 项、约 21.86 秒。日常无需一次跑完四组。以下在一次性 PowerShell 会话、项目根目录执行。将 `$card` 设为当前卡，必要时补行，不要循环执行整张表。新测试若另起模块，把模块名加入对应行。

```powershell
$env:PYTHONPATH = "$PWD/src;$PWD/tests"
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONUTF8 = '1'
$groups = @{
    '01' = @('test_v21_01_04_privacy','test_v21_02_04_basename_secrets','test_v21_03_05_external_audit','test_v21_01_07_desktop_export_review')
    '02' = @('test_v21_01_03_traceback','test_v21_03_03_missing_module','test_v21_03_04_desktop_clues')
    '03' = @('test_v21_02_01_eval_e_grader','test_v21_06_01_dev_val_experiment','test_v21_03_01_query_protocol','test_v21_03_02_http_status','test_v21_03_03_missing_module')
    '04' = @('test_v21_01_05_release_gate','test_v21_02_05_release_isolation','test_v21_04_01_perf_lock','test_v21_04_04_perf_verdict')
    '05' = @('test_v21_05_02_third_party_compare','test_v21_03_05_external_audit')
    '06' = @('test_v21_03_02_http_status','test_v21_03_05_external_audit')
}
$card = '01'
$selected = $groups[$card]
if (-not $selected) { throw '未选择测试' }
py -3.13 -B -m unittest -q @selected
if ($LASTEXITCODE -ne 0) { throw '相关测试失败' }
```

同一候选有重叠时合并模块名或复用已有结果。候选代码、受影响测试、真值、夹具、命令、平台或依赖任一变化必须重新评估。记录实际运行数、失败、跳过和耗时，零项、发现失败或缺模块均不通过。复用时附原证据编号和适用限制。

### 每张卡的关键额外检查

**01**　原工作区可单跑下方历史探针。修前 11 组错误，修后应为 `unexpected_verdicts 0`。同时确认 16 个残留组合、8 个正常组合全部执行。建议转成一个可分发的表驱动测试，后续无需同时运行两份同逻辑的脚本。

```powershell
py -3.13 -B artifacts/reviews/v21-20261220/equivalent_json.py
```

**01、02 共用**　首次复现按计划中的合成原文，分别调用 `py -3.13 -B -m traceveil prepare --source <原文> --kind <类型> <查询参数> --format jsonl --out <新文件>` 和 `py -3.13 -B -m traceveil audit --source <原文> --kind <类型> <查询参数> --candidate <候选>`。外部候选要单独制作，生成被拦截时仍能测试审计。每次用不存在的新输出位置。核对实际退出码、磁盘内容、错误文本、报告、覆盖和答案。桌面用内存替身模拟“先通过，再改坏，再复制或保存”，必须使旧快照失效。不得调用系统剪贴板。`replay.py` 会同时执行额外判卷模拟，脚本返回 0 不能证明各项通过，按其中单例复用即可。

**03**　除相关回归外，在稳定候选上各做一次预登记、正常实验和报告复核。先确认默认种子和真值来源。用新的临时目录，不覆盖旧结果。

```powershell
$out = Join-Path ([IO.Path]::GetTempPath()) ('tv22-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
py -3.13 -B scripts/run_v21_experiment.py --preregister --out "$out/prereg.json"
if ($LASTEXITCODE -ne 0) { throw '预登记失败' }
py -3.13 -B scripts/run_v21_experiment.py --run --out "$out/report.json"
$experimentExit = $LASTEXITCODE
py -3.13 -B scripts/run_v21_experiment.py --verify-report "$out/report.json" --preregistration "$out/prereg.json"
if ($LASTEXITCODE -ne 0 -or $experimentExit -ne 0) { throw '报告复核或正常实验未通过' }
```

24 个公开逻辑例分开报告。20 个行号和 10 个关系故障必须改变最终字节，同时保留产品原始放行声明，分别从同批输入产生两个故障版本。可复用只读的原始结果，不能复用判卷后的“正确”标记。错误批次各自的最终门禁必须失败。判卷器漏判、报告结构无效、产品主动拒绝分别列出。判卷真值不调用被测产品计算。实际改变源码后，若 04 未触及该实验链，须核对相关依赖后说明原实验覆盖哪一版。无法证明相同时复跑必要项。

**04**　原来的历史材料依赖在 `tests/test_v21_04_01_perf_lock.py`、`tests/test_v21_04_04_perf_verdict.py` 和 `tests/test_v21_05_01_package_guard.py`。前两项会读旧的 `performance.json`。后一项在类准备时碰旧 wheel。除表中四个模块，在无作者材料的副本针对类初始化加查一次下列方法，若已经由同一轮全量覆盖，不再单跑。

```powershell
py -3.13 -B -m unittest -q test_v21_05_01_package_guard.V210501PackageGuardTests.test_synthetic_legacy_is_rejected_without_importing_it
```

不得修改历史实物来适配测试。合成模拟、可选历史实物复核和真实正式证据分别列。V2.1 历史 P95 为 1,999.324 ms，仅余 0.676 ms。若改到扫描或核验热路径，增加同机同样本少量修前后比较，大幅变慢就定位。短跑不报正式 P95，不运行 `--run-formal`，未测 V2.2 正式性能。

**05、06**　比较前固定输入、允许范围与真值。`scripts/compare_third_party.py --probe-tool logveil` 之类的探测只能作为可用性线索。只有可复查的真实执行才登记实测。手工导入、模拟输出与实际工具分开。有额外价值须指出具体案例、改进的步骤与对应分母。06 无法稳定复现时提交停止结论，不为演示修改第三方输出。研究记录不得落入默认测试依赖。

## 4. 一次批次集成

04 在新建的本机临时目录按候选清单复制允许文件，包含纳入的未跟踪文件，保留相对路径，逐项校验字节。不带 Git 历史、作者报告、已有构建、缓存和私有配置。进入该副本后重新设置本会话的 Python 路径，确认导入来自副本。不要在原目录与副本各跑一轮全量。

```powershell
$env:PYTHONPATH = "$PWD/src;$PWD/tests"
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONUTF8 = '1'
py -3.13 -B -m unittest discover -s tests -q
if ($LASTEXITCODE -ne 0) { throw '全量失败，先处理失败项' }
py -3.13 -B scripts/ci_local.py
if ($LASTEXITCODE -ne 0) { throw '本地 CI 失败' }
py -3.13 -B scripts/test_v21_tasks.py -q
if ($LASTEXITCODE -ne 0) { throw '历史任务约束失败' }
```

在原工程再核对当前候选摘要和 `git diff --check`。另查未跟踪文件，因为 Git diff 默认不覆盖它们。确认实际非零发现数、跳过原因、历史保护范围与新增对照，记录本地 CI 的兼容测试、demo、dev、prepare、audit 五步。历史任务约束脚本在 tests 目录外，单跑一次即可。`tests/test_v2_01_07_manifest.py` 的 10 个旧方法随全量发现，确认已执行就不再单跑。失败时先定位最小集合，再决定复跑范围。任何缺失都要显示在最终裁决中。

**如何决定删或合并测试**　只有输入分区、失败条件、调用层次和环境都相同，且剩余检查能捕获同一个故意错误，才合并。相同用例用于 CLI 退出码、磁盘字节和桌面快照时保护的行为不同，保留各自断言。新建昂贵用例必须写明独有故障，优先复用生成一次的不可变夹具，变异仅作用于副本。不得以总数、覆盖率或首轮通过率给 Worker 下指标。

**仍需明示**　旧成绩不可转给新候选。内置 synthetic frozen 兼容用例不等同于官方 40 例。Linux、macOS、Python 3.11、远端 Actions、真实用户、正式冻结、性能和未运行的第三方工具分别标未验证。任何一项正式活动均不由本计划自动启动。
