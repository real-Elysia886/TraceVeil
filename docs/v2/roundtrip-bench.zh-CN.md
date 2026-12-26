# 证据缺失时，哪些错误还能确定？

遇到一份旧摘要和一批不完整的原文，先核对仍能确定的事实。服务分组来自原文持有人选择的字段配置，即使一条日志缺了请求 ID，也可以确定跨组引用不符合这份配置。若双方在同组且某个请求 ID 缺失，就无法单凭另一端推断它们是否相同。

| 观察到的证据 | 结论 | 接下来做什么 |
| --- | --- | --- |
| 原文只剩占位标识，未发现独立矛盾 | 3，需复核 | 读取缺口位置，重新加载保留真实 ID 的原文 |
| 跨组、自引用或两端有效 ID 的值或类型不同 | 1，`brief_link_conflict` | 同时查看冲突和缺口，确认文件顺序与业务分组 |
| 摘要行格式异常、重复、乱序或超出答案上限 | 1，`brief_invalid_rows` | 找回原始摘要，避免用重新排版的副本复验 |
| 能核对的状态、事件或代码行与摘要矛盾 | 1，`brief_diagnostic_changed` | 按报告位置核对记录，补齐缺失证据后再试 |

这些原因码描述 HTTP 摘要在原文缺口下的复验。摘要行按来源位置排序，收件人的回复行和同组引用可以重排。原文不完整时无法证明所有关联是否齐全。程序不会补写 ID、发出局部答案或读取待核对的回复。失败与复核均不授予分享权限。只凭这些差异也不能判断文件改变的原因。

## 一分钟复现双重提示

从源码根目录用 PowerShell 和 Python 3.11 以上版本运行。脚本创建新的临时目录，使用三个合成来源。第二、三份输入的事件、行号和请求号都相同，区别只有所属服务。

```powershell
$env:PYTHONPATH = Join-Path $PWD 'src'
$d = Join-Path $env:TEMP ('tv-evidence-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $d | Out-Null
$utf = [Text.UTF8Encoding]::new($false)
$gw = '{"req":"demo-quay","status":409}' + "`n" + '{"req":"other-brief","status":202}' + "`n"
$app = '{"req":"demo-quay","event":"KeyError","line":69}' + "`n"
[IO.File]::WriteAllText("$d/g.jsonl", $gw, $utf)
[IO.File]::WriteAllText("$d/a.jsonl", $app, $utf)
[IO.File]::WriteAllText("$d/b.jsonl", $app, $utf)
[IO.File]::WriteAllText("$d/layout.json", '{"format":"traceveil-http-layout-v1","groups":[1,1,2]}', $utf)
$opts = @('--source', "$d/g.jsonl", '--source', "$d/a.jsonl", '--source', "$d/b.jsonl", '--status', '409', '--layout', "$d/layout.json")
python -m traceveil brief @opts --out "$d/sent.md"
if ($LASTEXITCODE -ne 0) { throw '生成失败' }
$sent = [IO.File]::ReadAllText("$d/sent.md", $utf)
[IO.File]::WriteAllText("$d/wrong.md", $sent.Replace('| S1#1 | S2#1 |', '| S1#1 | S3#1 |'), $utf)
[IO.File]::WriteAllText("$d/g.jsonl", $gw.Replace('other-brief', '[removed]'), $utf)
python -m traceveil audit --brief @opts --candidate "$d/sent.md"
if ($LASTEXITCODE -ne 3) { throw '应先补齐原文' }
python -m traceveil audit --brief @opts --candidate "$d/wrong.md"
if ($LASTEXITCODE -ne 1) { throw '未定位跨组冲突' }
[IO.File]::WriteAllText("$d/g.jsonl", $gw, $utf)
python -m traceveil audit --brief @opts --candidate "$d/sent.md"
if ($LASTEXITCODE -ne 0) { throw '恢复失败' }
```

第一份原文的第 2 行被改成占位符，旧摘要应提示 `S1#2`。再看改过关联的副本，应同时看到 `S1#1` 的关联冲突和 `S1#2` 的缺口。恢复时使用最初保存的可信合成原文。

## 先写答案，再运行两版程序

[用例](../../tools/roundtrip_cases.py)在首次执行前写定输入、目标状态和预期答案行。五来源场景含两组服务、相同 ID、应用记录排在网关之前以及重试。另两组检验整数与字符串 ID、直接因果异常链和多个日志里重复的点分导入名。[测量程序](../../tools/roundtrip_bench.py)先检查用例指纹，再执行命令行入口。它核对判定、指定的行列和缺口、摘要答案、是否留下文件、原件是否保持不变，以及回复报告有无越过核验范围。

| 预期 | 项数 | [上版试用包](roundtrip-bench-before.json) | [修订版](roundtrip-bench.json) |
| --- | ---: | --- | --- |
| 通过 | 12 | 12 通过 | 12 通过 |
| 拦截 | 26 | 15 拦截，11 转人工 | 26 拦截 |
| 输入错误 | 2 | 2 输入错误 | 2 输入错误 |
| 人工复核 | 16 | 13 转人工，3 通过 | 16 转人工 |

- 3 项误放行都是格式边界。1 项回复的表行含尾部空白共 8193 字符，另外 2 项把多条引用一起放在同一对反引号内。三份表里填写的事实都正确，不能说成发现三次错误诊断。
- 11 项原来已停止放行，却没有区分可确认的冲突和仍缺的证据。5 项涉及跨组或自引用，2 项是重复关联，3 项是无效行或位置，1 项是整数与字符串 ID 混用。每次调用只计一次。
- 两版均未误拦 12 份应通过的输入，均无前置失败。带反引号的单个数字、名称和逐条引用仍可核验。512 行与 8192 字符的边界值也在测试中。

本组共 56 次合成检查，跨入口复用了原文。旧包首次运行后，用例参与了修正，现属公开回归。它们不能代替独立用户试用、正式保留集或真实模型错误率。模型调用次数为 0。

| 记录 | SHA-256 |
| --- | --- |
| 规范化输入与预期 | `649d071950b8f1558a76ec64206a54ea9b721a4988ff69d4bf50ee9ac4055d92` |
| 上版 Windows 试用 ZIP | `e3bc16ba0f20002e2ae2d859b234d95b3ce702a29373651d9788d7d06fd23008` |
| 上版包内 wheel | `e5d818ebc3683cff60d4bb6ef58edfc25268114584d042a54700f54e36558b66` |

## 复跑和检查报告

```powershell
$env:PYTHONPATH = Join-Path $PWD 'src'
$result = Join-Path $env:TEMP ('tv-roundtrip-' + [guid]::NewGuid().ToString('N') + '.json')
python -m tools.roundtrip_bench --out $result
if ($LASTEXITCODE -ne 0) { throw '检查逐项记录中的 expected、actual 和 unmet' }
python -m unittest discover -s tests -p test_roundtrip_bench.py
```

复跑旧包时，在空白虚拟环境中离线安装指纹相符的 wheel。只将 `tools/__init__.py`、`tools/roundtrip_bench.py` 和 `tools/roundtrip_cases.py` 按原目录结构复制到新的空目录。在该目录清除当前进程的 `PYTHONPATH`，使用该虚拟环境的解释器执行 `python -B -s -m tools.roundtrip_bench --out before.json`。旧版应返回 1，逐项记录可与上表旧版 JSON 对照。当前版验收要求 `mismatches` 和 `not_reached` 均为 0。
