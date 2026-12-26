# 从报错到可复查的排障摘要

在本机手动选择输入，先确定收件人需要回答的问题。只有未改动的已核验文件才适合进入下一步人工复核。工具不会访问模型、上传日志、创建 Issue 或自动读取剪贴板。

## 三分钟演示

在源码仓库根目录设置 `PYTHONPATH=src`，用 `python -m tools.handoff_lab --out traceveil-lab.html` 生成单文件演示。双击打开后无需服务器或网络。网页只展示固定样例，无法加载私人日志。独立安装的 wheel 包含命令行核验器。生成演示页还需要仓库中的工具、模板和[实验数据](handoff-bench.json)。

1. 选择 HTTP 504，比较交换别名后的第 88 行与原先的第 42 行。切换到 HTTP 200，再选共享别名，查看修正后的来源位置。
2. 下载中英文摘要，按页面提示用本机安装的命令行复验。选择“改错行号”可以查看预先执行的拒绝结果。页面只提供通过复验的摘要下载。
3. 切换到逐例结果，选“相同诊断，不同位置”，观察事件和代码行相同的两条记录仍有可能被混淆。切换到“改动后复验”，分别查看明确拦截与待复核数量。

4. 在“有引用，结论就可靠吗？”里切换行号错误、引用位置错误、附加推断和事实吻合。下载模拟回复与对应的原始摘要，按页面命令[核对回复](reply.zh-CN.md)。

### 命令行复现

以下命令用包内合成材料，可在安装后的任意空目录中运行。从仓库运行时先在 PowerShell 设置 `$env:PYTHONPATH = Join-Path $PWD 'src'`。每次使用新的输出文件名。

```powershell
python -m traceveil brief --demo --out sample-504.md
Get-Content -LiteralPath sample-504.md -Encoding utf8
python -m traceveil audit --brief --demo --candidate sample-504.md
python -m traceveil explain --demo --replay-out example.json
python -m traceveil replay example.json --demo --status 504
```

1. 前两条产品命令验证摘要能定位 `TimeoutError` 第 42 行。将 `--status 200` 同时加到生成与复验命令可切换查询，应该看到 `RetryOK` 第 88 行。
2. `explain --demo` 使用相同两份日志，交换应用端别名。原文与候选各命中一次，应用记录却由 `S2#1` 变成 `S2#2`。此命令预期返回 1，表示完整核验拦截。它仅在发现可重放的等数错联时创建合成文件。
3. `replay` 可以离开原文所在目录运行。正确复现时，`swapped.exit_code` 为 1，`corrected.exit_code` 为 0，`reproduced` 为 true。加上 `--demo --status 504` 还会从包内样例重新提取反例，`local_check.matches_reduction` 为 true，命令本身返回 0。换成 200 去核对同一份反例时，结构不匹配，命令返回 1。

## 自己的 HTTP JSONL

把网关日志与应用日志放在明确选定的本地文件里。每个请求只能使用 `request_id` 或 `req` 之一，请求键为非空字符串或整数。`status` 和 `line` 采用整数，`event` 采用可公开的标识符。整数 42 与字符串 `"42"` 彼此独立。不同文件须共享同一请求 ID 命名空间。

```bash
python -m traceveil brief --source gateway.jsonl --source app.jsonl --status 502 --lang en --out incident.md
python -m traceveil audit --brief --source gateway.jsonl --source app.jsonl --status 502 --lang en --candidate incident.md
```

默认 `zh`。`--lang en` 仅切换分享文件的语言。`--demo` 不能与自有来源混用。目标状态的每条请求都必须能在另一条记录中找到事件和代码行，重复请求、同一文件中的不同记录和多对多匹配各自保留。查询表示相同请求 ID 的关联，时间先后、服务归属和根因需另证。

审批前请读懂每个事件名。内置公开事件见 [DEFAULT_EVENTS](../../src/traceveil/v2/brief.py)。特殊事件可在生成与复验时同时添加 `--allow-event CustomTimeout`。仅支持最长 96 个字符的 ASCII 标识符或点分标识符，不接受消息、路径、换行和 Markdown。不要批准私有类名或秘密。额外授权仍受原值检查约束。

## 自己的 Python 堆栈

```bash
python -m traceveil brief --source traceback.txt --allow-module requests --out missing.md
python -m traceveil audit --brief --source traceback.txt --allow-module requests --candidate missing.md
```

仅处理标准 Python traceback 中可识别的 `ModuleNotFoundError`。异常链包含多个缺失模块时重复提供 `--allow-module`，按完整名称精确匹配。一处未获授权就停止整份摘要。输出只列原始异常行的位置和导入名。无法据此推断正确的安装包名称或完整调用栈。

## Windows 日志和中文路径

默认读取严格 UTF-8。中文 Windows 的 Python 标准错误流重定向到文件时可能是 GBK，部分 PowerShell 版本会写带 BOM 的 UTF-16。已知来源编码时使用“按编码打开”，或在命令行对生成与复验指定相同的选项。

```bash
python -m traceveil brief --source traceback.txt --source-encoding gbk --allow-module requests --out missing-gbk.md
python -m traceveil audit --brief --source traceback.txt --source-encoding gbk --allow-module requests --candidate missing-gbk.md
```

- `--source-encoding` 作用于本次所有原始文件或标准输入，可选 `utf-8`、`gbk`、`gb18030`、`utf-8-sig` 和 `utf-16`。后两种必须有对应的 BOM。混合编码的文件可先分别在编辑器中确认，再用“新增粘贴来源”逐份输入。
- 转换只发生在本机内存中。解码后的文本必须能按原编码逐字节还原。行序、回车、换行和 Unicode 字符不变。可还原不代表选对编码，两个字符集可能都能解码同一串字节。请对照来源设置，必要时在安全环境下查看原文。
- 转换前和转换后分别执行 2 MiB 总量和 1 MiB 单行限制。内部字节数与位置依据 UTF-8 工作副本。原文件不会被覆盖。摘要、候选、回复和字段配置仍按各自的 UTF-8 约定读取。

## 桌面操作

运行 `python -m traceveil.v2.desktop_bundle`，明确选择文件或粘贴来源，再选择 HTTP 状态或缺包查询。点击“AI / Issue 摘要”会打开一个独立预览窗口。默认模式使用 HTTP 504。摘要只含固定问题，主窗口的自填标题不写入。在摘要窗口中可[显式选择字段和文件分组](http-layout.zh-CN.md)。已有手动遮盖或其他单独设置的会话策略请用完整核验流程。

- “新增粘贴来源”会打开独立的空白编辑区。取消保留原状态，确认后才会加入来源并撤销旧快照。第一份自有来源会替换演示。文件及粘贴合计最多 5 份。
- 语言切换时会撤销旧授权并重新核验。修改原文、标题或策略会使预览失效。复验已有文件时只显示结论，不直接提供复制功能。
- 复制会写入操作系统剪贴板，历史和同步可能保留文本。需要保持逐字节一致时请使用另存功能。用文本编辑器重新保存产生的 BOM 或 CRLF 会使复验失败。
- 复验依据是当前已加载的原文快照。如果磁盘原文在加载后被修改，请先重新载入。

## 查一份已有脱敏结果

```bash
python -m traceveil explain --source all.jsonl --candidate external.jsonl --status 504 --json --replay-out association.json
python -m traceveil replay association.json --source all.jsonl --candidate external.jsonl --status 504
python -m traceveil audit --source all.jsonl --kind request-jsonl --status 504 --candidate external.jsonl
```

`explain` 用于完整候选，支持原生完整格式，以及保持行序、可以对齐的第三方 JSONL。无显式坐标的第三方文件限单一来源。裁剪记录使用 `audit --disclosure`，排障摘要使用 `audit --brief`。本机诊断只展示坐标、变化类型和计数。退出码沿用完整核验结果，答案相同仍可能因隐私残留而返回 1。

`pair_delta` 区分两端位置和诊断均未变化、位置仍关联但事件或行号变化、关联消失、关联新增。原文命中数等于前两类加消失数，候选命中数等于前两类加新增数。多个变化同时出现时，首个示例不代表唯一原因。无法对齐时不推断具体错联。

反例提取仅支持同一网关的一条旧关联和一条新关联，要求全局命中数相同、各行状态和诊断内容未改写、选中记录职责单一。程序按原顺序取出三条记录，分别重建原文和候选中的请求相等关系。它会重放错联与修正版，并逐条试删，验证三条记录对这一次错联都有必要。该结论只针对指定关联变化。

`traceveil-replay-v2` 仅带合成值，内部查询统一为 HTTP 504。相对顺序、三个位置的文件分组、请求标识类型、诊断值是否相同仍会透露局部结构，导出后请人工检查。`replay` 也能读取旧版文件。默认只重放合成记录，无法验证其来源。传入原文、候选和查询后会额外比较本地新提取的结构。不同输入可能归纳为相同结构，不能由此证明来源身份、原始内容完全相同或上游工具有缺陷。

## 缺少证据时怎样恢复

例如有两条 504 请求，只有第一条能匹配。即使脱敏前后都能找到同一个答案，也无法确认第二条请求的情况。此时先检查原文，暂缓发送。以下坐标来自[可运行的回归样例](../../tests/test_evidence_guidance.py)。

| 看到的提示 | 先检查哪里 | 怎样恢复 |
| --- | --- | --- |
| `query_placeholder_request_id` 或 `brief_placeholder_request_id` | 定位到的原始请求 ID 只剩空白、全零 UUID 或约定占位符 | 重新载入保留真实关联键的可信原文。不要为两条日志填同一个虚构值。详见[判定与对照](evidence-bench.zh-CN.md) |
| `query_unmatched_request` 或 `brief_unmatched_request`，`S1#2` | 第一份输入第 2 行的网关请求 | 核对请求键类型和文件分组，补入同组应用记录。请求自身不能充当自己的应用记录 |
| `query_incomplete_event` 或 `brief_incomplete_event`，`S2#2` | 第二份输入第 2 行的应用记录 | 回到原始日志找回缺少的事件名或代码行，检查自定义字段路径。保留同一请求的其他重试 |
| `brief_module_not_approved`，`S1#9` | 第一份堆栈第 9 行的缺包异常 | 逐个核实完整导入名。只授权允许公开的名称。若无法公开，停止分享这份摘要 |

桌面端先重新载入或更正来源，重新生成并核验，确认预览、复制和另存恢复。命令行保留原始顺序与配置，重新执行生成命令，选择新文件名，再复验。不能从行号推测缺失的值。若未找到可信原始记录，保留待复核状态。

`explain --json` 和 `audit --brief --reply` 在发现上述原文问题时给出 `source_issue` 和 `next_step`。原文缺失时不会导出重放反例。若候选还改动了诊断值或关联，仍会报告明确冲突。摘要未通过时尚未评判对方的回复。

## 何时停止分享

| 退出码 | 含义与处理 |
| --- | --- |
| 0 | 选定检查通过。确认收件人有权查看事件名、行号、模块名和位置后再自行分享 |
| 1 | 发现不一致或隐私冲突。核对来源与最终文件，重新生成 |
| 2 | 参数、输入、文件或资源错误。核对选项、编码和新输出路径 |
| 3 | 证据不足。检查缺失日志、事件名和模块授权，避免只截取部分答案 |

摘要上限为 100 条答案、64 KiB。每条 HTTP 应用记录的代码行范围为 1 到 2,147,483,647。沿用单批最多 5 个输入，合计 2 MiB 的限制。原始坐标和重复次数可能暗示系统结构。固定格式限制了能进入摘要的文本，不能保证匿名性、消除所有间接泄露或约束外部模型的行为。
