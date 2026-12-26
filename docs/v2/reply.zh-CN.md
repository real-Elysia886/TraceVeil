# 收到回复后，逐项核对证据

发出脱敏摘要后，收到的分析可能引用对了记录，却把第 42 行说成第 88 行。TraceVeil 用本地原文重新核对发出的摘要，再检查回复中的事实表。它能指出冲突的回复行，并在原文中存在对应关系时给出位置。不会推断根因、执行命令、渲染回复中的 HTML 或联系模型。

## 在 Windows 桌面试一次

1. 打开工作台，选择“加载 504 合成示例”及“AI / Issue 摘要”。勾选“请对方按表回复”，等待摘要通过。核对将要分享的内容。
2. 点“核对回复…”，选“填入错行示例”，再点“核对表格”。第 3 行会标亮，`Line` 列的 88 会单独突出显示，引用为 `S1#1->S2#1`。用摘要对照，代码行应是 42。
3. 切换“填入正确示例”并核对。再手动加一句根因推测，旧结论会失效。重新核对时只认可表内事实，整份回复需人工复核。
4. 真实使用时手动粘贴回复。示例按钮只为内置演示提供。若已保存发出的摘要，请选用相同原文顺序、查询、语言、字段配置及表格选项，点击“复验已有摘要”，再核对回复。复验使用读取时的文件快照，后续磁盘修改需要重新选择文件。通过复验不会让文件获得复制权限。

编辑回复、切换输入、改动策略和重新生成摘要都会让旧结论失效。示例使用合成文本。实际回复可能包含敏感信息，请在私密环境下打开窗口。系统剪贴板历史由操作系统管理。

## 从仓库运行

在仓库根目录执行。以下三个回复来自手写样例，输出文件名须未被使用。最后两个命令按设计返回非零退出码。

```powershell
$env:PYTHONPATH = Join-Path $PWD 'src'
python -m traceveil brief --demo --ask-table --out to-maintainer.md
python -m traceveil audit --brief --demo --ask-table --candidate to-maintainer.md --reply examples/replies/verified.md
python -m traceveil audit --brief --demo --ask-table --candidate to-maintainer.md --reply examples/replies/wrong-line.md
python -m traceveil audit --brief --demo --ask-table --candidate to-maintainer.md --reply examples/replies/extra-text.md
```

| 回复 | 退出码 | 读法 |
| --- | ---: | --- |
| [表内事实一致](../../examples/replies/verified.md) | 0 | `reply_verified` 表示分组、数量和每条关联吻合 |
| [引用位置正确，代码行错误](../../examples/replies/wrong-line.md) | 1 | `reply_fact_mismatch` 指向回复第 3 行和 `S1#1->S2#1` |
| [表内一致，另有无依据的推断](../../examples/replies/extra-text.md) | 3 | `reply_unverified_text` 表示仅表内一致，表外文字未经核实 |

输入不可读、非法 UTF-8 或超限返回 2。上游摘要验证失败时先处理 `brief_not_verified` 及 `brief_issue`。其他格式不完整、缺少唯一表头或无法解释的内容通常返回 3。仅有表头和分隔行的空表漏掉了全部证据，返回 1。审计报告中的 `reply_line` 是回复文件的物理行，`brief_reference` 是原始输入坐标，`Line` 是应用代码行。

`--ask-table` 只更换摘要中的固定问题。已发出的普通摘要仍然可以配合 `--reply` 复核事实表，复验时保持原生成选项。`--reply -` 可以从标准输入读取，原文、摘要和回复合计只能有一个标准输入。原文为自有文件时，删掉 `--demo`，两端均传入相同的 `--source`、`--status` 或 `--allow-module`、语言和可选的 `--layout` 等选项。详见[摘要操作](handoff.zh-CN.md)和[分组示例](http-layout.zh-CN.md)。

可以定位具体列时，`reply_columns` 列出需要检查的表头，例如 `["Event", "Line"]`。引用无效时仅指出 `Evidence` 列，不回显对方提交的陌生引用。缺少整行、摘要未通过或无法判断列时省略这个字段。中文终端在支持相应编码时直接显示修正提示。重定向或管道保留 ASCII 转义的 JSON，可用 `ConvertFrom-Json` 读取。`--lang en` 会同时切换摘要和命令行报告提示的语言，复验时须与生成时一致。

### 区分原文缺口和回复错误

出现 `brief_not_verified` 时，先读 `brief_issue`、`source_issue` 和 `next_step`。原文不完整时，`S1#2` 指第一份原始输入的第 2 行。此时 `checked_references` 为 0，`reply_line` 和 `brief_reference` 为空。按[缺少证据时怎样恢复](handoff.zh-CN.md#缺少证据时怎样恢复)补齐原文，先复验当时发出的文件。如果需要重新生成并发送摘要，应再核对针对这份新摘要的回复。

## 事实表的约定

HTTP 用事件和代码行分组。`Requests` 统计该组中不同的网关记录位置。每条请求到应用的关联都要单独引用一次。下面是仅用于解释重试的例子，两条应用记录对应同一条网关记录。不能从位置数量推断独立用户数或受影响的业务请求总数。

```markdown
| HTTP | Event | Line | Requests | Evidence |
| --- | --- | --- | --- | --- |
| 504 | TimeoutError | 42 | 1 | S1#1->S2#1, S1#1->S2#2 |
```

缺包异常按授权的导入名分组。相同名称的每个异常位置都必须出现，安装包名和修复建议不在核对范围内。

```markdown
| Module | Occurrences | Evidence |
| --- | --- | --- |
| requests | 2 | S1#4, S2#4 |
```

- 要求一个完整表格。表头、大小写、列序和两端竖线固定。分隔线每列至少三个横线，可带对齐冒号。行和同组引用允许重排，引用之间用英文逗号，箭头可写 `->` 或 `→`。名称、数字或单条引用可分别加一对反引号。不要用一对反引号包住多条引用。
- 回复支持 UTF-8、可选 BOM 和 LF 或 CRLF，最大 64 KiB、512 行，单个表行最多 8192 字符，包括两端的空格和制表符，换行符不计入。摘要仍须保持原字节。每份摘要最多包含 100 条答案。
- 采用窄格式解析，无通用 Markdown 渲染，也不核对自由文本。即使只有一句“谢谢”或代码围栏附在表格外也会转人工复核。只有退出码 0 可用于自动接受**表内事实**。`root_cause_verified` 和 `recommendations_verified` 始终为假。此检查不证明回复来源、摘要确实被送达或接收者身份。

当原文缺口与已知关联冲突并存时，`source_issue` 保留缺口，`brief_conflict` 给出已确认的问题。先复验发出的摘要，查看[跨服务示例和格式边界实测](roundtrip-bench.zh-CN.md)。

## 合成对照实验

在仓库根目录设置 `PYTHONPATH` 后执行 `python -m tools.reply_bench --out local-replies.json`。程序使用与[分享对照实验](handoff-bench.zh-CN.md)相同的八组 HTTP 合成数据，按 SQLite 联结结果独立构造正确事实表，再依照预先定义的改动形成错误或需复核的回复。真值生成不读取 TraceVeil 生成的摘要。命令将逐例对比期望和实际退出码，任何差异均使进程返回 1。[逐例结果](reply-bench.json)含输入和回复的 SHA-256、判定及原因。[实验源码](../../tools/reply_bench.py)列出了全部变体。

| 构造类别 | 份数 | 引用总数相同 | 引用组合及重复次数相同 | 通过 | 拦截 | 转人工 | 输入错误 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 正确表格及等价写法 | 16 | 16 | 16 | 16 | 0 | 0 | 0 |
| 事实冲突、增删或错联 | 61 | 42 | 34 | 0 | 61 | 0 | 0 |
| 无表格或表外说明 | 16 | 8 | 8 | 0 | 0 | 16 | 0 |

八组各改状态码、行号、事件、请求数、引用位置、重复引用或整组删除，得到 56 份冲突。两组还能互换事实对应的整组引用，三组还能删掉同组中的一条证据，合计 61 份。前两列匹配条件直接对构造时的引用计数和多重集求值，不能视作外部工具的实测结果。

实验未调用任何模型。这些定向用例检验既定约束，不能估计真实模型的错误率、自由文本可核验率或实际用户的成功率。后续试用应单独记录首次完成时间、需要修改格式的次数、复验结果和用户对核验范围的理解。
