# TraceVeil 本地试用 · Windows x64

请完整解压到新文件夹。本包为未签名的开发版，演示数据全部为合成样例。桌面程序直接运行，命令行示例还需 Python 3.11 或更新版本。

## 先看一条看似正确的结果

双击 `TraceVeil-Lab.html`，无需联网。交换应用端的别名后，HTTP 504 仍然命中一条，代码行却从 42 变成了 88。切换到共享别名，观察连线和正确答案。下方可下载摘要、模拟回复和合成反例。网页仅展示预先核验的案例，不接收真实日志。

## 用桌面程序复验

1. 打开 `desktop\traceveil-desktop.exe`。保留同目录的 `_internal`。点击“加载 504 合成示例”，选择“AI / Issue 摘要”，勾选“请对方按表回复”。
2. 摘要中的 `S1#1 → S2#1` 表示第一份输入的第一条记录与第二份输入的第一条记录关联。42 是日志记载的代码行。
3. 点“核对回复…”，点“填入错行示例”和“核对表格”。回复第 3 行的引用正确，`Line` 列中高亮的 88 与原文冲突。换成正确示例再核对。最后在表格外追加一句根因推测，观察“需要复核”的原因。
4. 另存摘要，复制一份，把副本最后一行里的 42 改为 88。保留 UTF-8 无 BOM 与 LF 换行。分别“复验已有摘要”，前者应通过，副本应拦截。复验文件通过后可核对回复。要再次复制，请重新生成摘要。

桌面程序使用已加载的原文和字段配置。外部文件发生变化时，请重新加载并核验。输入缺少请求 ID 时，先按提示补齐可信原文。如果另一条记录的行号也被改动，程序会同时指出两处位置。

## 可选的命令行练习

在本文件所在目录打开 PowerShell。首次试用时创建独立环境。若已有 `.trial` 或 `sample.md`，请在新的解压目录运行。

```powershell
python -m venv .trial
$wheel = (Get-ChildItem -LiteralPath '.\cli' -Filter '*.whl' -File).FullName
.\.trial\Scripts\python.exe -m pip install --no-index --no-deps $wheel
.\.trial\Scripts\python.exe -m traceveil brief --demo --ask-table --out sample.md
.\.trial\Scripts\python.exe -m traceveil audit --brief --demo --ask-table --candidate sample.md --reply examples/replies/verified.md
.\.trial\Scripts\python.exe -m traceveil audit --brief --demo --ask-table --candidate sample.md --reply examples/replies/wrong-line.md
.\.trial\Scripts\python.exe -m traceveil audit --brief --demo --ask-table --candidate sample.md --reply examples/replies/extra-text.md
```

生成摘要应返回 0。三份回复依次返回 0（表内事实通过）、1（行号冲突）、3（表外内容需人工复核）。2 表示输入或运行错误。网页下载的普通摘要不含 `--ask-table`，请用页面提示的查询和语言复验。

### 试试两个服务共用同一个请求号

```powershell
$d = 'examples/grouped_http'
$inputs = @('--source', "$d/alpha-gateway.jsonl", '--source', "$d/alpha-app.jsonl",
            '--source', "$d/beta-gateway.jsonl", '--source', "$d/beta-app.jsonl",
            '--status', '502', '--layout', "$d/layout.json")
.\.trial\Scripts\python.exe -m traceveil brief @inputs --out grouped.md
.\.trial\Scripts\python.exe -m traceveil audit --brief @inputs --candidate grouped.md
```

两步均应返回 0，摘要应有 3 个答案。配置中的 `groups` 把前两份文件分在一起，后两份分在一起。取消分组会产生 6 个关联。服务边界与分享权限需要原文持有人确认。

如果提示回复格式无法核对，请先检查 `Evidence` 列。需要反引号时，每条引用单独标注，逗号放在外面。单行含空格和制表符最多 8192 字符。若原文缺口与跨组引用同时出现，先核对文件顺序和服务分组，再补齐可信原文。

## 适用范围

只有准备分享的摘要才适合发给对方。请把原文、字段配置、本地报告与文件路径留在本机。程序不会上传数据或调用模型。请在复制前人工确认事件名、模块名和代码行能否公开，操作系统的剪贴板历史可能保留内容。核验限于选定问题与事实表，无法判断根因、建议、身份或匿名程度。`checksums.sha256` 供检查解压文件完整性，来源仍需单独确认。包内 `licenses/windows-notices.md` 收录了运行时组件的说明和许可。
