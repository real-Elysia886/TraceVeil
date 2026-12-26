# TraceVeil · 90 秒核对一份排障回复

一条 504 只命中一条记录。对方也引用了这条记录，却说故障在第 88 行。下面用内置合成样例复现。只需 Python 3.11 或更新版本和 PowerShell，无需准备日志、联网或访问模型。

## 选择运行方式

- **源码路径**　从仓库根目录打开 PowerShell，先执行 `$env:PYTHONPATH = Join-Path $PWD 'src'`。后续可以切换到空目录，保留当前终端。
- **已验证安装路径**　启用已安装 TraceVeil 的虚拟环境，从任意空目录运行。Windows 试用包的安装方式见[随包说明](trial.zh-CN.md)。
- **免安装桌面体验**　已有 Windows 包时可直接按[桌面演示](trial.zh-CN.md#用桌面程序复验)操作。没有 Python 也能核对回复。

## 前 45 秒，先看原文支持什么答案

在新的空目录中运行。`sample.md` 是唯一需要创建的文件。已有同名文件时换新目录，原文件会保留。

```powershell
python -m traceveil demo
python -m traceveil brief --demo --ask-table --lang zh --out sample.md
python -m traceveil audit --brief --demo --ask-table --lang zh --candidate sample.md
```

三个命令都应返回 0。打开 `sample.md`，确认 504 对应 `S1#1` 与 `S2#1`，事件为 `TimeoutError`，代码行为 42。摘要中的位置指向原始日志，行号 42 指向代码。仅分享手动核准的摘要，终端报告留在本机。

## 后 45 秒，先核对错行，再核对更正

复制整段到同一个 PowerShell 窗口。下方两次命令分别读取一份模拟回复。`--reply -` 表示从管道读取。

```powershell
$reply = @'
| HTTP | Event | Line | Requests | Evidence |
| --- | --- | --- | --- | --- |
| 504 | TimeoutError | 88 | 1 | S1#1->S2#1 |
'@
$reply | python -m traceveil audit --brief --demo --ask-table --lang zh --candidate sample.md --reply -
$reply.Replace('| 88 |', '| 42 |') | python -m traceveil audit --brief --demo --ask-table --lang zh --candidate sample.md --reply -
```

第一次返回 **1**。`reply_fact_mismatch` 指向回复第 3 行，`reply_columns` 指出 `Line` 列，引用 `S1#1->S2#1` 有效，但 88 与代码行 42 冲突。第二次只改正了行号，返回 **0** 和 `reply_verified`。两次操作都没有改写 `sample.md`。通过只说明表内事实吻合，根因、建议和分享权限仍需人工判断。

想继续试验，可在修正后的表格末尾另起一行写一句推测。预期返回 **3**，表格以外的内容需要人工判断。参见[事实表、回复样例与核验边界](reply.zh-CN.md)。
