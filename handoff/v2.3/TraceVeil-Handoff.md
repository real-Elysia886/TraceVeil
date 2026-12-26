# TraceVeil 2.3 最终交接与演示

## 当前入口

产品基线为 `feature/v2.3-minimum-disclosure` 的 `52f2e052ed41eb79a8ad84b47074516b435b529e`。总包保留原审阅包的 Windows x64 试用包、源码包和离线演示，另附合并复验、异常链复跑和分角色试用模板。源码包中的 275 个文件与该提交对应文件逐一比对，264 个完全一致，11 个仅有换行差异。所有 `src/traceveil/` 文件逐字节一致。

从 Git 仓库接手时，可直接按仓库首页运行源码演示。下表中的 ZIP、网页、清单和完整证据位于本地总包。仓库只存放构建脚本、校验器与增补材料。

| 目的 | 入口 |
| --- | --- |
| 现场演示 | `TraceVeil-Lab.html`，只展示预先核验的合成案例 |
| Windows 试用 | `TraceVeil-Win64.zip`，解压后先读 `TraceVeil/先读我.md` |
| 源码复跑 | `TraceVeil-Source.zip`，解压后进入 `TraceVeil` |
| 只读校验 | `verify_handoff.py` |
| 参与者任务 | `trial/participant.md` |
| 观察员空表 | `trial/observer.md` |
| 重建总包 | Git 仓库的 `handoff/v2.3/build_handoff.py`，另需原审阅包 |

Python 包版本仍为 `0.1.0`。Windows 试用包和本交接包均未签名。案例与记录均为合成数据，不能据此推算生产准确率或外部采用情况。

## 先校验

完整解压到新目录，在解压后的 `TraceVeil-Final-20261226` 目录运行以下命令。此处应有 `SHA256SUMS.txt`，不要在 Git 源码目录运行这一步。

```powershell
py -3.13 -I -B .\verify_handoff.py
```

校验会核对清单列出的 40 个文件及清单本身是否齐全，再核对源码和 Windows 包，不启动包内程序。Windows ZIP SHA-256 为 `9e2f969d9f7533fa36011a2ea4fa23c146d0bdfc161dc2020fcf8a9317ffc87c`。

## 三分钟演示

1. 打开离线网页，选择 HTTP 504，在共享别名与交换别名之间切换。命中数都为 1，应用记录由 `S2#1` 变成 `S2#2`，排障行号由 42 变成 88。
2. 打开桌面程序的 504 合成示例，生成要求按表回复的摘要。原文、请求 ID、私有路径和本地报告留在本机。
3. 选择错行回复，核对后改正 `Line`，再次核对。表格外补充根因推测后，结果应转为人工复核。
4. 修改问题或来源，确认旧摘要授权失效。缺少原文时先补齐可信记录，再重新生成。

表格核验只证明列出事实和引用与本机原文一致。根因和修复建议仍需人工判断。

## 合并复验

- 旧版遇到 `-`、空白和 `[REDACTED]` 请求 ID 时错误生成两条关联。整合版的摘要、最小披露和完整生成均返回 3，且不导出局部答案。整数 `0` 和字符串 `"0"` 保持类型区分。详见 `evidence/integration/request-ids.json`。
- Windows Python 3.11 与从 Git 导出副本运行的 Python 3.13 各通过 969 项。冷启动复制 275 个公开文件，11 步离线演练通过。详见 `evidence/integration/`。
- 三组缺包异常链的 24 份合成回复全部符合预期，通过 3、拦截 12、复核 9。撤回授权时回复核对停止。详见 `evidence/module-evaluation/`。
- 证据 71 项、回复 93 项、复核 92 项、交接 56 项的复跑结果均与记录一致。93 份回复中，16 份通过、61 份被拦截、16 份转人工复核。

## 异常链复跑

脚本校验 Windows 包与 wheel 指纹，在临时虚拟环境中用 `pip --no-index --no-deps` 安装，检查摘要答案行、退出码、原因、核验范围和输入文件不变。结果写到总包外的新路径。

```powershell
$report = Join-Path $env:TEMP ('tv-modules-' + [guid]::NewGuid().ToString('N') + '.json')
py -3.13 -I -B .\evidence\module-evaluation\replay.py $report
```

预期显示 `OK 3 briefs, 24 replies matched`。结果 SHA-256 为 `efad967421d81027a852df9b31a2c666205cfa9ff01a4e0e8222914a876ddae4`。

## 试用边界

`trial/participant.md` 只提供给参与者，`trial/observer.md` 留给观察员。观察表是空白模板，尚无真实参与者数据。开始试用须取得同意。归档未包含外部留出集、正式报名凭据、签名发布或远端 CI 结果。后续 CI 请按提交号查看 GitHub Actions。

## 从旧包重建

从 Git 仓库根目录执行下面的命令，按提示输入原始 `TraceVeil-Review-20261226.zip` 的完整路径。原包可放在任意目录，SHA-256 应为 `a6f35ed29c4d8435bf58d27617589ffbbbb26ca275d0d0d1740223c12536edfd`。

```powershell
$review = Read-Host '原始审阅包完整路径'
$dest = Join-Path $env:TEMP ('tv-bundle-' + [guid]::NewGuid().ToString('N') + '.zip')
py -3.13 -I -B .\handoff\v2.3\build_handoff.py $review $dest
```

脚本核对旧包指纹，保留其中的产品交付件，添加仓库中的复验材料，在临时目录通过只读校验后才写出新总包。
