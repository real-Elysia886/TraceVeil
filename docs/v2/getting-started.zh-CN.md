# TraceVeil V2 快速开始与冷启动复现指南

想先动手，可按[90 秒核对一份排障回复](90s-walkthrough.zh-CN.md)操作。Windows 试用包可直接按[桌面说明](trial.zh-CN.md)体验。自有日志的操作方式见[排障摘要与合成反例演示](handoff.zh-CN.md)和[核对事实表与引用](reply.zh-CN.md)。

> 本机已在 Windows 和 WSL2 的 Ubuntu 24.04 环境用 Python 3.11 与 3.13 复现源码冷启动。尚未验证 macOS、本轮改动的远程 CI 或独立第三方首次试用。演示与回归仅使用包内公开合成数据，不联网、不读取真实日志或剪贴板。

## 1. 一条命令看懂“同样命中一条，为什么还是错的”

在源码根目录（或按公开清单复制出的干净副本目录）运行，无需依赖原始开发路径、无需安装第三方依赖：

### Windows PowerShell（Python 3.11+）

```powershell
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONPATH = Join-Path $PWD 'src'
py -3.13 -m traceveil demo
```

### POSIX Shell（Ubuntu 已在 WSL2 验证，macOS 未测）

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/src" python3 -m traceveil demo
```

预期将看到四组离线合成结果对照（退出码 `0`）：

1. `uniform_mask`（统一打码）：命中 `A1+A2`（2 条，错误合并），旧验证器 `FAIL`
2. `per_file_alias`（分文件独立改名）：命中 `empty`（0 条，关联断开），旧验证器 `FAIL`
3. `swapped_app_alias`（仅交换应用别名）：命中 `A2`（1 条，`RetryOK` 第 88 行 — **与真值同数量 `1 == 1`，但找错了请求**），旧验证器 `FAIL`
4. `consistent_alias`（跨文件一致改名）：命中 `A1`（1 条，唯一精确命中 `(G1,A1,TimeoutError,42)`），旧验证器 `PASS`

如需机器可读摘要，追加 `--json`：

```powershell
py -3.13 -m traceveil demo --json
```

## 2. 验证干净副本冷启动与旧命令兼容

```powershell
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONPATH = Join-Path $PWD 'src'
python -m tools.coldstart .
py -3.13 -m unittest discover -s tests -p test_v2_01_03_compat.py -v
```

`tools.coldstart` 会按 `tools.manifest` 的显式公开允许清单将文件复制到空临时目录、移除原 `PYTHONPATH` 后校验模块导入位置、离线 `demo` 与兼容回归，并在输出中明确列出实际验证环境、未验证平台和第三方试用待确认状态。

## 3. 公开边界与隐私承诺

- 所有处理在本机离线完成，默认不联网、无遥测、不自动保存草稿。
- 演示数据全部为纯合成测试串（不含真实密钥、真实日志或真实用户路径）。
- 参与反馈或提交 Issue 时，请使用 [合成案例反馈模板](feedback-template.zh-CN.md)，**严禁粘贴真实凭据或生产日志**。

## 4. 欢迎参与的开放任务

以下独立任务适合外部贡献者直接认领（每项均需附合成正反例与本地测试输出）：

1. **独立 Linux / macOS 冷启动复现**：在 Linux 或 macOS 上运行 `tools.coldstart` 并回报环境与结果。
2. **Windows / POSIX 路径与中文用户名回归**：补充更多边界路径与同名文件消歧合成测试。
3. **Python 堆栈格式变体**：补充嵌套异常链、重复递归帧与不同编码下的纯合成堆栈样例。
4. **独立首次体验观察**：按 [五人试用记录空表](trial-log-template.zh-CN.md) 使用合成案例完成 90 秒上手记录（由参与者本人自愿提供，去标识保存）。
