# TraceVeil V2 第一轮双端开发全链路验收与交接文档（V2-09-03）

本文件记录 TraceVeil V2 第一轮（`0.1.0` 基线兼容扩展）在**干净本地副本**中的全链路验收步骤、本机实测结论、已知剩余风险、证据缺口以及须由项目负责人人工确认的外部事项。完成本交接**不会**自动触发 Git 提交、签名、上传或对外发布。

## 1. 交付版本与验收入口

- **声明版本**：`0.1.0`（与 [`pyproject.toml`](../../pyproject.toml)、[`__init__.py`](../../src/traceveil/__init__.py) 与 [`cli.py`](../../src/traceveil/cli.py) 一致；零第三方运行时依赖）。
- **干净副本全链路验收入口**：[`final_acceptance.py`](../../src/traceveil/v2/final_acceptance.py)
- **可独立复跑的验收命令**（不依赖作者开发目录）：

```powershell
$env:PYTHONPATH = (Join-Path $PWD 'src')
$env:PYTHONDONTWRITEBYTECODE = '1'

# 1) 干净副本全链路自动验收（旧 0.1.0 接口 + demo + request/traceback prepare->audit + 篡改拦截 + 第三方未知文本报 3 + dev 基准 + V2-08-02 包核查）
py -3.13 -m traceveil.v2.final_acceptance

# 2) Windows 桌面独立产物构建与空目录真机窗口冒烟（V2-04-10）
py -3.13 scripts/build_windows_desktop.py --smoke

# 3) 本地任务图与全量回归测试
py -3.13 scripts/v2_tasks.py check
py -3.13 -m unittest discover -s tests -q
```

## 2. 本机实测验证矩阵

| 验收项 | 覆盖范围 | 预期退出码 | 本机实测边界 |
| --- | --- | --- | --- |
| 旧版 0.1.0 兼容 | `transform` + `verify`（[`sysmon.before.jsonl`](../../examples/sysmon.before.jsonl) + [`sysmon.json`](../../schemas/sysmon.json)） | `0`（`issue_count = 0`） | 已验证（Windows Python 3.13） |
| 离线 504 演示 | `traceveil demo --json` | `0`（`status = PASS`） | 已验证（Windows Python 3.13） |
| 核心任务 A（请求关联 JSONL） | `prepare --out` → `audit`；人工回灌合成凭据篡改候选 | 正常 `0`；篡改 `1` | 已验证（无已知严重误放行） |
| 核心任务 B（Python Traceback） | `prepare --out` → `audit`（清除合成凭据与本机路径） | `0` | 已验证 |
| 独立审计第三方未知文本 | 合法但无信封的第三方文本 `audit` | `3`（需人工复核，不误放行） | 已验证 |
| 合成基准开发集（A–E） | `traceveil bench --suite dev --seed 20261216`（60 组合成样本） | `0`（完成率 100%、残留 0%、误放行 0、精确匹配 100%） | 已验证（仅合成开发集） |
| 独立 wheel 与包内容核查 | [`package_audit.py`](../../src/traceveil/v2/package_audit.py) 双次重建 + 隔离安装 + 7 步冒烟 + 篡改归档拦截 | `0`（篡改归档拒绝） | 已验证（Windows Python 3.13 CLI） |
| Windows 桌面真机冒烟 | [`build_windows_desktop.py`](../../scripts/build_windows_desktop.py) `--smoke`（独立 `traceveil-desktop.exe` 空目录启动、真 Tk 窗口、修订失效、清空退出） | `0`（零剪贴板读取、零开发路径、零残留写） | 已验证（Windows 11 Python 3.13.2） |

## 3. 已验证与未验证平台

- **已验证平台**：Windows 11 + Python 3.13.2（本地 CLI、离线 wheel、PyInstaller 6.12.0 Windows 桌面真机 Tk 冒烟）。
- **未验证平台**：Linux（本地与远端 CI）、macOS（本地与远端 CI）、Python 3.11、以及桌面非 Windows 形态（均未在本机实测，不宣称通过）。

## 4. 已知剩余风险（诚实单列）

1. **1 MiB 大日志耗时仍高于 2.0s 目标**：`V2-07-04` 通过 Aho-Corasick 自动机与 `O(G+A)` 哈希连接将 1 MiB 合成请求日志从 >60s 超时线性化至实测 **9.90 s**，峰值工作集 **71.35 MiB**（满足 <= 200 MiB 内存预算），但受纯标准库逐行正则常数因子影响尚未压到 2.0 s 以内；下一轮如需达标可优化热路径词法扫描与编译正则复用。
2. **跨平台兼容性未实测**：CI 配置（`.github/workflows/ci.yml`）与本地镜像已就绪，但 Linux/macOS 与 Python 3.11 须在对应 runner 上实跑确认。
3. **Windows 桌面产物未签名**：`V2-04-10` 产物为未签名本地可复现构建，仅限本地验证与离线演示。

## 5. 证据缺口与须负责人人工确认事项

以下事项超出本地自动工程验证边界，**未伪造、未自动执行**，请项目负责人在下一轮按需人工核验：

1. **正式冻结评测集（Official Frozen Split）**：`--suite release` 默认硬锁定，本轮仅验证 mock manifest 与拒绝逻辑，未跑正式冻结结果。
2. **真实外部第三方工具实跑**：`V2-06-08` 已提供隔离适配器与对比协议，但尚未在本机安装并实跑外部第三方脱敏工具。
3. **外部用户采纳与独立复现回执**：所有现有统计均为本地合成实验室数据，不含任何真实外部用户或维护者采纳背书。
4. **Git 提交、远端仓库与赛事/外发回执**：负责人须自行审阅工作区改动后执行首次 Git 提交、绑定公开仓库、准备报名/学校/评审回执并决定是否推送或触发远端 CI。
