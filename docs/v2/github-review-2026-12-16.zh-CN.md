# GitHub 首次建仓前只读审查（2026-12-16）

本次工作依据第一轮交接报告检查应用源码、测试、文档与发布范围。应用源码和已有测试保持原样；修改范围限于 README、GitHub Actions、Git 忽略规则与本审查记录。父任务 `task-20261216-195257-db2p` 继续由 `human:launcher` 持有。

## 已复现的限制

### 短请求 ID 在自由文本中可能漏检

隐私验证器为降低误报，对短请求 ID 采用结构化字段比较。将原始短 ID 放回分享候选的 `question` 自由文本，可能仍返回 `zero_residuals` 和退出码 `0`。这意味着通过状态不足以保证短标识已经从所有自由文本消失。

下面是纯合成、纯内存复现，可在源码环境中执行：

```python
import json
from traceveil.v2.ingest import read_sources, paste_input
from traceveil.v2.contracts import InputKind, EnvelopeFormat
from traceveil.v2.service import prepare_candidate, audit_candidate

sources = read_sources([
    paste_input('{"request_id":"ab","status":504}\n',
                declared_kind=InputKind.REQUEST_JSONL),
    paste_input('{"req":"ab","event":"TimeoutError","line":42}\n',
                declared_kind=InputKind.REQUEST_JSONL),
])
prepared = prepare_candidate(sources, envelope_format=EnvelopeFormat.JSONL)
lines = prepared.snapshot.payload_bytes.decode().splitlines()
header = json.loads(lines[0])
header["question"] = "original request was ab"
lines[0] = json.dumps(header)
audited = audit_candidate(sources, ("\n".join(lines) + "\n").encode())
print(prepared.exit_code, audited.exit_code, audited.report.privacy.reason_codes)
```

实测结果：`0 0 ('zero_residuals',)`，候选仍包含原始短 ID `ab`。相关实现为 [`verify_privacy.py`](../../src/traceveil/v2/verify_privacy.py) 中的短值目标选择、问题文本扫描与结构化字段比较。后续应明确区分已检查的字段和未覆盖的短值自由文本，或增加有上下文的短值核验；本次不修源码。

### Traceback 折叠重复超过 500 时静默截断

[`adapter_traceback.py`](../../src/traceveil/v2/adapter_traceback.py) 解析 `[Previous line repeated N more times]` 时，将展开重复数限制为 500。合成输入中单帧再重复 501 次，应表示 502 帧，当前解析得到 501 帧，且准备流程仍可报告通过。生成与核验复用同一适配器，因此独立核验不能识别该共同截断。

这会影响极深递归的重复次数证据。后续应对超上限重复计数返回覆盖不足状态，或保留符号化计数并独立比较；本次不修源码。

## CI 与公开仓库范围

原有 `.github/workflows/ci.yml` 仅运行本地镜像脚本，其中单元测试部分是 61 个旧版与兼容测试。首次公开仓库工作流补充全量 `unittest discover`、任务图检查、手动触发与每格摘要归档，保留 Ubuntu / Windows × Python 3.11 / 3.13 矩阵。

CI 提前安装 `setuptools>=77.0.3`、`wheel`、`build`，供离线无隔离打包测试使用。Actions 引用固定提交。工作流仅读取仓库，不自动发布安装包，也不解锁正式冻结评测。矩阵实际结果以仓库 Actions 运行记录为准。

首次提交排除 `.concord/`、协作会话归档、编辑器状态、`artifacts/`、缓存、虚拟环境和本地启动台说明。`docs/v2/dual.zh-CN.md` 保留，因为任务图工具及其测试会读取其中的分工表。早期 `manifest.py` 的白名单是冷启动实验边界，不能代替整个 GitHub 仓库的文件清单。

## 证据解释

- 第一轮 319 项全量测试通过，是现有合成案例覆盖范围内的证据；不排除本次发现的新边界。
- 第一轮性能、Windows 桌面及候选哈希保留为历史记录。README 会进入 wheel 元数据，本次文档更新后的候选哈希应重新生成。
- 本次不执行真实日志试验、外部用户采纳统计、正式冻结评测或安装包签名。

## 首次远端运行发现的环境问题

首次 Actions 运行中，Ubuntu / Python 3.11 与 3.13 全部通过；Windows 两组出现相同失败。日志定位到两项环境差异：

1. Windows checkout 的默认换行转换将冻结分享样例改成 CRLF，触发最终字节一致性断言，并连带阻止 demo、包核查与全链路验收。仓库增加 `.gitattributes`，统一文本 checkout 为 LF。
2. Windows runner 的默认 TEMP 包含 8.3 用户目录别名，测试中的临时目录与 `Path.resolve()` 后的长路径不一致。工作流将 TEMP / TMP 指向解析后的 runner 临时根目录。

这两项调整限于 Git 与 CI 配置，未修改应用源码、已有测试、冻结样例或断言，也未跳过失败测试。
