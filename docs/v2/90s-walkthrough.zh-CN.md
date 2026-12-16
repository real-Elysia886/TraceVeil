# TraceVeil V2 · 90 秒首次体验脚本（中文）

本脚本仅使用本地合成样例，不联网、不读取剪贴板、不修改现有文件。

## 路径区分（明确分开）

- **源码路径（当前已于 Windows Python 3.13 实测）**：设置 `PYTHONPATH=<仓库>\src` 后通过 `py -3.13 -m traceveil ...` 运行。
- **已验证安装路径（干净环境安装本地 wheel 后）**：脱离源码目录直接运行 `python -m traceveil ...`（以 `V2-04-07` 实测为准；Linux/macOS 尚未实测则保持“未核验”）。

## 90 秒操作步骤（1 次成功 + 1 次阻断）

1. **离线 504 错配演示（0—30 秒）**：
   ```powershell
   python -m traceveil demo
   ```
   预期退出码 `0`，直观展示等量错配（`A2 第 88 行`）与一致别名（`A1 第 42 行`）差异。

2. **生成并独立核验可分享文件（30—60 秒，成功示例 -> 退出码 0）**：
   ```powershell
   python -m traceveil prepare --source gateway.jsonl --source app.jsonl --kind request-jsonl --format markdown --out share.md
   python -m traceveil audit --source gateway.jsonl --source app.jsonl --kind request-jsonl --candidate share.md --profile request
   ```
   预期均返回退出码 `0`，输出 `traceveil-v2-report-v1` 报告，且 `share.md` 不含凭据、本机路径与原始请求号。

3. **仅改最终候选字节触发独立拦截（60—90 秒，阻断示例 -> 退出码 1）**：
   将 `share.md` 中 `"line":42` 改为 `"line":88` 另存为 `share_mutated.md` 后独立核验：
   ```powershell
   python -m traceveil audit --source gateway.jsonl --source app.jsonl --kind request-jsonl --candidate share_mutated.md --profile request
   ```
   预期返回退出码 `1`（`utility.status = "fail"`，报 `diagnostic_field_mismatch` 与 `query_504_mismatch`），确认阻断生效且不泄露原值。
