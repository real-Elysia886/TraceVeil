# 多个服务复用请求 ID 时如何排障

两个服务都把当天的第一条请求记为同一个 ID。网关都返回 502，服务甲留有两条诊断，服务乙只有一条。如果直接按 ID 查，两个请求都会连到三条应用记录。本例通过文件分组保留 3 个有依据的关联。

## 从合成数据试一次

在源码仓库根目录运行 PowerShell。使用新文件名，避免覆盖已有结果。

```powershell
$env:PYTHONPATH = Join-Path $PWD 'src'
$d = 'examples/grouped_http'
$inputs = @('--source', "$d/alpha-gateway.jsonl", '--source', "$d/alpha-app.jsonl",
            '--source', "$d/beta-gateway.jsonl", '--source', "$d/beta-app.jsonl",
            '--status', '502', '--layout', "$d/layout.json")
python -m traceveil brief @inputs --out grouped.md
python -m traceveil audit --brief @inputs --candidate grouped.md
Get-Content -LiteralPath grouped.md -Encoding UTF8
```

| 请求记录 | 应用记录 | 事件 | 代码行 |
| --- | --- | --- | ---: |
| S1#1 | S2#1 | `TimeoutError` | 42 |
| S1#1 | S2#2 | `ReadTimeout` | 43 |
| S3#1 | S4#1 | `ValueError` | 88 |

把[配置文件](../../examples/grouped_http/layout.json)复制到新位置，在副本中把 `groups` 改成 `[1, 2, 2, 1]`，再用新配置复验原先的 `grouped.md`。此时两个网关仍然总共关联三条记录，指向却已交换，复验会失败。删去 `groups` 则按同一来源组关联，会得到六条答案。**软件无法替你判断真实业务边界。** 首次配置时应先用一组已知答案检查文件顺序和组号。

## 写自己的字段配置

```json
{
  "format": "traceveil-http-layout-v1",
  "request_fields": ["trace.id", "request.id"],
  "status_field": "http.status_code",
  "event_field": "error.type",
  "line_field": "code.lineno",
  "groups": [1, 1, 2, 2]
}
```

- `format` 必填，其他项至少填写一个。默认请求字段是 `request_id` 或 `req`，其余默认是 `status`、`event`、`line`。每条记录必须恰好有一个请求标识，整数和同形字符串互不匹配。
- `trace.id` 可以匹配 `{"trace":{"id":"…"}}` 或 `{"trace.id":"…"}`。同一行同时满足两种写法就停止，值相同也不例外。不推断字段，不展开数组。
- `groups` 依次对应各个 `--source`。只关联相同组号的文件，同一文件中的不同记录也能关联。省略时全部共享。显式填写时每个文件都要有一个 1 到 5 的整数，可重复。若同一文件混排多个互不相干的标识空间，请先按业务来源拆分。
- 配置文件上限 8 KiB，最多 8 个备选标识字段。键路径最多 8 段、192 个字符。每段最长 64 个字符，首字符允许英文字母、下划线和 `@`，后续还允许数字、短横线。路径不能重复或互相包含。已知凭据字段不允许映射到诊断列。
- 在 `prepare`、`disclose`、`brief`、`audit`、`explain` 以及带原文的 `replay` 中，`--layout` 都配合 HTTP 查询使用。只提供一份显式的本地文件。配置不会写进分享内容。保留原始输入顺序、配置和查询，才能复验相同的业务问题。
- 桌面端在“AI / Issue 摘要”中选择字段配置。仅当前窗口的摘要使用此配置。切换语言或复验已保存的摘要时沿用内存中的同一份配置，磁盘文件更新后需要重新选择。恢复默认会重新核验。故障示例与 Python 缺包查询不使用该选项。

标识相同只说明满足所选关联规则。它不能证明时间顺序、根因、业务身份或其他请求从未重用过该标识。
