# TraceVeil V2 · 10 分钟课堂复现实验（`V2-07-02`）

本实验仅使用公开 CLI 与合成样例，**无需联网**，可在 10 分钟内复现“等量错配”及 `0 / 1 / 2 / 3` 四类退出码。

> 说明：远端 CI 平台与外部课堂实际复现次数默认**未知（unverified）**，须待外部参与者填写 [独立复现回执空表](reproduction-receipt-template.zh-CN.md) 后如实统计。

## 实验步骤

1. **步骤 1（2 分钟）· 复现等量错配（退出码 `0`）**
   ```powershell
   python -m traceveil demo
   ```
   观察：同样只命中 1 条记录，但 `swapped_app_alias` 指向错误的 `A2 第 88 行`，而 `consistent_alias` 指向真正的 `A1 第 42 行`。

2. **步骤 2（2 分钟）· 生成并通过独立核验（退出码 `0`，允许进入导出）**
   ```powershell
   python -m traceveil prepare --source gateway.jsonl --source app.jsonl --kind request-jsonl --format markdown --out share.md
   python -m traceveil audit --source gateway.jsonl --source app.jsonl --kind request-jsonl --candidate share.md --profile request
   ```

3. **步骤 3（2 分钟）· 篡改行号 `42 -> 88`（退出码 `1`，阻断导出）**
   仅将 `share.md` 中 `"line":42` 改为 `"line":88` 保存为 `share_bad_line.md`，运行 `traceveil audit ... --candidate share_bad_line.md` → 退出码 `1`。

4. **步骤 4（2 分钟）· 损坏编码（退出码 `2`，阻断导出）**
   传入非法 UTF-8 字节文件 `bad_utf8.md` 运行 `traceveil audit ... --candidate bad_utf8.md` → 退出码 `2`。

5. **步骤 5（2 分钟）· 删去 A1 或未知文本（退出码 `3`，阻断导出并要求复核）**
   删除 `share.md` 中 `source=2,record=1` 记录保存为 `share_dropped.md`，运行 `traceveil audit ... --candidate share_dropped.md` → 退出码 `3`。
