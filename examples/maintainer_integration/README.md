# Maintainer Integration Example (Opt-In, Offline Only)

This standalone example uses **only** TraceVeil's public CLI (`python -m traceveil prepare` and `python -m traceveil audit`). It does not require access to the TraceVeil source tree once TraceVeil is installed.

## Usage

```powershell
python prepare_bug_report.py --source "logs/gateway.jsonl" --source "logs/app.jsonl" --kind request-jsonl --profile request --out "bug note.md"
```

## User Review & Disable Controls

- **Visual Review Required**: `prepare_bug_report.py` writes a local Markdown file only when both `prepare` and independent `audit` return exit `0`. It never opens network connections or creates issues automatically.
- **Blocked / Review / Error**: On exit `1`, `2`, or `3`, only the safe JSON summary is printed and **no** submittable Markdown file is written.
- **Disable Completely**: Pass `--disabled` or set `TRACEVEIL_DISABLE_HELPER=1`.
- **Cancel**: Pass `--cancel` to exit without creating any file.
