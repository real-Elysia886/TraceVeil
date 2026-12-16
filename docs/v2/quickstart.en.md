# TraceVeil V2 Quickstart (English)

Local-only sanitization and independent final-byte verification for bug-report logs. Zero network calls, zero telemetry, zero automatic clipboard reads.

## 1. Choose Your Execution Path (Explicitly Separated)

- **Source-Tree Path (verified on Windows Python 3.13)**:
  Run directly from a clean checkout with `PYTHONPATH=<repo>/src`:
  ```powershell
  $env:PYTHONPATH = "<repo>\src"
  py -3.13 -m traceveil demo
  ```
- **Verified Installed Package Path (wheel / `pip install`)**:
  After installing a locally built wheel into a clean virtual environment (see `V2-04-07`), invoke the installed package outside any source tree:
  ```powershell
  python -m traceveil --version
  python -m traceveil demo
  ```
  > Note: Linux/macOS runtime verification and external user trials remain `unverified` until measured directly on those platforms.

## 2. 90-Second First-Run Check (One Pass + One Blocked)

1. **Offline 504 correlation demo (synthetic data)**:
   ```powershell
   python -m traceveil demo
   ```
   Expected: exit code `0`, showing why uniform masking (`A1+A2`), per-file aliasing (`empty`), and equal-count swapped aliasing (`A2 line 88`) mislead debugging while consistent aliasing isolates `A1 line 42`.

2. **Prepare & independently audit a verified candidate (SUCCESS -> exit 0)**:
   ```powershell
   python -m traceveil prepare --source gateway.jsonl --source app.jsonl --kind request-jsonl --format markdown --out share.md
   python -m traceveil audit --source gateway.jsonl --source app.jsonl --kind request-jsonl --candidate share.md --profile request
   ```
   Expected: both commands exit `0` with `format: "traceveil-v2-report-v1"`, zero secrets/paths in `share.md`, and `exit_code: 0`.

3. **Observe a confirmed block on final-byte mutation (BLOCKED -> exit 1)**:
   Mutate `"line":42` to `"line":88` inside `share.md` (creating `share_mutated.md`), then run independent audit:
   ```powershell
   python -m traceveil audit --source gateway.jsonl --source app.jsonl --kind request-jsonl --candidate share_mutated.md --profile request
   ```
   Expected: exit code `1` (`utility.status == "fail"`, `diagnostic_field_mismatch` + `query_504_mismatch`), proving verification checks final bytes without trusting the generator.
