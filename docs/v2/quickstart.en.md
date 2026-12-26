# TraceVeil V2 Quickstart (English)

Local-only sanitization and independent final-byte verification for bug-report logs. Zero network calls, zero telemetry, zero automatic clipboard reads.

## When a request ID is missing

A privacy scan can find no sensitive value in a nil UUID, yet that value cannot link two records. HTTP workflows stop for review (exit 3) on blank strings, nil UUIDs, `-`, `N/A`, `null`, `none`, `[removed]` and `[redacted]`. TraceVeil matches these placeholders case-insensitively after trimming. Real IDs retain their exact value. Integer 0 and string `"0"` are distinct. Load the original files with their real request IDs locally. Replacing a valid alias in a candidate with a placeholder fails verification (exit 1).

## Verify a reply against the original evidence

After the source setup below, try these commands from the repository root. The supplied replies are synthetic. No model access is needed.

```bash
python -m traceveil brief --demo --lang en --ask-table --out handoff.md
python -m traceveil audit --brief --demo --lang en --ask-table --candidate handoff.md --reply examples/replies/verified.md
```

Try `wrong-line.md` to get exit 1 at reply line 3 or `extra-text.md` to get exit 3 for unverified prose. Exit 0 confirms the grouped counts and citations in a single Markdown table. For HTTP, count distinct gateway positions per event and code line, then cite every gateway-to-application pair. For Python, count every exception per approved import name. The verifier never certifies a root cause or recommendation. Use `--reply -` for standard input. See the [format and synthetic evaluation](reply.zh-CN.md).

Wrap each name, number or individual citation in backticks if needed. Keep commas outside the backticks. The 8192-character row limit includes surrounding spaces and tabs. A missing original ID can coexist with a provable cross-service conflict. See the [worked example and 56 checks](roundtrip-bench.zh-CN.md).

## Try a diagnostic brief

For nested request logs, see the [local layout](../../examples/grouped_http/layout.json). Pass `--layout FILE --status 502` and the four sample files in order (alpha gateway, alpha app, beta gateway, beta app), each with its own `--source`. Repeat the options during verification. The groups keep reused IDs separate. Three answers remain, including one retry. Omitting grouping would give six. Check your own service boundaries before relying on this rule.

For the offline interactive walkthrough, run `python -m tools.handoff_lab --out traceveil-lab.html` from the source checkout with `PYTHONPATH=src` and open the new file. The walkthrough uses fixed synthetic inputs and measured results. Choose English under the brief, download it, then verify its exact bytes with the installed CLI. The walkthrough generator and experiment report live in the source checkout.

After installation or the source setup below, run these commands in an empty directory. They need no credentials or model access.

```bash
python -m traceveil brief --demo --lang en --out example.md
python -m traceveil audit --brief --demo --lang en --candidate example.md
python -m traceveil explain --demo --replay-out replay.json
python -m traceveil replay replay.json --demo --status 504
```

Open `example.md` to review the actual share. The JSON printed to the console stays local. The third command deliberately detects a wrong join and returns 1. The last command checks both variants of a synthetic three-row example, compares it with the local example and returns 0 when they agree. Try `--status 200` on the last command only. The file still replays, but its structure differs from the newly selected case and the command returns 1.

With your own aligned logs, pass `--source full.jsonl --candidate edited.jsonl --status 504` instead of the demo options to both `explain` and `replay`. The new packet preserves relative file grouping, ordering, ID types and whether diagnostic values agree. Review this structure before sharing. A matching packet cannot prove source identity or attribute a cause.

For real logs replace `--demo` in both brief commands with `--source gateway.jsonl --source app.jsonl --status 504` or `--source traceback.txt --allow-module requests`. Inspect all names and positions before sharing. Keep the same source order, permissions, language, UTF-8 encoding and LF endings. No brief is exported for incomplete evidence, unapproved events or modules, or more than 100 answers.

## 1. Choose an environment

- **Source-Tree Path**. In PowerShell at the repository root, run `$env:PYTHONPATH = Join-Path $PWD 'src'`. Keep that shell open when changing to a fresh folder. On Linux use `export PYTHONPATH="$PWD/src"` from the checkout root.
- **Verified Installed Package Path**. Activate a virtual environment containing the installed wheel, then open an empty folder outside the checkout.

Local source checks covered Windows and Ubuntu 24.04 in WSL2 with Python 3.11 and 3.13. Native macOS, hosted CI for these changes and independent user trials remain unverified.

## 2. Check a cited answer in 90 seconds

Use PowerShell with Python 3.11 or later. You need no log files, network service or model. Start in a folder without `sample.md`. The sample is synthetic.

```powershell
python -m traceveil demo
python -m traceveil brief --demo --ask-table --lang en --out sample.md
python -m traceveil audit --brief --demo --ask-table --lang en --candidate sample.md
```

All three commands should exit 0. Open `sample.md` to see the evidence. The gateway and application positions are `S1#1` and `S2#1`. The exception is `TimeoutError` on code line 42. The local report stays on your machine.

Paste this whole block into the same PowerShell session. The first reply cites the correct pair but reports line 88. The second changes just that cell. Both commands read the reply from standard input.

```powershell
$reply = @'
| HTTP | Event | Line | Requests | Evidence |
| --- | --- | --- | --- | --- |
| 504 | TimeoutError | 88 | 1 | S1#1->S2#1 |
'@
$reply | python -m traceveil audit --brief --demo --ask-table --lang en --candidate sample.md --reply -
$reply.Replace('| 88 |', '| 42 |') | python -m traceveil audit --brief --demo --ask-table --lang en --candidate sample.md --reply -
```

The first check exits **1** with `reply_fact_mismatch` at reply line 3. The `reply_columns` field identifies `Line`. With `--lang en`, both the brief and the next step are in English. The second exits **0** with `reply_verified`. The original brief remains unchanged. Exit 0 covers only the table. A root cause, proposed remedy or sharing decision still needs human review.
