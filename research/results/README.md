# TraceVeil 2.3 research results

These files are reproducible observations from the Windows 11 / CPython 3.13.2
working tree. They are evidence for engineering decisions, not product input
fixtures. Generated Rust build directories and external review bundles remain
ignored.

## Commands

```powershell
$env:PYTHONPATH = (Join-Path $PWD 'src')
py -3 research/rust_jsonl_probe/benchmark.py
py -3 research/matcher_pipeline_benchmark.py --matcher-stage
py -3 research/matcher_pipeline_benchmark.py --batch-1
py -3 research/matcher_pipeline_benchmark.py --batch-2
py -3 research/parser_cli_benchmark.py --batch-1
py -3 research/parser_cli_benchmark.py --batch-2
py -3 research/matcher_distribution_benchmark.py
py -3 research/matcher_distribution_benchmark.py --short-target-distribution
py -3 research/matcher_distribution_benchmark.py --boundary-retune
py -3 research/matcher_iteration_benchmark.py
py -3 research/short_target_threshold_benchmark.py
py -3 research/short_target_diversity_benchmark.py
py -3 research/matcher_pipeline_benchmark.py --short-id-1
py -3 research/matcher_pipeline_benchmark.py --short-id-2
```

The `P0/P1/R` files include exact input hashes, candidate hashes, per-round
timings, peak memory, and independent SQLite-backed candidate checks. `R` is an
isolated Rust injection used only for research. Production TraceVeil continues
to use the strict Python parser and privacy verifier.

`traceveil-matcher-boundary-retune.jsonl` records six balanced rounds for the
64/65-prefix comparison after the Python anchor-search threshold was raised.
The full distribution command also covers these cases along with other prefix
distributions and hit densities.

The near-limit UUID experiment was attempted with a 2,084,893-byte source
fixture and 14,000 records. On this Windows host a full six-round disclosure
run exceeded practical wall time before producing a complete batch. The
matcher-only distribution data covers 2 MiB text views and is the usable
near-limit evidence for that workload.

## Follow-up results

`traceveil-matcher-stage-final.jsonl` measures the current matcher on the locked
1 MiB sample and a size-preserving 5,063-prefix variant. At 177,991 UTF-8 view
bytes. On the zero-hit case, current Python medians were 5.0 ms for the
five-prefix sample and 62.3 ms for the diverse sample. Rust Aho-Corasick,
including PyO3 conversion and result IDs, measured 12.1 ms and 17.2 ms. Rust
remains a clear matcher-only win on the high-diversity sample and loses on the
locked sample.

`traceveil-matcher-iteration-final.jsonl` isolates the Python post-filter loop.
On the locked sample, iterating only possible hits reduced matcher time by
18–23% across zero, one, and 64 injected hits. On the diverse sample it changed
the result by roughly -1% to +4%, since prefix discovery dominates. The
candidate list is sorted so result order remains stable.

The short-target distribution exposed a second input-sensitive path. With
10,000 patterns and 178 KiB text, a direct search over 5,000 short targets took
about 163 ms for one hit and 167 ms for 64 hits. Grouping C-level `str.find`
calls by leading character reduced those cases to about 9–10 ms while keeping
the zero-hit case near 2.5–3 ms. At 10,000 distinct leading characters, a dense
all-target hit made grouped search slow again, so the final matcher lazily uses
a Python short-pattern automaton only when more than 512 distinct leading
characters are present in the current text. `traceveil-short-target-density-final.jsonl`
records this fallback comparison. These thresholds are measured heuristics for
this host and synthetic distribution.

`traceveil-matcher-short-final.jsonl` covers mixed short and long patterns.
For the 10,000-short-target, 178 KiB case, Python measured about 3.8 ms across
zero, one, and 64 hits. Rust measured about 8.6–8.8 ms. The threshold sweep is
in `traceveil-short-target-grouped-threshold-current.jsonl`.

The isolated full `disclose` command comparison uses 1,500 distinct three-
character Unicode request IDs, 3,000 source records, 1500 independently
verified answers, and a 135,393-byte source pair. Both six-round batches
validated candidate answers and passed the independent privacy audit. Python
medians were 423.783 ms and 405.017 ms. Rust-injected medians were 486.468 ms
and 437.356 ms. Python was faster in four of six paired rounds in both batches.
The larger long-ID high-diversity CLI sample still had mixed paired outcomes,
so the matcher-only Rust win does not establish stable command-level benefit.

After these changes, the full Windows 11 / CPython 3.13.2 unittest suite passed
837 tests. Ruff passed for `src`, `tests`, and `research`. The Rust probe was
used only in isolated research runs and was not added to the TraceVeil wheel.
