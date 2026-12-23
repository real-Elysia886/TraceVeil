# Rust JSONL and privacy-scan experiments

This directory contains reproducible, synthetic experiments. It does not add a
Rust import to TraceVeil's production modules. The repository's default Python
installation remains standard-library only.

The JSONL probe compares Python and Rust aggregate counts, exact per-ID counts,
compact row projections, and complete Python-object conversion. Every timed Rust
result is checked against an independent Python result on the locked 1 MiB
fixture. The object-conversion route is also passed through the existing Python
disclosure adapter and independently audited from source text. A separate
experiment sends production-derived sensitive targets and final candidate text
through the current Python matcher and a Rust Aho-Corasick matcher. Python keeps
the boundary and category policy in both cases.

The probe accepts a duplicate-key record that TraceVeil rejects. It also omits
TraceVeil's error-coordinate contract, source spans, and policy decisions. The
valid-sample equality checks do not establish full parser equivalence.

## Reproduce on Windows

Use Python 3.11 or newer and a Rust toolchain. The commands below use the common
Python 3.13 install location. Adjust `Python313` when using another installed
minor version. Set the Python directory on `PATH` so Rust test executables can
find the interpreter DLL.

```powershell
$pythonDir = Join-Path ([Environment]::GetFolderPath("LocalApplicationData")) "Programs\Python\Python313"
$env:PYO3_PYTHON = Join-Path $pythonDir "python.exe"
$env:PATH = "$pythonDir;$env:PATH"
Remove-Item Env:PYO3_BUILD_EXTENSION_MODULE -ErrorAction SilentlyContinue
cargo fmt --manifest-path research/rust_jsonl_probe/Cargo.toml -- --check
cargo test --release --manifest-path research/rust_jsonl_probe/Cargo.toml
$env:PYO3_BUILD_EXTENSION_MODULE = "1"
cargo build --release --manifest-path research/rust_jsonl_probe/Cargo.toml
Remove-Item Env:PYO3_BUILD_EXTENSION_MODULE
python research/rust_jsonl_probe/benchmark.py
python research/disclosure_pipeline_benchmark.py
```

A separate probe wheel can be built with Maturin 1.17.0.

```powershell
$env:PYO3_BUILD_EXTENSION_MODULE = "1"
uvx maturin build --manifest-path research/rust_jsonl_probe/Cargo.toml --release --locked --out research/rust_jsonl_probe/target/wheels
```

The probe wheel was installed into an isolated Python 3.13 environment with
`pip install --no-index --no-deps`. The native `.pyd` loaded successfully and
its wheel metadata had no Python runtime requirements. This validates the probe
artifact on Windows. It does not validate integration into a TraceVeil wheel.

## Locked 1 MiB parser comparison

The sample is 1,048,731 bytes with 5,059 gateway records and 5,059 application
records. The combined SHA-256 is
`b157de7cf5d97966189d4bcbf13d6405933c841c348d92334a43b37b731b21b9`. Twenty
interleaved rounds were run on Windows 11 with Python 3.13.2.

| Work | Python median ms | Rust median ms | Rust call shape |
| --- | ---: | ---: | --- |
| Aggregate parse | 32.595 | 7.966 | two PyO3 calls |
| Aggregate parse | 32.595 | 8.204 | one batched PyO3 call |
| Per-ID index | 25.660 | 11.913 | two PyO3 calls |
| Per-ID index | 25.660 | 12.099 | one batched PyO3 call |
| Five-field projection | 23.094 | 11.048 | two PyO3 calls, Python objects returned |
| Five-field projection | 23.094 | 11.478 | one batched PyO3 call, Python objects returned |
| Full object parse and conversion | 44.742 | 12.677 | two PyO3 calls |
| Full object parse and conversion | 44.742 | 13.035 | one batched PyO3 call |
| Production adapter, spans disabled | — | 200.405 | Python adapter, both sources |
| Production adapter, spans enabled | — | 315.140 | Python adapter, both sources |

The full-object Rust route preserved candidate bytes on the locked fixture. The
Rust aggregate and projection primitives show parser headroom. Batching two
sources did not improve the Rust numbers. Adapter timing ranges were wide, so
the lower span-enabled median does not establish a speed advantage.

## Privacy text matcher

The production candidate path supplied 10,121 non-short targets and two text
views totalling 177,991 UTF-8 bytes. The Python matcher returned zero residual
targets for the clean candidate and one target for an added synthetic residual.
Rust `aho-corasick` returned the same raw pattern IDs in both cases, and Python
then applied the existing category and boundary checks.

| Route | Median ms | Range ms |
| --- | ---: | ---: |
| Python `_TargetAutomaton` | 6.050 | 20.865 |
| Rust Aho-Corasick plus FFI and Python policy | 11.812 | 4.575 |

The Rust route copied patterns and text across FFI, built the automaton, returned
pattern IDs, then ran Python policy checks. It was slower on this production-
derived workload. This test included overlapping patterns, duplicate pattern
values, and Unicode in the Rust unit tests.

## End-to-end disclose comparison

`research/disclosure_pipeline_benchmark.py` compares the former six-adapter
pipeline, Python adapter reuse, and experimental Rust decoding for the
1 MiB/506-answer fixture. Each route independently reparses the complete source
for audit. All three produced identical candidate bytes in the equality check.

| Route | Median ms | Min-to-max ms | Adapters per run | JSON decode calls |
| --- | ---: | ---: | ---: | ---: |
| Former Python path | 1,183.263 | 848.860–1,361.520 | 6 | 30,354 Python calls |
| Python generation reuse | 989.021 | 759.465–1,207.156 | 4 | 20,236 Python calls |
| Rust generation parse, Python audit | 1,011.006 | 681.133–1,138.830 | 4 | 1 Rust batch plus 10,118 Python calls |

The generation-only reuse comparison saved a median 98.676 ms in 10 of 12
paired rounds. The Rust route beat Python reuse in 8 of 12 paired rounds, while
its overall median was 21.985 ms slower. The observed ranges are too wide to
attribute a stable end-to-end gain to Rust.

One isolated child process per route reported Windows peak working sets of
53.938 MiB for the former Python path, 54.098 MiB for Python reuse, and 53.988
MiB for Rust generation parsing. This is one memory observation per route.

The same script also builds a dense-retry sample near 1 MiB. It has 9,149 rows
per source and 10,000 answers from 100 repeated gateway and 100 repeated app
records. The Rust and Python candidate bytes were identical at 34,885 bytes.
Two separate six-round paired batches disagreed on which route was faster. The
first favored Python reuse by a median 15.668 ms, with Rust faster in 3 of 6
rounds. The second favored Rust by 167.265 ms, with Rust faster in 4 of 6
rounds. Their overlapping ranges and reversed results do not support a stable
Rust gain.

## Decision

The earlier request-index-only experiment supported a narrow conclusion about
request counting. It did not support rejecting Rust across the project. The
broader parser and matcher tests now show a more specific result. Rust parses
the selected fixture faster, yet the full object conversion adds only a small
absolute saving to a path dominated by Python policy and independent privacy
audit. Text scanning was slower after FFI costs. The parser still differs on
duplicate keys.

No production extension was added. The 2.3 generation path first removes
redundant Python adaptation. Its private plan helper returns invocation-local
adapters for projection only. The independent audit reads and adapts the
original sources again. This removes generation-side work without sharing the
generator's cached result as audit truth.

The research probe remains tracked under `research/` so the results can be
reproduced. The compiled module and wheel stay ignored. A production migration
would need exact parser contract parity, stable full-CLI savings beyond the
observed noise, and an optional installation path that leaves the base wheel
Python-only.
