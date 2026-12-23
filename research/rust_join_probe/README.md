# Rust Join Probe

This crate is a research-only PyO3 probe for the fixed typed HTTP 504 join. It
accepts already-parsed request IDs and statuses, preserves duplicate application
rows, and returns only a match count. It does not parse JSON, select disclosure
fields, perform privacy checks, or decide whether a candidate may be shared.

The production package does not depend on this crate. The Python implementation
remains the source of business policy and independent audit truth.

## Reproduce

On Windows, point PyO3 at an installed interpreter before building

```powershell
$env:PYO3_PYTHON = 'C:\Path\to\python.exe'
cargo test --release
```

The two unit tests cover duplicate multiplicity and the column-length error.
The checked-in Python experiment in `research/min_disclosure_experiment.py`
measures the cross-language call and conversion overhead against the indexed
Python baseline.
