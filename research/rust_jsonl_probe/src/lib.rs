use aho_corasick::{AhoCorasickBuilder, MatchKind};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString};
use serde_json::Value;
use std::collections::HashMap;

fn python_value(py: Python<'_>, value: &Value) -> PyResult<Py<PyAny>> {
    match value {
        Value::Null => Ok(py.None()),
        Value::Bool(value) => Ok(PyBool::new(py, *value).to_owned().into_any().unbind()),
        Value::Number(value) => {
            if let Some(value) = value.as_i64() {
                Ok(PyInt::new(py, value).into_any().unbind())
            } else if let Some(value) = value.as_u64() {
                Ok(PyInt::new(py, value).into_any().unbind())
            } else if let Some(value) = value.as_f64() {
                Ok(PyFloat::new(py, value).into_any().unbind())
            } else {
                Err(pyo3::exceptions::PyValueError::new_err(
                    "number cannot be represented as a Python scalar",
                ))
            }
        }
        Value::String(value) => Ok(PyString::new(py, value).into_any().unbind()),
        Value::Array(values) => {
            let output = PyList::empty(py);
            for value in values {
                output.append(python_value(py, value)?)?;
            }
            Ok(output.into_any().unbind())
        }
        Value::Object(values) => {
            let output = PyDict::new(py);
            for (key, value) in values {
                output.set_item(key, python_value(py, value)?)?;
            }
            Ok(output.into_any().unbind())
        }
    }
}

fn python_physical_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut characters = text.char_indices().peekable();
    while let Some((index, character)) = characters.next() {
        let is_boundary = matches!(
            character,
            '\n' | '\r'
                | '\u{000b}'
                | '\u{000c}'
                | '\u{001c}'
                | '\u{001d}'
                | '\u{001e}'
                | '\u{0085}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if !is_boundary {
            continue;
        }
        let mut end = index + character.len_utf8();
        if character == '\r' && characters.peek().is_some_and(|(_, next)| *next == '\n') {
            let (next_index, next_character) = characters.next().unwrap();
            end = next_index + next_character.len_utf8();
        }
        lines.push(&text[start..end]);
        start = end;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

fn parse_objects_as_python(py: Python<'_>, text: &str) -> PyResult<Vec<Py<PyAny>>> {
    let mut output = Vec::new();
    for line in python_physical_lines(text) {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            return Err(pyo3::exceptions::PyValueError::new_err("invalid_json"));
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))?;
        if !value.is_object() {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "request JSONL record is not an object",
            ));
        }
        output.push(python_value(py, &value)?);
    }
    Ok(output)
}

/// Parse valid request JSONL in one Rust call and return compact aggregate facts.
/// This probe intentionally exposes no product policy and is not a production parser.
#[pyfunction]
fn parse_request_jsonl(text: &str) -> PyResult<(usize, usize, usize, usize, usize)> {
    let mut records = 0usize;
    let mut status_504 = 0usize;
    let mut request_ids = 0usize;
    let mut nonempty_text_values = 0usize;
    let mut bytes_scanned = 0usize;
    for line in text.split_inclusive(['\n']) {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))?;
        let object = value.as_object().ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("request JSONL record is not an object")
        })?;
        records += 1;
        if object.get("status").and_then(Value::as_i64) == Some(504) {
            status_504 += 1;
        }
        if object
            .get("request_id")
            .or_else(|| object.get("req"))
            .is_some_and(|value| value.is_string() || value.is_i64())
        {
            request_ids += 1;
        }
        nonempty_text_values += object
            .values()
            .filter(|value| value.as_str().is_some_and(|text| !text.trim().is_empty()))
            .count();
        bytes_scanned += line.len();
    }
    Ok((
        records,
        status_504,
        request_ids,
        nonempty_text_values,
        bytes_scanned,
    ))
}

#[pyfunction]
fn parse_sources_batch(texts: Vec<String>) -> PyResult<Vec<(usize, usize, usize, usize, usize)>> {
    texts.iter().map(|text| parse_request_jsonl(text)).collect()
}

/// Parse JSONL and return complete Python dicts for adapter-layer measurements.
/// This includes every nested value but does not implement TraceVeil policy.
#[pyfunction]
fn parse_sources_to_python(py: Python<'_>, texts: Vec<String>) -> PyResult<Vec<Vec<Py<PyAny>>>> {
    texts
        .iter()
        .map(|text| parse_objects_as_python(py, text))
        .collect()
}

/// Return every pattern ID that occurs in each text, including overlaps.
/// Callers keep ownership of policy-specific boundary and case checks.
#[pyfunction]
fn match_pattern_indices_batch(
    patterns: Vec<String>,
    texts: Vec<String>,
) -> PyResult<Vec<Vec<usize>>> {
    if patterns.iter().any(String::is_empty) {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "empty_pattern_not_supported",
        ));
    }
    if patterns.is_empty() {
        return Ok(vec![Vec::new(); texts.len()]);
    }
    let matcher = AhoCorasickBuilder::new()
        .match_kind(MatchKind::Standard)
        .build(&patterns)
        .map_err(|_| pyo3::exceptions::PyValueError::new_err("pattern_search_build_failed"))?;
    Ok(texts
        .iter()
        .map(|text| {
            let mut found = vec![false; patterns.len()];
            for matched in matcher.find_overlapping_iter(text) {
                found[matched.pattern().as_usize()] = true;
            }
            found
                .into_iter()
                .enumerate()
                .filter_map(|(index, found)| found.then_some(index))
                .collect()
        })
        .collect())
}

/// Parse and build a request-ID/status index, retaining duplicate multiplicity.
#[pyfunction]
fn index_request_jsonl(text: &str) -> PyResult<(usize, usize, Vec<(String, usize)>)> {
    let mut statuses = 0usize;
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut records = 0usize;
    for line in text.split_inclusive(['\n']) {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))?;
        let object = value.as_object().ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("request JSONL record is not an object")
        })?;
        records += 1;
        if object.get("status").and_then(Value::as_i64) == Some(504) {
            statuses += 1;
        }
        if let Some(id) = object
            .get("request_id")
            .or_else(|| object.get("req"))
            .and_then(Value::as_str)
        {
            *index.entry(id.to_owned()).or_default() += 1;
        }
    }
    let mut counts: Vec<_> = index.into_iter().collect();
    counts.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok((records, statuses, counts))
}

#[pyfunction]
fn index_sources_batch(texts: Vec<String>) -> PyResult<Vec<(usize, usize, Vec<(String, usize)>)>> {
    texts.iter().map(|text| index_request_jsonl(text)).collect()
}

/// Parse request lines and convert a compact top-level projection back to Python.
/// This measures realistic FFI result construction without implementing policy.
#[pyfunction]
fn extract_request_fields(
    text: &str,
) -> PyResult<
    Vec<(
        usize,
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<i64>,
    )>,
> {
    let mut output = Vec::new();
    for (line_index, line) in text.split_inclusive(['\n']).enumerate() {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))?;
        let object = value.as_object().ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("request JSONL record is not an object")
        })?;
        let request = object
            .get("request_id")
            .or_else(|| object.get("req"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let status = object.get("status").and_then(Value::as_i64);
        let event = object
            .get("event")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let record_line = object.get("line").and_then(Value::as_i64);
        output.push((line_index + 1, request, status, event, record_line));
    }
    Ok(output)
}

#[pyfunction]
fn extract_sources_batch(
    texts: Vec<String>,
) -> PyResult<
    Vec<
        Vec<(
            usize,
            Option<String>,
            Option<i64>,
            Option<String>,
            Option<i64>,
        )>,
    >,
> {
    texts
        .iter()
        .map(|text| extract_request_fields(text))
        .collect()
}

#[pymodule]
fn traceveil_rust_jsonl_probe(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(parse_request_jsonl, m)?)?;
    m.add_function(wrap_pyfunction!(parse_sources_batch, m)?)?;
    m.add_function(wrap_pyfunction!(parse_sources_to_python, m)?)?;
    m.add_function(wrap_pyfunction!(match_pattern_indices_batch, m)?)?;
    m.add_function(wrap_pyfunction!(index_request_jsonl, m)?)?;
    m.add_function(wrap_pyfunction!(index_sources_batch, m)?)?;
    m.add_function(wrap_pyfunction!(extract_request_fields, m)?)?;
    m.add_function(wrap_pyfunction!(extract_sources_batch, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        extract_request_fields, index_request_jsonl, parse_request_jsonl, python_physical_lines,
        AhoCorasickBuilder, MatchKind,
    };

    #[test]
    fn parses_request_records_and_preserves_duplicate_index_counts() {
        let text = "{\"request_id\":\"r-1\",\"status\":504,\"event\":\"é\",\"line\":42}\n{\"req\":\"r-1\",\"status\":200}\n";
        let byte_count: usize = text.lines().map(str::len).sum();
        assert_eq!(parse_request_jsonl(text).unwrap(), (2, 1, 2, 3, byte_count));
        assert_eq!(
            index_request_jsonl(text).unwrap(),
            (2, 1, vec![("r-1".into(), 2)])
        );
        assert_eq!(
            extract_request_fields(text).unwrap()[0],
            (1, Some("r-1".into()), Some(504), Some("é".into()), Some(42))
        );
    }

    #[test]
    fn rejects_malformed_json() {
        assert!(parse_request_jsonl("{bad}\n").is_err());
    }

    #[test]
    fn probe_does_not_enforce_strict_duplicate_key_contract() {
        // serde_json::Value accepts duplicate names. TraceVeil's strict Python
        // adapter rejects them, so this is not a drop-in parser.
        assert!(
            parse_request_jsonl("{\"request_id\":\"first\",\"request_id\":\"second\"}\n").is_ok()
        );
    }

    #[test]
    fn full_object_line_splitting_matches_python_boundaries() {
        assert_eq!(
            python_physical_lines("one\r\ntwo\rthree\u{2028}four\n"),
            vec!["one\r\n", "two\r", "three\u{2028}", "four\n"]
        );
        assert!(python_physical_lines("").is_empty());
    }

    #[test]
    fn aho_search_preserves_overlapping_and_duplicate_pattern_ids() {
        let patterns = ["aba", "ba", "β", "aba"];
        let matcher = AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .build(patterns)
            .unwrap();
        let mut found = [false; 4];
        for matched in matcher.find_overlapping_iter("ababa β") {
            found[matched.pattern().as_usize()] = true;
        }
        assert_eq!(found, [true, true, true, true]);
    }
}
