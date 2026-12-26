use pyo3::prelude::*;
use std::collections::HashMap;

fn count_504_matches_impl(
    gateway_ids: &[String],
    statuses: &[i32],
    app_ids: &[String],
) -> Result<usize, &'static str> {
    if gateway_ids.len() != statuses.len() {
        return Err("gateway length mismatch");
    }
    let mut app_counts: HashMap<&str, usize> = HashMap::new();
    for id in app_ids {
        *app_counts.entry(id.as_str()).or_insert(0) += 1;
    }
    Ok(gateway_ids
        .iter()
        .zip(statuses)
        .filter(|(_, status)| **status == 504)
        .map(|(id, _)| app_counts.get(id.as_str()).copied().unwrap_or(0))
        .sum())
}

#[pyfunction]
fn count_504_matches(
    gateway_ids: Vec<String>,
    statuses: Vec<i32>,
    app_ids: Vec<String>,
) -> PyResult<usize> {
    count_504_matches_impl(&gateway_ids, &statuses, &app_ids)
        .map_err(pyo3::exceptions::PyValueError::new_err)
}

#[pymodule]
fn traceveil_rust_join_probe(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(count_504_matches, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::count_504_matches_impl;

    #[test]
    fn preserves_duplicate_application_rows() {
        let result = count_504_matches_impl(
            &["a".into(), "a".into(), "b".into()],
            &[504, 504, 200],
            &["a".into(), "a".into(), "b".into()],
        )
        .expect("valid probe input");
        assert_eq!(result, 4);
    }

    #[test]
    fn rejects_mismatched_gateway_columns() {
        assert!(count_504_matches_impl(&["a".into()], &[], &[]).is_err());
    }
}
