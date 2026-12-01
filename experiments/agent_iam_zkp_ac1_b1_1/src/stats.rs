//! Descriptive statistics for B.1.1 pure setup measurements.

use std::collections::BTreeMap;
use std::fs;

#[derive(Clone, Debug)]
pub struct Description {
    pub n: usize,
    pub median: f64,
    pub min: f64,
    pub max: f64,
    pub range: f64,
    pub mean: f64,
    pub sample_stddev: f64,
    pub q1: f64,
    pub q3: f64,
    pub iqr: f64,
}

pub fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).expect("values must be finite"));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    }
}

pub fn describe(values: &[f64]) -> Description {
    assert!(!values.is_empty(), "description requires values");
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).expect("values must be finite"));
    let n = sorted.len();
    let min = sorted[0];
    let max = sorted[n - 1];
    let mean = sorted.iter().sum::<f64>() / n as f64;
    let variance =
        sorted.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / (n - 1).max(1) as f64;
    let lower_len = n / 2;
    let upper_start = n - lower_len;
    let q1 = median(&sorted[..lower_len]);
    let q3 = median(&sorted[upper_start..]);

    Description {
        n,
        median: median(values),
        min,
        max,
        range: max - min,
        mean,
        sample_stddev: variance.sqrt(),
        q1,
        q3,
        iqr: q3 - q1,
    }
}

pub fn read_csv(path: &str) -> Result<Vec<BTreeMap<String, String>>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let headers: Vec<String> = lines
        .next()
        .ok_or_else(|| format!("{path}: empty CSV"))?
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    let mut rows = Vec::new();
    for line in lines {
        let fields: Vec<&str> = line.split(',').map(str::trim).collect();
        if fields.len() != headers.len() {
            return Err(format!("{path}: field count mismatch"));
        }
        let mut row = BTreeMap::new();
        for (key, value) in headers.iter().zip(fields) {
            row.insert(key.clone(), value.to_string());
        }
        rows.push(row);
    }
    Ok(rows)
}

pub fn numeric(rows: &[BTreeMap<String, String>], variant: &str, column: &str) -> Vec<f64> {
    rows.iter()
        .filter(|row| row.get("variant").map(String::as_str) == Some(variant))
        .map(|row| {
            row.get(column)
                .unwrap_or_else(|| panic!("missing column {column}"))
                .parse::<f64>()
                .expect("numeric value")
        })
        .collect()
}

pub fn variants(rows: &[BTreeMap<String, String>]) -> Vec<String> {
    let mut out: Vec<String> = rows
        .iter()
        .filter_map(|row| row.get("variant").cloned())
        .collect();
    out.sort();
    out.dedup();
    out
}
