//! Verify B.1.1 raw measurements, statistics and seed independence.

use agent_iam_zkp_ac1_b1_1::stats::{describe, numeric, read_csv, variants};
use std::collections::BTreeSet;
use std::path::PathBuf;

fn close(actual: f64, expected: f64) -> bool {
    // Stats CSV stores three decimals; allow half of the last decimal plus
    // floating-point slack.
    (actual - expected).abs() < 0.0011
}

#[test]
fn raw_setup_csv_matches_published_statistics() {
    let result_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("results/b1_1");
    let raw_path = result_dir.join("setup_benchmark.csv");
    let stats_path = result_dir.join("setup_stats.csv");

    let raw = read_csv(&raw_path.to_string_lossy()).expect("raw setup CSV must be readable");
    let stats = read_csv(&stats_path.to_string_lossy()).expect("stats CSV must be readable");

    assert_eq!(raw.len(), 20, "four variants times five runs");
    let expected_variants = ["ac1_original", "o1", "o2", "old"];
    assert_eq!(variants(&raw), expected_variants);

    let seeds: BTreeSet<String> = raw
        .iter()
        .map(|row| row.get("seed").expect("seed column").clone())
        .collect();
    assert_eq!(seeds.len(), 20, "every run must use an independent seed");

    for variant in expected_variants {
        let rows: Vec<_> = raw
            .iter()
            .filter(|row| row.get("variant").map(String::as_str) == Some(variant))
            .collect();
        assert_eq!(rows.len(), 5, "{variant} must have five runs");
        for column in ["pk_bytes", "vk_bytes"] {
            let values: BTreeSet<&String> = rows
                .iter()
                .map(|row| row.get(column).expect("size column"))
                .collect();
            assert_eq!(values.len(), 1, "{variant}/{column} must be stable");
        }

        let values = numeric(&raw, variant, "setup_ms");
        let d = describe(&values);
        let row = stats
            .iter()
            .find(|row| row.get("variant").map(String::as_str) == Some(variant))
            .unwrap_or_else(|| panic!("missing stats row for {variant}"));

        assert_eq!(
            row.get("source").map(String::as_str),
            Some("B1_1_pure_groth16_setup_5_runs")
        );
        assert_eq!(
            row.get("n").map(String::as_str),
            Some("5"),
            "{variant}: n must be five"
        );
        let expected = [
            ("median_ms", d.median),
            ("min_ms", d.min),
            ("max_ms", d.max),
            ("range_ms", d.range),
            ("mean_ms", d.mean),
            ("sample_stddev_ms", d.sample_stddev),
            ("q1_ms", d.q1),
            ("q3_ms", d.q3),
            ("iqr_ms", d.iqr),
        ];
        for (column, value) in expected {
            let actual: f64 = row
                .get(column)
                .unwrap_or_else(|| panic!("missing {column}"))
                .parse()
                .expect("numeric stats");
            assert!(
                close(actual, value),
                "{variant}/{column}: stats {actual} != recomputed {value}"
            );
        }
    }

    println!("B1_1_STATS_CONSISTENCY=PASS");
    println!("B1_1_RAW_MEASUREMENTS_PRESERVED=PASS");
}
