//! Statistics over the B.1.1 pure Groth16 setup measurements.

use agent_iam_zkp_ac1_b1_1::stats::{describe, numeric, read_csv, variants};
use std::env;
use std::fs;
use std::path::PathBuf;

fn f(value: f64) -> String {
    format!("{value:.3}")
}

fn main() {
    let out_dir =
        PathBuf::from(env::var("B1_1_RESULTS_DIR").unwrap_or_else(|_| "results/b1_1".to_string()));
    let path = out_dir.join("setup_benchmark.csv");
    let rows = read_csv(&path.to_string_lossy()).expect("setup_benchmark.csv must be readable");

    let mut csv = String::from(
        "variant,n,median_ms,min_ms,max_ms,range_ms,mean_ms,sample_stddev_ms,q1_ms,q3_ms,iqr_ms,source\n",
    );
    for variant in variants(&rows) {
        let values = numeric(&rows, &variant, "setup_ms");
        assert_eq!(values.len(), 5, "{variant} must have 5 pure setup runs");
        let d = describe(&values);
        let n = d.n.to_string();
        csv.push_str(&format!(
            "{variant},{n},{median},{min},{max},{range},{mean},{sample_stddev},{q1},{q3},{iqr},B1_1_pure_groth16_setup_5_runs\n",
            median = f(d.median),
            min = f(d.min),
            max = f(d.max),
            range = f(d.range),
            mean = f(d.mean),
            sample_stddev = f(d.sample_stddev),
            q1 = f(d.q1),
            q3 = f(d.q3),
            iqr = f(d.iqr),
        ));
    }

    let stats_path = out_dir.join("setup_stats.csv");
    fs::write(&stats_path, csv.as_bytes()).expect("setup_stats.csv must be writable");
    println!("WROTE {}", stats_path.display());
}
