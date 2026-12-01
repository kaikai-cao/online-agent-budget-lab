//! Descriptive statistics for B-stage performance data.
//!
//! Reads the frozen B-stage `benchmark.csv` for prove/verify dispersion and the
//! new B.1 `setup_benchmark.csv` for five independent setup measurements.

use agent_iam_zkp_ac1_b1::stats::{describe, numeric, read_csv, variants, Description};
use std::env;
use std::fs;
use std::path::PathBuf;

fn f(value: f64) -> String {
    format!("{value:.3}")
}

fn push_row(
    csv: &mut String,
    json_rows: &mut Vec<String>,
    metric: &str,
    variant: &str,
    source: &str,
    d: &Description,
) {
    let n = d.n.to_string();
    csv.push_str(&format!(
        "{metric},{variant},{source},{n},{median},{min},{max},{range},{mean},{sample_stddev},{q1},{q3},{iqr}\n",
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
    json_rows.push(format!(
        "    {{\"metric\":\"{metric}\",\"variant\":\"{variant}\",\"source\":\"{source}\",\"n\":{},\"median\":{},\"min\":{},\"max\":{},\"range\":{},\"mean\":{},\"sample_stddev\":{},\"q1\":{},\"q3\":{},\"iqr\":{}}}",
        d.n,
        f(d.median),
        f(d.min),
        f(d.max),
        f(d.range),
        f(d.mean),
        f(d.sample_stddev),
        f(d.q1),
        f(d.q3),
        f(d.iqr)
    ));
}

fn main() {
    let out_dir =
        PathBuf::from(env::var("B1_RESULTS_DIR").unwrap_or_else(|_| "results/b1".to_string()));
    fs::create_dir_all(&out_dir).expect("results dir must be creatable");

    let baseline_path = env::var("B1_BASELINE_BENCHMARK").unwrap_or_else(|_| {
        "experiments/agent_iam_zkp_ac1_perf/results/perf/benchmark.csv".to_string()
    });
    let setup_path = out_dir.join("setup_benchmark.csv");

    let baseline_rows = read_csv(&baseline_path).expect("baseline benchmark.csv must be readable");
    let setup_rows =
        read_csv(&setup_path.to_string_lossy()).expect("B.1 setup_benchmark.csv must be readable");

    let mut csv =
        String::from("metric,variant,source,n,median,min,max,range,mean,sample_stddev,q1,q3,iqr\n");
    let mut json_rows: Vec<String> = Vec::new();

    for variant in variants(&baseline_rows) {
        for metric in ["prove_ms", "verify_ms"] {
            let values = numeric(&baseline_rows, &variant, metric);
            assert_eq!(values.len(), 5, "{variant}/{metric} must have 5 B rows");
            let d = describe(&values);
            push_row(
                &mut csv,
                &mut json_rows,
                metric,
                &variant,
                "B_benchmark_original_5_repeats",
                &d,
            );
        }
    }

    for variant in variants(&setup_rows) {
        let values = numeric(&setup_rows, &variant, "setup_ms");
        assert_eq!(values.len(), 5, "{variant}/setup_ms must have 5 B.1 rows");
        let d = describe(&values);
        push_row(
            &mut csv,
            &mut json_rows,
            "setup_ms",
            &variant,
            "B1_setup_independent_5_repeats",
            &d,
        );
    }

    let csv_path = out_dir.join("performance_stats.csv");
    fs::write(&csv_path, csv.as_bytes()).expect("performance_stats.csv must be writable");

    let json = format!(
        concat!(
            "{{\n",
            "  \"baseline_benchmark\": \"{}\",\n",
            "  \"setup_benchmark\": \"{}\",\n",
            "  \"setup_disclosure\": \"B original setup was measured once per variant and copied into five rows; B.1 adds five independent setup measurements per variant with distinct seeds.\",\n",
            "  \"quantile_method\": \"Tukey median-of-halves\",\n",
            "  \"stddev_method\": \"sample standard deviation with n-1 denominator\",\n",
            "  \"rows\": [\n{}\n  ]\n}}\n"
        ),
        baseline_path.replace('\\', "/"),
        setup_path.to_string_lossy().replace('\\', "/"),
        json_rows.join(",\n")
    );
    let json_path = out_dir.join("performance_stats.json");
    fs::write(&json_path, json.as_bytes()).expect("performance_stats.json must be writable");

    println!("WROTE {}", csv_path.display());
    println!("WROTE {}", json_path.display());
    println!("STAT_ROWS {}", json_rows.len());
}
