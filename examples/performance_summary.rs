use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

struct Sample {
    repetition: usize,
    values: BTreeMap<String, f64>,
}

fn quantile(values: &[f64], fraction: f64) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let position = (sorted.len() - 1) as f64 * fraction;
    let lower = position.floor() as usize;
    let upper = position.ceil() as usize;
    sorted[lower] + (sorted[upper] - sorted[lower]) * position.fract()
}

fn main() {
    let directory = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("docs/avaliacao/desempenho-simples"));
    let csv = fs::read_to_string(directory.join("samples.csv")).unwrap();
    let mut groups: BTreeMap<(String, String), Vec<Sample>> = BTreeMap::new();
    for line in csv.lines().skip(1) {
        let fields: Vec<_> = line.split(',').collect();
        assert_eq!(fields.len(), 12);
        if fields[1] != "measured" {
            continue;
        }
        let mut values = BTreeMap::new();
        for (index, name) in [
            (5, "wall_ms"),
            (6, "ready_ms"),
            (7, "work_ms"),
            (8, "units"),
            (9, "user_ms"),
            (10, "system_ms"),
            (11, "max_rss_kib"),
        ] {
            if !fields[index].is_empty() {
                values.insert(name.to_string(), fields[index].parse::<f64>().unwrap());
            }
        }
        values.insert("cpu_ms".into(), values["user_ms"] + values["system_ms"]);
        groups
            .entry((fields[0].into(), fields[3].into()))
            .or_default()
            .push(Sample {
                repetition: fields[2].parse().unwrap(),
                values,
            });
    }
    assert_eq!(
        groups.len(),
        6,
        "the experiment did not complete all three cases"
    );
    let mut summary = File::create(directory.join("summary.csv")).unwrap();
    writeln!(summary, "case,variant,metric,n,q1,median,q3,min,max").unwrap();
    for ((case, variant), samples) in &groups {
        assert_eq!(samples.len(), 5, "{case} {variant}");
        for metric in samples[0].values.keys() {
            let values: Vec<_> = samples.iter().map(|sample| sample.values[metric]).collect();
            writeln!(
                summary,
                "{case},{variant},{metric},{},{:.6},{:.6},{:.6},{:.6},{:.6}",
                values.len(),
                quantile(&values, 0.25),
                quantile(&values, 0.5),
                quantile(&values, 0.75),
                quantile(&values, 0.0),
                quantile(&values, 1.0)
            )
            .unwrap();
        }
    }
    let mut paired = File::create(directory.join("paired.csv")).unwrap();
    writeln!(
        paired,
        "case,metric,n,delta_q1,delta_median,delta_q3,percent_q1,percent_median,percent_q3"
    )
    .unwrap();
    for ((case, variant), original) in &groups {
        if variant != "original" {
            continue;
        }
        let protected = &groups[&(case.clone(), "protected".into())];
        for metric in original[0].values.keys() {
            let mut differences = Vec::new();
            let mut percentages = Vec::new();
            for sample in original {
                let counterpart = protected
                    .iter()
                    .find(|other| other.repetition == sample.repetition)
                    .unwrap();
                let baseline = sample.values[metric];
                let difference = counterpart.values[metric] - baseline;
                differences.push(difference);
                if baseline != 0.0 {
                    percentages.push(difference / baseline * 100.0);
                }
            }
            let percent = if percentages.len() == differences.len() {
                format!(
                    "{:.6},{:.6},{:.6}",
                    quantile(&percentages, 0.25),
                    quantile(&percentages, 0.5),
                    quantile(&percentages, 0.75)
                )
            } else {
                ",,".into()
            };
            writeln!(
                paired,
                "{case},{metric},{},{:.6},{:.6},{:.6},{percent}",
                differences.len(),
                quantile(&differences, 0.25),
                quantile(&differences, 0.5),
                quantile(&differences, 0.75)
            )
            .unwrap();
        }
    }
    println!(
        "{} groups summarized in {}",
        groups.len(),
        directory.display()
    );
}
