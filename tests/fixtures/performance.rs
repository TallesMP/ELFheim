use std::hint::black_box;
use std::io::Write;
use std::time::{Duration, Instant};

fn compute(mut state: u64, iterations: u64) -> u64 {
    for index in 0..iterations {
        state = black_box(state)
            .wrapping_mul(6364136223846793005)
            .wrapping_add(index)
            .rotate_left(17);
    }
    state
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "startup".into());
    println!("ready");
    std::io::stdout().flush().unwrap();
    let started = Instant::now();
    let value = match mode.as_str() {
        "startup" => 0,
        "cpu" => compute(7, 80_000_000),
        "idle" => {
            std::thread::sleep(Duration::from_secs(6));
            0
        }
        _ => panic!("unknown workload"),
    };
    println!("finished,{value},{}", started.elapsed().as_nanos());
}
