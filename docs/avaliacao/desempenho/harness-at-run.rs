#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use sha2::{Digest, Sha256};

#[repr(C)]
#[derive(Default)]
struct Timeval {
    seconds: i64,
    microseconds: i64,
}

#[repr(C)]
#[derive(Default)]
struct Usage {
    user: Timeval,
    system: Timeval,
    counters: [i64; 14],
}

unsafe extern "C" {
    fn wait4(pid: i32, status: *mut i32, options: i32, usage: *mut Usage) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
}

struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Measurement {
    wall_ms: f64,
    ready_ms: Option<f64>,
    work_ms: Option<f64>,
    units: Option<u64>,
    user_ms: f64,
    system_ms: f64,
    rss_kib: i64,
    stdout: String,
}

fn succeed(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn measure(path: &Path, mode: &str, directory: &Path, fixture: bool) -> Measurement {
    let started = Instant::now();
    let mut command = Command::new(path);
    if fixture {
        command.arg(mode);
    } else if mode == "printf" {
        command.arg("ELFheim-performance-control\n");
    }
    let mut child = command
        .current_dir(directory)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id() as i32;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let reader = thread::spawn(move || {
        let mut output = String::new();
        let mut ready = None;
        for line in BufReader::new(stdout).lines() {
            let line = line.unwrap();
            if line == "ready" {
                ready = Some(started.elapsed().as_secs_f64() * 1000.0);
            }
            output.push_str(&line);
            output.push('\n');
        }
        (output, ready)
    });
    let errors = thread::spawn(move || {
        let mut output = String::new();
        BufReader::new(stderr).read_to_string(&mut output).unwrap();
        output
    });
    let (cancel, deadline) = mpsc::channel();
    let watchdog = thread::spawn(move || {
        if deadline.recv_timeout(Duration::from_secs(45)).is_err() {
            unsafe { kill(pid, 9) };
        }
    });
    let mut status = 0;
    let mut usage = Usage::default();
    loop {
        let result = unsafe { wait4(pid, &mut status, 0, &mut usage) };
        if result == pid {
            break;
        }
        assert_eq!(
            std::io::Error::last_os_error().kind(),
            std::io::ErrorKind::Interrupted
        );
    }
    let wall_ms = started.elapsed().as_secs_f64() * 1000.0;
    let _ = cancel.send(());
    watchdog.join().unwrap();
    let (stdout, ready_ms) = reader.join().unwrap();
    let stderr = errors.join().unwrap();
    assert_eq!(status, 0, "{path:?} {mode}: {stderr}");
    assert!(stderr.is_empty(), "{path:?}: {stderr}");
    let completed = stdout.lines().find(|line| line.starts_with("finished,"));
    if fixture {
        assert!(ready_ms.is_some() && completed.is_some(), "{stdout}");
    }
    let fields: Vec<_> = completed.map_or_else(Vec::new, |line| line.split(',').collect());
    Measurement {
        wall_ms,
        ready_ms,
        work_ms: fields
            .get(2)
            .map(|value| value.parse::<f64>().unwrap() / 1e6),
        units: fields.get(1).map(|value| value.parse().unwrap()),
        user_ms: usage.user.seconds as f64 * 1000.0 + usage.user.microseconds as f64 / 1000.0,
        system_ms: usage.system.seconds as f64 * 1000.0 + usage.system.microseconds as f64 / 1000.0,
        rss_kib: usage.counters[0],
        stdout,
    }
}

fn hash(path: &Path) -> String {
    format!("{:x}", Sha256::digest(fs::read(path).unwrap()))
}

fn command_text(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().into())
        .unwrap_or_else(|error| error.to_string())
}

fn write_sample(
    samples: &mut File,
    case: &str,
    phase: &str,
    repetition: usize,
    variant: &str,
    order: usize,
    measurement: &Measurement,
) {
    let optional = |value: Option<f64>| value.map_or_else(String::new, |v| format!("{v:.6}"));
    writeln!(
        samples,
        "{case},{phase},{repetition},{variant},{order},{:.6},{},{},{},{:.6},{:.6},{}",
        measurement.wall_ms,
        optional(measurement.ready_ms),
        optional(measurement.work_ms),
        measurement
            .units
            .map_or_else(String::new, |v| v.to_string()),
        measurement.user_ms,
        measurement.system_ms,
        measurement.rss_kib
    )
    .unwrap();
    samples.flush().unwrap();
}

#[test]
#[ignore = "explicit comparative performance experiment"]
fn measures_original_and_protected_executables() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let destination = std::env::var_os("ELFHEIM_PERFORMANCE_OUTPUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("docs/avaliacao/desempenho"));
    fs::create_dir_all(&destination).unwrap();
    assert!(
        !destination.join("samples.csv").exists(),
        "choose an empty output directory to preserve previous measurements"
    );
    let workspace = Workspace(std::env::temp_dir().join(format!(
        "elfheim-performance-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    )));
    fs::create_dir(&workspace.0).unwrap();
    fs::set_permissions(&workspace.0, fs::Permissions::from_mode(0o700)).unwrap();
    let private = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let mut key = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(workspace.0.join("private.pem"))
        .unwrap();
    key.write_all(private.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes())
        .unwrap();
    fs::write(
        workspace.0.join("public.pem"),
        private
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap(),
    )
    .unwrap();
    let cli = Path::new(env!("CARGO_BIN_EXE_elfheim"));
    succeed(
        Command::new(cli)
            .arg("gen-license")
            .arg("--private-key")
            .arg(workspace.0.join("private.pem"))
            .args(["--user-id", "123", "--product-id", "7", "--output"])
            .arg(workspace.0.join("license.txt")),
    );
    let mut environment = File::create(destination.join("environment.txt")).unwrap();
    writeln!(
        environment,
        "unix_timestamp={}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    )
    .unwrap();
    for (name, value) in [
        ("kernel", command_text("uname", &["-a"])),
        ("rustc", command_text("rustc", &["--version"])),
        ("openssl", command_text("openssl", &["version"])),
        ("cpu", command_text("lscpu", &[])),
        ("memory", fs::read_to_string("/proc/meminfo").unwrap()),
        (
            "load_at_start",
            fs::read_to_string("/proc/loadavg").unwrap(),
        ),
        (
            "governor",
            fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
                .unwrap_or_default(),
        ),
        (
            "filesystem",
            command_text("stat", &["-f", "-c", "%T", workspace.0.to_str().unwrap()]),
        ),
        ("git_head", command_text("git", &["rev-parse", "HEAD"])),
        ("git_status", command_text("git", &["status", "--short"])),
        ("cli_sha256", hash(cli)),
        (
            "harness_sha256",
            hash(&root.join("tests/performance_evaluation.rs")),
        ),
        (
            "fixture_sha256",
            hash(&root.join("tests/fixtures/performance.rs")),
        ),
    ] {
        writeln!(environment, "{name}={value}").unwrap();
    }
    let mut artifacts = File::create(destination.join("artifacts.csv")).unwrap();
    writeln!(
        artifacts,
        "case,original_bytes,protected_bytes,construction_ms,original_sha256,protected_sha256"
    )
    .unwrap();
    let mut samples = File::create(destination.join("samples.csv")).unwrap();
    writeln!(samples, "case,phase,repetition,variant,order,wall_ms,ready_ms,work_ms,units,user_ms,system_ms,max_rss_kib").unwrap();
    let mut binaries = Vec::new();
    for (name, flags) in [
        ("pie", vec![]),
        ("exec", vec!["-C", "relocation-model=static"]),
        ("static-pie", vec!["-C", "target-feature=+crt-static"]),
    ] {
        let path = workspace.0.join(name);
        succeed(
            Command::new("rustc")
                .args(["--edition=2024", "-C", "opt-level=3", "-C", "debuginfo=0"])
                .args(flags)
                .arg(root.join("tests/fixtures/performance.rs"))
                .arg("-o")
                .arg(&path),
        );
        binaries.push((name, path, true));
    }
    binaries.push(("true", PathBuf::from("/usr/bin/true"), false));
    binaries.push(("printf", PathBuf::from("/usr/bin/printf"), false));
    for (name, original, fixture) in binaries {
        let protected = workspace.0.join(format!("{name}-protected"));
        let construction = Instant::now();
        succeed(
            Command::new(cli)
                .arg("protect")
                .arg("--input")
                .arg(&original)
                .arg("--public-key")
                .arg(workspace.0.join("public.pem"))
                .arg("--license")
                .arg(workspace.0.join("license.txt"))
                .arg("--output")
                .arg(&protected),
        );
        writeln!(
            artifacts,
            "{name},{},{},{:.6},{},{}",
            fs::metadata(&original).unwrap().len(),
            fs::metadata(&protected).unwrap().len(),
            construction.elapsed().as_secs_f64() * 1000.0,
            hash(&original),
            hash(&protected)
        )
        .unwrap();
        artifacts.flush().unwrap();
        let modes = if name == "pie" {
            vec!["startup", "cpu", "files", "idle", "sustained"]
        } else if fixture {
            vec!["startup"]
        } else {
            vec![name]
        };
        for mode in modes {
            let case = format!("{name}-{mode}");
            let long = matches!(mode, "idle" | "sustained");
            let warmups: usize = if long { 1 } else { 3 };
            let repetitions: usize = if long { 10 } else { 30 };
            for repetition in 0..warmups + repetitions {
                let phase = if repetition < warmups {
                    "warmup"
                } else {
                    "measured"
                };
                let mut pair = Vec::new();
                for order in 0..2 {
                    let use_protected = (repetition + order) % 2 == 1;
                    let (variant, path) = if use_protected {
                        ("protected", &protected)
                    } else {
                        ("original", &original)
                    };
                    let measurement = measure(path, mode, &workspace.0, fixture);
                    if fixture {
                        assert!(measurement.units.is_some());
                    } else if mode == "printf" {
                        assert_eq!(measurement.stdout, "ELFheim-performance-control\n");
                    } else {
                        assert!(measurement.stdout.is_empty());
                    }
                    write_sample(
                        &mut samples,
                        &case,
                        phase,
                        repetition.saturating_sub(warmups),
                        variant,
                        order,
                        &measurement,
                    );
                    pair.push(measurement);
                }
                if fixture && mode != "sustained" {
                    assert_eq!(pair[0].units, pair[1].units);
                }
            }
            eprintln!("{case}: {repetitions} measured pairs completed");
        }
    }
    writeln!(
        environment,
        "load_at_end={}",
        fs::read_to_string("/proc/loadavg").unwrap()
    )
    .unwrap();
    eprintln!("results: {}", destination.display());
}
