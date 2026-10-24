#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::fs;
use std::io::Write;
use std::ops::Range;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};

#[path = "../src/license.rs"]
mod license;

const SECRET: &str = "ELFheim_fixture_rodata_confidential_7391";
const FUNCTION: &str = "recognizable_application_function";

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "elfheim-integration-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let workspace = Self(path);
        let private = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let mut private_file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(workspace.path("private.pem"))
            .unwrap();
        private_file
            .write_all(private.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes())
            .unwrap();
        fs::write(
            workspace.path("public.pem"),
            private
                .to_public_key()
                .to_public_key_pem(LineEnding::LF)
                .unwrap(),
        )
        .unwrap();
        let mut command = cli();
        command
            .arg("gen-license")
            .arg("--private-key")
            .arg(workspace.path("private.pem"))
            .args(["--user-id", "123", "--product-id", "7", "--output"])
            .arg(workspace.path("license.txt"));
        succeeds(&mut command);
        workspace
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn compile(&self, name: &str, flags: &[&str]) -> PathBuf {
        let output = self.path(name);
        let mut command = Command::new("rustc");
        command
            .args(["--edition=2024", "-C", "debuginfo=2"])
            .args(flags)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/application.rs"))
            .arg("-o")
            .arg(&output);
        succeeds(&mut command);
        output
    }

    fn protect(&self, input: &Path, output: &Path) -> Command {
        let mut command = cli();
        command
            .arg("protect")
            .arg("--input")
            .arg(input)
            .arg("--public-key")
            .arg(self.path("public.pem"))
            .arg("--license")
            .arg(self.path("license.txt"))
            .arg("--output")
            .arg(output);
        command
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_elfheim"))
}

fn run(command: &mut Command) -> Output {
    let description = format!("{command:?}");
    let child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("{description}: {error}"));
    wait_for_output(child, &description)
}

fn wait_for_output(mut child: Child, description: &str) -> Output {
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "timeout: {description}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

fn succeeds(command: &mut Command) -> Output {
    let output = run(command);
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn read_u16(bytes: &[u8], offset: usize) -> usize {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap()) as usize
}

fn read_u64(bytes: &[u8], offset: usize) -> usize {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap()) as usize
}

fn sections(bytes: &[u8]) -> Vec<(&str, Range<usize>)> {
    let table = read_u64(bytes, 40);
    let names = table + read_u16(bytes, 62) * 64;
    let names = read_u64(bytes, names + 24);
    (1..read_u16(bytes, 60))
        .map(|index| {
            let entry = table + index * 64;
            let name = u32::from_le_bytes(bytes[entry..entry + 4].try_into().unwrap()) as usize;
            let string = &bytes[names + name..];
            let end = string.iter().position(|byte| *byte == 0).unwrap();
            let name = std::str::from_utf8(&string[..end]).unwrap();
            let offset = read_u64(bytes, entry + 24);
            let size = read_u64(bytes, entry + 32);
            (name, offset..offset + size)
        })
        .collect()
}

fn contains(bytes: &[u8], value: &str) -> bool {
    bytes
        .windows(value.len())
        .any(|window| window == value.as_bytes())
}

#[test]
fn protects_code_and_metadata_while_preserving_execution() {
    let workspace = Workspace::new();
    for (name, flags) in [
        ("pie", vec![]),
        ("exec", vec!["-C", "relocation-model=static"]),
        ("static-pie", vec!["-C", "target-feature=+crt-static"]),
        ("relr", vec!["-C", "link-arg=-Wl,-z,pack-relative-relocs"]),
        (
            "exports",
            vec![
                "--cfg",
                "fixture_exports",
                "-C",
                "link-arg=-Wl,--export-dynamic",
            ],
        ),
    ] {
        let original_path = workspace.compile(name, &flags);
        let original = fs::read(&original_path).unwrap();
        let protected_path = workspace.path(&format!("{name}-protected"));
        succeeds(&mut workspace.protect(&original_path, &protected_path));
        let protected = fs::read(&protected_path).unwrap();
        assert_eq!(fs::read(&original_path).unwrap(), original);
        assert_eq!(&protected[..6], b"\x7fELF\x02\x01");
        assert_eq!(read_u64(&protected, 40), 0);
        assert_eq!(&protected[58..64], &[0; 6]);
        assert!(!contains(&protected, SECRET));
        assert!(!contains(&protected, "ELFHRUN5"));
        assert_eq!(contains(&protected, FUNCTION), name == "exports");
        let mut checked = 0;
        for (section, range) in sections(&original) {
            if [".text", ".rodata"].contains(&section) {
                assert_ne!(
                    &original[range.clone()],
                    &protected[range.clone()],
                    "{name}: {section}"
                );
                let equal = original[range.clone()]
                    .iter()
                    .zip(&protected[range.clone()])
                    .filter(|(a, b)| a == b)
                    .count();
                assert!(equal * 10 < range.len(), "{name}: {section} not encrypted");
                checked += 1;
            }
            if [".symtab", ".strtab", ".shstrtab", ".debug_info"].contains(&section) {
                assert!(
                    protected[range].iter().all(|byte| *byte == 0),
                    "{name}: {section}"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 6, "{name}: incomplete fixture metadata");
        let expected = succeeds(&mut Command::new(&original_path)).stdout;
        let output =
            succeeds(Command::new(&protected_path).arg(if name == "pie" { "4" } else { "0" }));
        assert_eq!(output.stdout, expected, "{name}");
        assert!(output.stderr.is_empty(), "{name}");
    }
}

#[test]
fn ends_running_application_after_license_expires() {
    let workspace = Workspace::new();
    let original = workspace.compile("application", &[]);
    let protected = workspace.path("protected");
    let workload_seconds = "20";

    succeeds(&mut workspace.protect(&original, &protected));
    let control = succeeds(Command::new(&protected).arg(workload_seconds));
    assert!(contains(&control.stdout, "application-started:"));
    assert!(contains(&control.stdout, "application-finished"));
    assert!(control.stderr.is_empty());

    let pem = fs::read_to_string(workspace.path("private.pem")).unwrap();
    let key = RsaPrivateKey::from_pkcs8_pem(&pem).unwrap();
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expires_at = issued_at + 10;
    let token = license::License {
        user_id: 123,
        product_id: 7,
        issued_at: issued_at as i64,
        expires_at: expires_at as i64,
    }
    .sign(key)
    .unwrap();
    fs::write(workspace.path("license.txt"), token).unwrap();
    succeeds(&mut workspace.protect(&original, &protected));

    let last_valid_second = UNIX_EPOCH + Duration::from_secs(expires_at);
    let first_expired_second = last_valid_second + Duration::from_secs(1);
    assert!(
        SystemTime::now() < last_valid_second,
        "license expired during setup"
    );
    let stdout_path = workspace.path("application.stdout");
    let mut child = Command::new(&protected)
        .arg(workload_seconds)
        .stdout(fs::File::create(&stdout_path).unwrap())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    thread::sleep(
        last_valid_second
            .duration_since(SystemTime::now())
            .unwrap_or_default(),
    );
    let started = contains(&fs::read(&stdout_path).unwrap(), "application-started:");
    let running = child.try_wait().unwrap().is_none();
    let checked_at = SystemTime::now();
    let output = wait_for_output(child, "application with expiring license");
    let observed_exit = SystemTime::now();

    assert!(
        checked_at < first_expired_second,
        "missed the last valid second"
    );
    assert!(
        started && running,
        "application must be running in the last valid second"
    );
    assert!(
        observed_exit >= first_expired_second,
        "application ended before expiration"
    );
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert!(!contains(
        &fs::read(stdout_path).unwrap(),
        "application-finished"
    ));
    eprintln!(
        "Exit observed {:?} after expiration",
        observed_exit.duration_since(first_expired_second).unwrap()
    );
}

#[test]
fn rejects_file_tampering_before_application_start() {
    let workspace = Workspace::new();
    let original_path = workspace.compile("application", &[]);
    let protected_path = workspace.path("protected");
    succeeds(&mut workspace.protect(&original_path, &protected_path));
    let original = fs::read(original_path).unwrap();
    let protected = fs::read(protected_path).unwrap();
    let mut offsets: Vec<_> = sections(&original)
        .into_iter()
        .filter(|(name, _)| [".text", ".rodata"].contains(name))
        .map(|(name, range)| (name, range.start + 16))
        .collect();
    let table = read_u64(&protected, 32);
    let entry = read_u64(&protected, 24);
    let image = (0..read_u16(&protected, 56))
        .map(|index| table + index * 56)
        .find(|ph| read_u64(&protected, ph + 16) == entry)
        .map(|ph| read_u64(&protected, ph + 8))
        .unwrap();
    offsets.push(("runtime", image + read_u64(&protected, image + 40) + 64));
    offsets.push(("restoration-header", image + 720));
    assert_eq!(offsets.len(), 4);
    for (name, offset) in offsets {
        let mut tampered = protected.clone();
        tampered[offset] ^= 1;
        let path = workspace.path(&format!("tampered-{name}"));
        fs::write(&path, tampered).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let output = succeeds(&mut Command::new(path));
        assert!(output.stdout.is_empty(), "{name}: application started");
        assert!(output.stderr.is_empty(), "{name}");
    }
}

#[test]
fn detects_changes_to_restored_read_only_data() {
    let workspace = Workspace::new();
    let original = workspace.compile("application", &[]);
    let protected = workspace.path("protected");
    succeeds(&mut workspace.protect(&original, &protected));
    let output = succeeds(Command::new(protected).args(["tamper-memory", "8"]));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("application-started:"));
    assert!(stdout.contains("memory-changed"));
    assert!(!stdout.contains("application-finished"));
    assert!(output.stderr.is_empty());
}

#[test]
fn rejects_code_that_would_execute_before_decryption() {
    let workspace = Workspace::new();
    for (name, flags, message) in [
        (
            "preinit",
            vec!["--cfg", "fixture_preinit"],
            "preinitializers",
        ),
        (
            "ifunc",
            vec!["--cfg", "fixture_ifunc", "-C", "link-arg=-Wl,-z,now"],
            "IFUNC",
        ),
    ] {
        let original = workspace.compile(name, &flags);
        let output = succeeds(&mut Command::new(&original));
        assert!(contains(&output.stdout, "application-finished"));
        let protected = workspace.path(&format!("{name}-protected"));
        let output = run(&mut workspace.protect(&original, &protected));
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(message));
        assert!(!protected.exists());
    }
}

#[test]
fn rejects_invalid_section_metadata_without_panicking() {
    let workspace = Workspace::new();
    let original = workspace.compile("application", &[]);
    let bytes = fs::read(original).unwrap();
    for (name, offset, replacement) in [
        ("outside-table", 40, u64::MAX.to_le_bytes().to_vec()),
        ("invalid-entry-size", 58, 1u16.to_le_bytes().to_vec()),
        ("invalid-name-index", 62, 65534u16.to_le_bytes().to_vec()),
    ] {
        let mut malformed = bytes.clone();
        malformed[offset..offset + replacement.len()].copy_from_slice(&replacement);
        let input = workspace.path(name);
        let protected = workspace.path(&format!("{name}-protected"));
        fs::write(&input, malformed).unwrap();
        let output = run(&mut workspace.protect(&input, &protected));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains("InjectError"), "{name}: {stderr}");
        assert!(!stderr.contains("panicked"), "{name}: {stderr}");
        assert!(!protected.exists());
    }
}
