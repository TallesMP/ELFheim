//! Debugger detection (article Section VI-C). Layers are independent: any one
//! triggering is enough. Sensitive strings live XOR-encrypted in the binary and
//! are reconstructed on the stack only when used. Checks are one-shot at startup;
//! periodic monitoring is a later sub-step.

use crate::obfstr::{dec, enc};
use crate::sys;

/// XOR delta above which the timed micro-block is assumed to be single-stepped.
const RDTSC_THRESHOLD: u64 = 50_000;

static STATUS_PATH: [u8; 18] = enc(b"/proc/self/status\0");
static TRACER_TAG: [u8; 10] = enc(b"TracerPid:");

pub fn detected() -> bool {
    // TracerPid before auto-ptrace: a successful TRACEME installs the parent as
    // our tracer, which would then trip the TracerPid check.
    tracer_pid_nonzero() || ptrace_self() || single_stepped()
}

/// A process may have only one tracer; TRACEME fails if a debugger is attached.
fn ptrace_self() -> bool {
    unsafe { sys::ptrace_traceme() != 0 }
}

/// Reads `/proc/self/status` via direct syscalls and inspects `TracerPid`.
fn tracer_pid_nonzero() -> bool {
    let mut path = [0u8; 18];
    dec(&STATUS_PATH, &mut path);

    let fd = unsafe { sys::openat(path.as_ptr()) };
    if fd < 0 {
        return false;
    }
    let fd = fd as i32;

    let mut buf = [0u8; 4096];
    let mut total = 0;
    loop {
        let n = unsafe { sys::read(fd, buf.as_mut_ptr().add(total), buf.len() - total) };
        if n <= 0 {
            break;
        }
        total += n as usize;
        if total >= buf.len() {
            break;
        }
    }
    unsafe { sys::close(fd) };

    let mut tag = [0u8; 10];
    dec(&TRACER_TAG, &mut tag);
    match find(&buf[..total], &tag) {
        Some(pos) => {
            let mut i = pos + tag.len();
            while i < total && (buf[i] == b' ' || buf[i] == b'\t') {
                i += 1;
            }
            i < total && buf[i] != b'0'
        }
        None => false,
    }
}

/// Single-stepping inflates the per-instruction cost by orders of magnitude; the
/// minimum over several trials removes scheduling noise from the measurement.
fn single_stepped() -> bool {
    let mut best = u64::MAX;
    let mut trial = 0;
    while trial < 8 {
        let start = rdtsc();
        let mut x = 0u64;
        let mut i = 0u64;
        while i < 64 {
            x = x.wrapping_add(core::hint::black_box(i));
            i += 1;
        }
        core::hint::black_box(x);
        let delta = rdtsc().wrapping_sub(start);
        if delta < best {
            best = delta;
        }
        trial += 1;
    }
    best > crate::obf::hide(RDTSC_THRESHOLD)
}

fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    ((hi as u64) << 32) | (lo as u64)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        let mut j = 0;
        while j < needle.len() && hay[i + j] == needle[j] {
            j += 1;
        }
        if j == needle.len() {
            return Some(i);
        }
        i += 1;
    }
    None
}
