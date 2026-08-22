//! Violation response (article Section VI-D). Silent termination via
//! `exit_group`, with the core-dump limit zeroed and the general-purpose
//! registers scrubbed so no key material survives for post-mortem analysis.
//! Latent poisoning (deferred failure) needs hooks during the app's execution
//! and is out of scope for the one-shot loader.

use crate::sys;

const RLIMIT_CORE: usize = 4;

pub fn terminate() -> ! {
    unsafe {
        let zero: [u64; 2] = [0, 0]; // rlim_cur, rlim_max
        sys::setrlimit(RLIMIT_CORE, zero.as_ptr());
        scrub_and_exit();
    }
}

/// Zeroes the general-purpose registers, then `exit_group(0)`. Exit code 0 keeps
/// the failure indistinguishable from a benign exit.
unsafe fn scrub_and_exit() -> ! {
    core::arch::asm!(
        "xor rbx, rbx",
        "xor rcx, rcx",
        "xor rdx, rdx",
        "xor rsi, rsi",
        "xor rbp, rbp",
        "xor r8, r8",
        "xor r9, r9",
        "xor r10, r10",
        "xor r11, r11",
        "xor r12, r12",
        "xor r13, r13",
        "xor r14, r14",
        "xor r15, r15",
        "xor edi, edi", // exit code 0
        "mov eax, 231", // SYS_exit_group
        "syscall",
        options(noreturn, nostack),
    );
}
