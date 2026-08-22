//! Direct x86-64 syscalls (no libc), so `LD_PRELOAD` hooking cannot intercept them.

use core::arch::asm;

const AT_FDCWD: usize = -100isize as usize;

/// Raw syscall with up to four arguments.
pub unsafe fn syscall4(n: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> usize {
    let ret;
    asm!(
        "syscall",
        inlateout("rax") n => ret,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack),
    );
    ret
}

/// `openat(AT_FDCWD, path, O_RDONLY)`; returns the fd or a negative errno.
pub unsafe fn openat(path: *const u8) -> isize {
    syscall4(257, AT_FDCWD, path as usize, 0, 0) as isize
}

pub unsafe fn read(fd: i32, buf: *mut u8, count: usize) -> isize {
    syscall4(0, fd as usize, buf as usize, count, 0) as isize
}

pub unsafe fn close(fd: i32) {
    let _ = syscall4(3, fd as usize, 0, 0, 0);
}

/// `ptrace(PTRACE_TRACEME, 0, 1, 0)`; returns <0 if a tracer is already attached.
pub unsafe fn ptrace_traceme() -> isize {
    syscall4(101, 0, 0, 1, 0) as isize
}

pub fn time() -> i64 {
    unsafe { syscall4(201, 0, 0, 0, 0) as i64 }
}

/// `setrlimit(resource, *rlimit)`; used to zero the core-dump limit.
pub unsafe fn setrlimit(resource: usize, rlimit: *const u64) {
    let _ = syscall4(160, resource, rlimit as usize, 0, 0);
}
