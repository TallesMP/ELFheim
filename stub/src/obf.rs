//! Compile-time obfuscation primitives (article Section VII), applied to the
//! protection routines. `black_box` is load-bearing: it is an optimization
//! barrier, so opaque predicates survive `opt-level=z` + LTO instead of being
//! folded, and dead code is kept instead of being eliminated.

use core::hint::black_box;

/// Opaque predicate, always true: `x*(x+1)` is even for every integer `x`, but
/// the compiler cannot prove it through `black_box`, so both branches are emitted.
#[inline(never)]
pub fn opaque_true() -> bool {
    let x = black_box(0x9e37_79b9_7f4a_7c15_u64);
    x.wrapping_mul(x.wrapping_add(1)) & 1 == 0
}

/// Opaque predicate, always false. Guards decoy code so the compiler keeps it
/// (VII-C) without ever running it.
#[inline(never)]
pub fn opaque_false() -> bool {
    !opaque_true()
}

/// Identity through an optimization barrier: hides a constant so the compiler
/// treats it as runtime-unknown (VII-E constant substitution).
#[inline(always)]
pub fn hide<T>(v: T) -> T {
    black_box(v)
}

/// Dispatcher state passed through the barrier so control-flow flattening
/// (VII-B) is not linearized back into straight-line code.
#[inline(always)]
pub fn next(state: u32) -> u32 {
    black_box(state)
}

/// Decoy resembling a license magic check; never runs (guarded by
/// [`opaque_false`]) but is indistinguishable from real logic under static
/// analysis (VII-C dead code / fake routines).
#[inline(never)]
pub fn decoy_magic(p: *const u8, len: usize) -> bool {
    let tag = black_box([b'L', b'C', b'N', b'S']);
    let mut acc = 0u32;
    let mut i = 0;
    while i < len && i < 4 {
        acc = acc.wrapping_mul(31).wrapping_add(unsafe { *p.add(i) } as u32);
        acc ^= tag[i & 3] as u32;
        i += 1;
    }
    black_box(acc) == 0xdead_beef
}

/// Decoy resembling a rolling integrity checksum; never runs.
#[inline(never)]
pub fn decoy_sum(base: usize, len: usize) -> u64 {
    let mut s = black_box(0xcbf2_9ce4_8422_2325_u64);
    let mut i = 0;
    while i < len {
        s = (s ^ unsafe { *((base + i) as *const u8) } as u64).wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    s
}
