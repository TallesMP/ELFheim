//! Runtime integrity checks over the stub's own executable code region.
//!
//! - Self-hashing (article Section VI-B): `SHA256(text ⊕ x1)` verified against an
//!   RSA signature made by the protector's internal key. The code region carries
//!   no relocations, so its in-memory bytes equal the on-disk bytes; the hash is
//!   stored outside the region (in the payload), so no exclusion is needed for it.
//!   The PATCH slots (overwritten by the protector) are excluded, mirroring the
//!   article's circular exclusion, in case the linker places them in this region.
//! - Breakpoint scan (Section VI-C): the count of `0xCC` bytes in the region is
//!   fixed at protection time; a software breakpoint adds one and is detected.

use crate::crypto::{rsa_pkcs1v15_verify, Sha256};

fn in_patch(abs: usize, patch_off: usize, patch_len: usize) -> bool {
    abs >= patch_off && abs < patch_off + patch_len
}

/// Verifies `SHA256(text ⊕ x1)` against the protector's signature `h1`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn self_hash_ok(
    base: usize,
    text_off: usize,
    text_len: usize,
    patch_off: usize,
    patch_len: usize,
    x1: u64,
    drm_modulus: &[u8],
    drm_exponent: &[u8],
    h1: &[u8],
) -> bool {
    let x1b = x1.to_le_bytes();
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 256];
    let mut n = 0;
    let mut i = 0;
    while i < text_len {
        if !in_patch(text_off + i, patch_off, patch_len) {
            let byte = *((base + text_off + i) as *const u8);
            chunk[n] = byte ^ x1b[i % 8];
            n += 1;
            if n == chunk.len() {
                hasher.update(&chunk);
                n = 0;
            }
        }
        i += 1;
    }
    hasher.update(&chunk[..n]);
    let digest = hasher.finalize();
    rsa_pkcs1v15_verify(drm_modulus, drm_exponent, h1, &digest)
}

/// Confirms the code region holds exactly `expected` `0xCC` bytes.
pub unsafe fn breakpoints_ok(
    base: usize,
    text_off: usize,
    text_len: usize,
    patch_off: usize,
    patch_len: usize,
    expected: u64,
) -> bool {
    let mut count = 0u64;
    let mut i = 0;
    while i < text_len {
        if !in_patch(text_off + i, patch_off, patch_len)
            && *((base + text_off + i) as *const u8) == 0xCC
        {
            count += 1;
        }
        i += 1;
    }
    count == expected
}
