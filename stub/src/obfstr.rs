//! Compile-time XOR obfuscation for sensitive string literals, so plaintext
//! paths and field names never appear in the binary image. The key is fixed for
//! now; it will be derived from the runtime secret x1 once VI-A hardens it.

const KEY: [u8; 8] = [0x5a, 0xa5, 0x3c, 0xc3, 0x17, 0x71, 0x2e, 0xe2];

/// Encrypts at compile time; the plaintext is const-folded away.
pub const fn enc<const N: usize>(s: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i] ^ KEY[i % KEY.len()];
        i += 1;
    }
    out
}

/// Reverses [`enc`] into a caller-provided buffer.
pub fn dec(src: &[u8], dst: &mut [u8]) {
    let mut i = 0;
    while i < src.len() {
        dst[i] = src[i] ^ KEY[i % KEY.len()];
        i += 1;
    }
}
