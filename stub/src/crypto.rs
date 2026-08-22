//! Freestanding Base64, SHA-256, and RSA PKCS#1 v1.5 verify. No libc, no alloc.

use crypto_bigint::modular::{MontyForm, MontyParams};
use crypto_bigint::{Odd, U2048};

/// RSA-2048 modulus/signature size, matching the license generator.
pub const RSA_BYTES: usize = 256;

/// DER `DigestInfo` prefix for SHA-256 (RFC 8017, EMSA-PKCS1-v1_5).
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for t in 0..16 {
        w[t] = u32::from_be_bytes([
            block[t * 4],
            block[t * 4 + 1],
            block[t * 4 + 2],
            block[t * 4 + 3],
        ]);
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for t in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[t])
            .wrapping_add(w[t]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Incremental SHA-256, so large inputs can be hashed in chunks without a heap.
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                sha256_compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            sha256_compress(&mut self.state, &block);
            data = &data[64..];
        }
        self.buf[..data.len()].copy_from_slice(data);
        self.buf_len = data.len();
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total.wrapping_mul(8);
        let rem = self.buf_len;
        let mut block = self.buf;
        block[rem] = 0x80;
        for b in block.iter_mut().skip(rem + 1) {
            *b = 0;
        }
        if rem >= 56 {
            sha256_compress(&mut self.state, &block);
            block = [0u8; 64];
        }
        block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (j, word) in self.state.iter().enumerate() {
            out[j * 4..j * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// XORs `data` in place with a keystream `SHA256(key || counter)`, matching the
/// protector's payload cipher (VI-A bootstrap secret).
pub fn keystream_xor(key: &[u8; 32], data: &mut [u8]) {
    let mut ctr: u64 = 0;
    let mut off = 0;
    while off < data.len() {
        let mut seed = [0u8; 40];
        seed[..32].copy_from_slice(key);
        seed[32..40].copy_from_slice(&ctr.to_le_bytes());
        let ks = sha256(&seed);
        let n = (data.len() - off).min(32);
        for j in 0..n {
            data[off + j] ^= ks[j];
        }
        off += n;
        ctr += 1;
    }
}

pub fn base64_decode(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut written = 0;
    for &c in input {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(written)? = (acc >> bits) as u8;
            written += 1;
        }
    }
    Some(written)
}

/// Verifies an RSA PKCS#1 v1.5 signature over `message_hash` (a SHA-256 digest)
/// with the big-endian public key `(modulus, exponent)`.
pub fn rsa_pkcs1v15_verify(
    modulus: &[u8],
    exponent: &[u8],
    signature: &[u8],
    message_hash: &[u8; 32],
) -> bool {
    if modulus.len() != RSA_BYTES || signature.len() != RSA_BYTES || exponent.len() > RSA_BYTES {
        return false;
    }

    let n = U2048::from_be_slice(modulus);
    let s = U2048::from_be_slice(signature);

    let mut exp_buf = [0u8; RSA_BYTES];
    exp_buf[RSA_BYTES - exponent.len()..].copy_from_slice(exponent);
    let e = U2048::from_be_slice(&exp_buf);

    if s >= n {
        return false;
    }

    let modulus = match Odd::new(n).into_option() {
        Some(m) => m,
        None => return false,
    };
    let params = MontyParams::new(modulus);
    let em = MontyForm::new(&s, params).pow(&e).retrieve().to_be_bytes();

    // Expected EMSA-PKCS1-v1_5 encoding: 00 01 FF..FF 00 || DigestInfo || hash.
    let mut expected = [0u8; RSA_BYTES];
    expected[1] = 0x01;
    let ps_len = RSA_BYTES - 3 - (SHA256_DIGEST_INFO.len() + 32);
    for b in expected.iter_mut().skip(2).take(ps_len) {
        *b = 0xff;
    }
    let t_off = 3 + ps_len;
    expected[t_off..t_off + SHA256_DIGEST_INFO.len()].copy_from_slice(&SHA256_DIGEST_INFO);
    expected[t_off + SHA256_DIGEST_INFO.len()..].copy_from_slice(message_hash);

    em == expected
}
