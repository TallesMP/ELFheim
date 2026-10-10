use rand::Rng;
use rand::RngCore;
use rand::seq::SliceRandom;

use crate::elf::{align_up, write_u64};

pub const SIGNATURE_START: usize = 192;
pub const SIGNATURE_END: usize = 704;
pub const SECRET_START: usize = 128;
pub const ROOT_HASH_START: usize = 160;
pub const KEY_LEN: usize = 264;

pub fn encrypt_strings(image: &mut [u8], sealed: usize, secret: &[u8; 32]) {
    let strings: [(usize, &[u8]); 4] = [
        (704, b"/proc/self/exe\0\0"),
        (sealed, b"/proc/self/task\0"),
        (sealed + 16, b"status\0\0"),
        (sealed + 24, b"TracerPid:\0\0\0\0\0\0"),
    ];
    for (offset, value) in strings {
        for (i, byte) in value.iter().enumerate() {
            image[offset + i] = byte ^ secret[i];
        }
    }
}

pub fn public_key(modulus: &[u8], exponent: &[u8]) -> Result<[u8; KEY_LEN], &'static str> {
    if modulus.len() != 256
        || modulus[0] & 0x80 == 0
        || modulus[255] & 1 == 0
        || exponent.is_empty()
        || exponent.len() > 4
    {
        return Err("only RSA-2048 with an odd 32-bit public exponent is supported");
    }
    let exponent = exponent
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    if exponent < 3 || exponent & 1 == 0 {
        return Err("invalid RSA public exponent");
    }
    let mut bytes = [0u8; KEY_LEN];
    bytes[..256].copy_from_slice(modulus);
    bytes[256..].copy_from_slice(&exponent.to_le_bytes());
    Ok(bytes)
}

pub fn fragment_key(
    image: &mut Vec<u8>,
    key: &[u8; KEY_LEN],
    secret: &[u8; 32],
    rng: &mut impl RngCore,
) -> u64 {
    let mut fragments = Vec::new();
    let mut start = 0;
    while start < key.len() {
        let len = rng.gen_range(16..=32).min(key.len() - start);
        fragments.push((start, len));
        start += len;
    }
    fragments.shuffle(rng);
    let table = align_up(image.len() as u64, 8) as usize;
    image.resize(table + 8 + fragments.len() * 24, 0);
    write_u64(image, table, fragments.len() as u64);
    let mask = u64::from_le_bytes(secret[..8].try_into().unwrap());
    for (i, (destination, len)) in fragments.into_iter().enumerate() {
        let padding = rng.gen_range(16..=80);
        let old_len = image.len();
        image.resize(old_len + padding, 0);
        rng.fill_bytes(&mut image[old_len..]);
        let offset = image.len();
        image.extend((destination..destination + len).map(|j| key[j] ^ secret[j % 32]));
        let entry = table + 8 + i * 24;
        for (field, value, rotate) in [(0, offset, 17), (8, len, 29), (16, destination, 41)] {
            write_u64(
                image,
                entry + field,
                ((value as u64) ^ mask).rotate_left(rotate),
            );
        }
    }
    table as u64
}
