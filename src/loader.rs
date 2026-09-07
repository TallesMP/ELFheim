//! Injects the loader stub and the data payload into a protected binary:
//! flattens the stub's image, computes the integrity signature and runtime
//! secret, patches the stub's runtime placeholders, scrubs the stub's dead
//! compiler strings (Section VII-F), appends the (encrypted) payload, injects the
//! blob as one RWX segment, and redirects `e_entry`. At runtime the stub
//! self-relocates, derives the key, decrypts the payload, checks integrity,
//! validates the license, and jumps to the original entry.

use std::error::Error;

use rand::rngs::OsRng;
use rand::RngCore;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha2::{Digest, Sha256};

use crate::elf;
use crate::payload::Payload;

/// The freestanding loader stub, embedded as its compiled ELF (see `build.rs`).
const STUB_ELF: &[u8] = include_bytes!(env!("STUB_ELF_PATH"));

/// Stub `PATCH` sentinels to locate and overwrite; must match `stub/src/main.rs`.
const SENTINELS: [u64; 9] = [
    0xE1F0_0D01_C0DE_5A01,
    0xE1F0_0D02_C0DE_5A02,
    0xE1F0_0D03_C0DE_5A03,
    0xE1F0_0D04_C0DE_5A04,
    0xE1F0_0D05_C0DE_5A05,
    0xE1F0_0D06_C0DE_5A06,
    0xE1F0_0D07_C0DE_5A07,
    0xE1F0_0D08_C0DE_5A08,
    0xE1F0_0D09_C0DE_5A09,
];

/// RSA-2048, matching the stub verifier.
const DRM_KEY_BITS: usize = 2048;
/// Bytes of the protected image hashed into the payload key.
const KEY_SELF_BYTES: u64 = 4096;

pub struct Protected {
    pub data: Vec<u8>,
    pub entry: u64,
    pub payload_vaddr: u64,
    pub segment_vaddr: u64,
    pub segment_len: u64,
}

/// The stub's loadable image flattened to a single span placeable at any base,
/// plus the offsets of its entry point, its executable code region, and its
/// writable region (excluded from the string scrub, which must not touch
/// relocation targets).
struct StubImage {
    image: Vec<u8>,
    entry_off: u64,
    text_off: u64,
    text_len: u64,
    data_off: u64,
    data_len: u64,
}

fn flatten_stub() -> StubImage {
    let d = STUB_ELF;
    let phoff = elf::read_u64(d, elf::E_PHOFF) as usize;
    let phentsize = elf::read_u16(d, elf::E_PHENTSIZE) as usize;
    let phnum = elf::read_u16(d, elf::E_PHNUM) as usize;

    let mut min_vaddr = u64::MAX;
    let mut max_vaddr = 0u64;
    let mut text = None;
    let mut w_lo = u64::MAX;
    let mut w_hi = 0u64;
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if elf::read_u32(d, ph + elf::P_TYPE) != elf::PT_LOAD {
            continue;
        }
        let vaddr = elf::read_u64(d, ph + elf::P_VADDR);
        let memsz = elf::read_u64(d, ph + elf::P_MEMSZ);
        min_vaddr = min_vaddr.min(vaddr);
        max_vaddr = max_vaddr.max(vaddr + memsz);
        let flags = elf::read_u32(d, ph + elf::P_FLAGS);
        if flags & elf::PF_X != 0 && flags & elf::PF_W == 0 {
            text = Some((vaddr, elf::read_u64(d, ph + elf::P_FILESZ)));
        }
        if flags & elf::PF_W != 0 {
            w_lo = w_lo.min(vaddr);
            w_hi = w_hi.max(vaddr + memsz);
        }
    }
    assert!(min_vaddr != u64::MAX, "stub has no PT_LOAD segment");
    let (text_vaddr, text_len) = text.expect("stub has no executable code segment");
    let (data_off, data_len) = if w_lo == u64::MAX {
        (0, 0)
    } else {
        (w_lo - min_vaddr, w_hi - w_lo)
    };

    let mut image = vec![0u8; (max_vaddr - min_vaddr) as usize];
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if elf::read_u32(d, ph + elf::P_TYPE) != elf::PT_LOAD {
            continue;
        }
        let offset = elf::read_u64(d, ph + elf::P_OFFSET) as usize;
        let filesz = elf::read_u64(d, ph + elf::P_FILESZ) as usize;
        let vaddr = elf::read_u64(d, ph + elf::P_VADDR);
        let dst = (vaddr - min_vaddr) as usize;
        image[dst..dst + filesz].copy_from_slice(&d[offset..offset + filesz]);
    }

    StubImage {
        image,
        entry_off: elf::read_entry(d) - min_vaddr,
        text_off: text_vaddr - min_vaddr,
        text_len,
        data_off,
        data_len,
    }
}

fn find_unique(image: &[u8], needle: u64) -> Result<usize, Box<dyn Error>> {
    let bytes = needle.to_le_bytes();
    let mut found = None;
    for (i, window) in image.windows(8).enumerate() {
        if window == bytes {
            if found.is_some() {
                return Err(
                    format!("sentinel {needle:#018x} occurs more than once in the stub").into(),
                );
            }
            found = Some(i);
        }
    }
    found.ok_or_else(|| format!("sentinel {needle:#018x} not found in the stub").into())
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// XORs `data` in place with `SHA256(key || counter)`; must match the stub.
fn keystream_xor(key: &[u8; 32], data: &mut [u8]) {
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

/// Scrambles compiler-embedded panic strings (crate paths, arithmetic messages,
/// source file names) in the injected image (article Section VII-F, applied at
/// the binary level). They are dead data — the stub's panic handler ignores them
/// — but reveal the protection logic to `strings`/static analysis. Only printable
/// runs of length >= 6 containing a known giveaway are touched, and never the
/// executable code, the writable (relocated) region, or the PATCH slots, so live
/// constants and relocations are preserved.
fn scrub_strings(image: &mut [u8], code: (u64, u64), data: (u64, u64), patch: (u64, u64), x1b: &[u8; 8]) {
    const NEEDLES: [&[u8]; 22] = [
        b".cargo", b"/home/", b"src/", b".rs", b"index out of bounds", b"slice",
        b"range ", b"modular", b"multiplication", b"divisor", b"shift", b"bounds",
        b"length", b"does not match", b"should exist", b"mismatch", b"panicked",
        b"assertion", b"overflow", b"capacity", b"unreachable", b"attempt to",
    ];
    let printable = |b: u8| (0x20..0x7f).contains(&b);
    let overlaps = |s: usize, e: usize, r: (u64, u64)| (s as u64) < r.0 + r.1 && r.0 < e as u64;

    let mut i = 0;
    while i < image.len() {
        if !printable(image[i]) {
            i += 1;
            continue;
        }
        let s = i;
        while i < image.len() && printable(image[i]) {
            i += 1;
        }
        let e = i;
        if e - s < 6 || overlaps(s, e, code) || overlaps(s, e, data) || overlaps(s, e, patch) {
            continue;
        }
        let run = &image[s..e];
        let has_needle = NEEDLES.iter().any(|n| run.windows(n.len()).any(|w| w == *n));
        // Free-form panic prose: a long printable run with a space. The only such
        // live constant (the payload magic) is encrypted, so this is safe.
        let prose = run.len() >= 8 && run.contains(&b' ');
        if has_needle || prose {
            for (k, j) in (s..e).enumerate() {
                image[j] ^= x1b[j % 8] ^ (k as u8).wrapping_mul(31).wrapping_add(0x5a);
            }
        }
    }
}

/// Injects the loader stub and payload into `binary`, applying every anti-tamper
/// layer: runtime-secret bootstrap, self-hash signature and payload encryption.
pub fn protect_binary(
    mut binary: Vec<u8>,
    dev_modulus: &[u8],
    dev_exponent: &[u8],
    license: &[u8],
) -> Result<Protected, Box<dyn Error>> {
    let orig_entry = elf::read_entry(&binary);
    let orig_len = binary.len() as u64;
    let slot = elf::find_note_slot(&binary)?;
    let (offset, vaddr) = elf::next_segment_placement(&binary, &slot);

    let stub = flatten_stub();
    let mut image = stub.image;

    let patch_off = find_unique(&image, SENTINELS[0])?;
    for (i, sentinel) in SENTINELS.iter().enumerate() {
        let at = patch_off + i * 8;
        if image[at..at + 8] != sentinel.to_le_bytes() {
            return Err("stub PATCH array is not laid out as expected".into());
        }
    }

    // Runtime secret and integrity signature over the code region (XOR x1).
    let mut rng = OsRng;
    let x1 = rng.next_u64();
    let x1b = x1.to_le_bytes();

    // Hash and scan the code region, excluding the PATCH slots (they may fall in
    // this region and are overwritten below), aligned byte-for-byte with the stub.
    let patch_len = SENTINELS.len() * 8;
    let text_off = stub.text_off as usize;
    let text_len = stub.text_len as usize;
    let mut masked = Vec::with_capacity(text_len);
    let mut cc_count = 0u64;
    for i in 0..text_len {
        let abs = text_off + i;
        if abs >= patch_off && abs < patch_off + patch_len {
            continue;
        }
        let byte = image[abs];
        if byte == 0xCC {
            cc_count += 1;
        }
        masked.push(byte ^ x1b[i % 8]);
    }
    let digest = sha256(&masked);

    let drm_priv = RsaPrivateKey::new(&mut rng, DRM_KEY_BITS)?;
    let drm_pub = drm_priv.to_public_key();
    let h1 = drm_priv.sign(Pkcs1v15Sign::new::<Sha256>(), &digest)?;

    let payload = Payload {
        dev_modulus: dev_modulus.to_vec(),
        dev_exponent: dev_exponent.to_vec(),
        license: license.to_vec(),
        drm_modulus: drm_pub.n().to_bytes_be(),
        drm_exponent: drm_pub.e().to_bytes_be(),
        h1,
    }
    .serialize();
    let payload_len = payload.len() as u64;

    let payload_off = elf::align_up(image.len() as u64, 16);
    let payload_vaddr = vaddr + payload_off;
    let entry = vaddr + stub.entry_off;
    let key_bytes = KEY_SELF_BYTES.min(orig_len);

    let values = [
        (orig_entry as i64 - vaddr as i64) as u64, // [0] delta to original entry
        payload_off,                               // [1] payload offset
        patch_off as u64,                          // [2] PATCH self offset
        x1,                                        // [3] runtime secret
        key_bytes,                                 // [4] self bytes for the key
        payload_len,                               // [5] payload length
        stub.text_off,                             // [6] code region offset
        stub.text_len,                             // [7] code region length
        cc_count,                                  // [8] expected 0xCC count
    ];
    for (i, v) in values.iter().enumerate() {
        let at = patch_off + i * 8;
        image[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    // VII-F: scramble the dead compiler panic strings in the injected image.
    scrub_strings(
        &mut image,
        (stub.text_off, stub.text_len),
        (stub.data_off, stub.data_len),
        (patch_off as u64, patch_len as u64),
        &x1b,
    );

    // blob = [patched stub image] [pad to 16] [plaintext payload].
    let mut blob = image;
    blob.resize(payload_off as usize, 0);
    blob.extend_from_slice(&payload);

    elf::write_load_segment(
        &mut binary,
        slot.note_ph,
        offset,
        vaddr,
        &blob,
        elf::PF_R | elf::PF_W | elf::PF_X,
    );
    elf::set_entry(&mut binary, entry);

    // Derive the key from the finalized head and encrypt the payload in place.
    let head = sha256(&binary[..key_bytes as usize]);
    let mut seed = [0u8; 40];
    seed[..8].copy_from_slice(&x1b);
    seed[8..40].copy_from_slice(&head);
    let key = sha256(&seed);

    let pstart = offset as usize + payload_off as usize;
    keystream_xor(&key, &mut binary[pstart..pstart + payload_len as usize]);

    Ok(Protected {
        data: binary,
        entry,
        payload_vaddr,
        segment_vaddr: vaddr,
        segment_len: blob.len() as u64,
    })
}
