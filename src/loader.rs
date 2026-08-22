//! Injects the loader stub and the data payload into a protected binary:
//! flattens the stub's image, patches its runtime placeholders, appends the
//! payload, injects the blob as one RWX segment, and redirects `e_entry`. At
//! runtime the stub self-relocates, validates the license, and jumps to the
//! original entry.

use std::error::Error;

use crate::elf;

/// The freestanding loader stub, embedded as its compiled ELF (see `build.rs`).
const STUB_ELF: &[u8] = include_bytes!(env!("STUB_ELF_PATH"));

/// Stub `PATCH` sentinels to locate and overwrite; must match `stub/src/main.rs`.
const SENTINELS: [u64; 3] = [
    0xE1F0_0D01_C0DE_5A01,
    0xE1F0_0D02_C0DE_5A02,
    0xE1F0_0D03_C0DE_5A03,
];

pub struct Protected {
    pub data: Vec<u8>,
    pub entry: u64,
    pub payload_vaddr: u64,
    pub segment_vaddr: u64,
    pub segment_len: u64,
}

/// The stub's loadable image flattened to a single span placeable at any base.
struct StubImage {
    image: Vec<u8>,
    entry_off: u64,
}

fn flatten_stub() -> StubImage {
    let d = STUB_ELF;
    let phoff = elf::read_u64(d, elf::E_PHOFF) as usize;
    let phentsize = elf::read_u16(d, elf::E_PHENTSIZE) as usize;
    let phnum = elf::read_u16(d, elf::E_PHNUM) as usize;

    let mut min_vaddr = u64::MAX;
    let mut max_vaddr = 0u64;
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if elf::read_u32(d, ph + elf::P_TYPE) != elf::PT_LOAD {
            continue;
        }
        let vaddr = elf::read_u64(d, ph + elf::P_VADDR);
        let memsz = elf::read_u64(d, ph + elf::P_MEMSZ);
        min_vaddr = min_vaddr.min(vaddr);
        max_vaddr = max_vaddr.max(vaddr + memsz);
    }
    assert!(min_vaddr != u64::MAX, "stub has no PT_LOAD segment");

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

/// Injects the loader stub and `payload` into `binary`.
pub fn protect_binary(mut binary: Vec<u8>, payload: &[u8]) -> Result<Protected, Box<dyn Error>> {
    let orig_entry = elf::read_entry(&binary);
    let slot = elf::find_note_slot(&binary)?;
    let (offset, vaddr) = elf::next_segment_placement(&binary, &slot);

    let stub = flatten_stub();
    let mut image = stub.image;

    // The PATCH array is contiguous: locate it by its first sentinel, require the
    // other two to follow.
    let patch_off = find_unique(&image, SENTINELS[0])?;
    if image[patch_off + 8..patch_off + 16] != SENTINELS[1].to_le_bytes()
        || image[patch_off + 16..patch_off + 24] != SENTINELS[2].to_le_bytes()
    {
        return Err("stub PATCH array is not laid out as expected".into());
    }

    let payload_off = elf::align_up(image.len() as u64, 16);
    let payload_vaddr = vaddr + payload_off;
    let entry = vaddr + stub.entry_off;

    // Patch values, all relative to the runtime image base (= segment vaddr).
    let delta_entry = (orig_entry as i64 - vaddr as i64) as u64;
    image[patch_off..patch_off + 8].copy_from_slice(&delta_entry.to_le_bytes());
    image[patch_off + 8..patch_off + 16].copy_from_slice(&payload_off.to_le_bytes());
    image[patch_off + 16..patch_off + 24].copy_from_slice(&(patch_off as u64).to_le_bytes());

    // blob = [patched stub image] [pad to 16] [payload].
    let mut blob = image;
    blob.resize(payload_off as usize, 0);
    blob.extend_from_slice(payload);

    elf::write_load_segment(
        &mut binary,
        slot.note_ph,
        offset,
        vaddr,
        &blob,
        elf::PF_R | elf::PF_W | elf::PF_X,
    );
    elf::set_entry(&mut binary, entry);

    Ok(Protected {
        data: binary,
        entry,
        payload_vaddr,
        segment_vaddr: vaddr,
        segment_len: blob.len() as u64,
    })
}
