//! Minimal ELF64 surgery: inject a loadable segment by repurposing a `PT_NOTE`
//! program header into a `PT_LOAD` pointing at bytes appended to the file (the
//! Silvio Cesare technique), preserving every existing offset. Placement is two
//! steps ([`next_segment_placement`] then [`write_load_segment`]) so the blob may
//! depend on its own final virtual address.

use std::error::Error;
use std::fmt;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;

pub(crate) const PT_LOAD: u32 = 1;
pub(crate) const PT_NOTE: u32 = 4;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub(crate) const PAGE: u64 = 0x1000;

// ELF64 header field offsets.
pub(crate) const E_ENTRY: usize = 0x18;
pub(crate) const E_PHOFF: usize = 0x20;
pub(crate) const E_PHENTSIZE: usize = 0x36;
pub(crate) const E_PHNUM: usize = 0x38;

// ELF64 program header field offsets, relative to the entry start.
pub(crate) const P_TYPE: usize = 0x00;
pub(crate) const P_FLAGS: usize = 0x04;
pub(crate) const P_OFFSET: usize = 0x08;
pub(crate) const P_VADDR: usize = 0x10;
pub(crate) const P_PADDR: usize = 0x18;
pub(crate) const P_FILESZ: usize = 0x20;
pub(crate) const P_MEMSZ: usize = 0x28;
pub(crate) const P_ALIGN: usize = 0x30;
pub(crate) const PHDR64_SIZE: usize = 0x38;

#[derive(Debug)]
pub struct InjectError(String);

impl fmt::Display for InjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "elf injection: {}", self.0)
    }
}

impl Error for InjectError {}

fn err<T>(msg: impl Into<String>) -> Result<T, InjectError> {
    Err(InjectError(msg.into()))
}

/// A repurposable `PT_NOTE`, plus the top of the loaded image.
pub struct NoteSlot {
    pub note_ph: usize,
    pub max_vaddr_end: u64,
}

/// Validates the header, finds the first `PT_NOTE`, and the top `PT_LOAD` vaddr.
pub fn find_note_slot(data: &[u8]) -> Result<NoteSlot, InjectError> {
    validate_header(data)?;

    let phoff = read_u64(data, E_PHOFF) as usize;
    let phentsize = read_u16(data, E_PHENTSIZE) as usize;
    let phnum = read_u16(data, E_PHNUM) as usize;

    if phentsize < PHDR64_SIZE {
        return err("program header entry smaller than ELF64");
    }

    let mut note_ph: Option<usize> = None;
    let mut max_vaddr_end: u64 = 0;
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if ph + PHDR64_SIZE > data.len() {
            return err("program header table out of bounds");
        }
        match read_u32(data, ph + P_TYPE) {
            PT_NOTE if note_ph.is_none() => note_ph = Some(ph),
            PT_LOAD => {
                let end = read_u64(data, ph + P_VADDR) + read_u64(data, ph + P_MEMSZ);
                max_vaddr_end = max_vaddr_end.max(end);
            }
            _ => {}
        }
    }

    match note_ph {
        Some(note_ph) => Ok(NoteSlot {
            note_ph,
            max_vaddr_end,
        }),
        None => err("no PT_NOTE segment to repurpose in the input binary"),
    }
}

/// File offset and vaddr for the next injected segment. Both page-aligned, so the
/// `PT_LOAD` congruence (`p_vaddr == p_offset mod p_align`) holds by construction.
pub fn next_segment_placement(data: &[u8], slot: &NoteSlot) -> (u64, u64) {
    let offset = align_up(data.len() as u64, PAGE);
    let vaddr = align_up(slot.max_vaddr_end, PAGE) + PAGE;
    (offset, vaddr)
}

/// Appends `blob` at `offset` and rewrites the `PT_NOTE` at `note_ph` into a
/// `PT_LOAD` (with `flags`) pointing at it.
pub fn write_load_segment(
    data: &mut Vec<u8>,
    note_ph: usize,
    offset: u64,
    vaddr: u64,
    blob: &[u8],
    flags: u32,
) {
    data.resize(offset as usize, 0);
    data.extend_from_slice(blob);
    let len = blob.len() as u64;

    write_u32(data, note_ph + P_TYPE, PT_LOAD);
    write_u32(data, note_ph + P_FLAGS, flags);
    write_u64(data, note_ph + P_OFFSET, offset);
    write_u64(data, note_ph + P_VADDR, vaddr);
    write_u64(data, note_ph + P_PADDR, vaddr);
    write_u64(data, note_ph + P_FILESZ, len);
    write_u64(data, note_ph + P_MEMSZ, len);
    write_u64(data, note_ph + P_ALIGN, PAGE);
}

pub fn read_entry(data: &[u8]) -> u64 {
    read_u64(data, E_ENTRY)
}

pub fn set_entry(data: &mut [u8], entry: u64) {
    write_u64(data, E_ENTRY, entry);
}

fn validate_header(data: &[u8]) -> Result<(), InjectError> {
    if data.len() < 64 {
        return err("file smaller than ELF64 header");
    }
    if data[0..4] != ELF_MAGIC {
        return err("not an ELF file");
    }
    if data[4] != ELFCLASS64 {
        return err("only ELF64 is supported");
    }
    if data[5] != ELFDATA2LSB {
        return err("only little-endian ELF is supported");
    }
    Ok(())
}

pub(crate) fn align_up(value: u64, align: u64) -> u64 {
    (value + align - 1) & !(align - 1)
}

pub(crate) fn read_u16(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([d[off], d[off + 1]])
}

pub(crate) fn read_u32(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]])
}

pub(crate) fn read_u64(d: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[off..off + 8]);
    u64::from_le_bytes(b)
}

pub(crate) fn write_u32(d: &mut [u8], off: usize, v: u32) {
    d[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn write_u64(d: &mut [u8], off: usize, v: u64) {
    d[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
