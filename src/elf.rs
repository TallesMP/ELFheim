use std::error::Error;
use std::fmt;

pub const PAGE: u64 = 4096;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

#[derive(Debug)]
pub struct InjectError(String);

impl fmt::Display for InjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "elf injection: {}", self.0)
    }
}

impl Error for InjectError {}

#[derive(Clone)]
pub struct Segment {
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

pub struct Layout {
    pub entry: u64,
    pub note_ph: usize,
    pub loads: Vec<Segment>,
}

pub(crate) fn invalid(message: &str) -> InjectError {
    InjectError(message.into())
}

pub fn inspect(data: &[u8]) -> Result<Layout, InjectError> {
    if data.len() < 64 {
        return Err(invalid("file smaller than ELF64 header"));
    }
    if &data[..4] != b"\x7fELF" || data[4] != 2 || data[5] != 1 {
        return Err(invalid("expected a little-endian ELF64 executable"));
    }
    if read_u16(data, 18) != 62 || !matches!(read_u16(data, 16), 2 | 3) {
        return Err(invalid(
            "only x86-64 ET_EXEC/ET_DYN executables are supported",
        ));
    }
    if data[6] != 1 || read_u32(data, 20) != 1 || read_u16(data, 52) != 64 {
        return Err(invalid("invalid ELF version or header size"));
    }
    let phoff = read_u64(data, 32);
    let count = read_u16(data, 56) as u64;
    if read_u16(data, 54) != 56 || count == 0 || count == 65535 {
        return Err(invalid("invalid or unsupported program header table"));
    }
    let end = phoff
        .checked_add(count * 56)
        .ok_or_else(|| invalid("program header overflow"))?;
    if end > data.len() as u64 {
        return Err(invalid("program header table out of bounds"));
    }
    let mut loads = Vec::new();
    let mut notes = Vec::new();
    let mut dynamics = Vec::new();
    let mut last_load = 0;
    for i in 0..count {
        let ph = (phoff + i * 56) as usize;
        let kind = read_u32(data, ph);
        let segment = Segment {
            flags: read_u32(data, ph + 4),
            offset: read_u64(data, ph + 8),
            vaddr: read_u64(data, ph + 16),
            filesz: read_u64(data, ph + 32),
            memsz: read_u64(data, ph + 40),
        };
        if matches!(kind, 1 | 2) {
            let end = segment
                .offset
                .checked_add(segment.filesz)
                .ok_or_else(|| invalid("segment file overflow"))?;
            let vend = segment
                .vaddr
                .checked_add(segment.memsz)
                .ok_or_else(|| invalid("segment address overflow"))?;
            if end > data.len() as u64 || segment.filesz > segment.memsz || vend >= (1 << 47) {
                return Err(invalid("invalid segment bounds"));
            }
        }
        match kind {
            1 => {
                let align = read_u64(data, ph + 48);
                if align > 1
                    && (!align.is_power_of_two() || segment.offset % align != segment.vaddr % align)
                {
                    return Err(invalid("invalid segment alignment"));
                }
                if segment.offset % PAGE != segment.vaddr % PAGE {
                    return Err(invalid("segment is not page-congruent"));
                }
                if segment.flags & PF_X != 0
                    && (segment.flags & PF_W != 0 || segment.flags & PF_R == 0)
                {
                    return Err(invalid(
                        "executable segments must be readable and not writable",
                    ));
                }
                if loads.last().is_some_and(|previous: &Segment| {
                    previous.vaddr + previous.memsz > segment.vaddr
                }) {
                    return Err(invalid("overlapping or unordered load segments"));
                }
                last_load = ph;
                loads.push(segment);
            }
            2 => dynamics.push(segment),
            4 => notes.push(ph),
            _ => {}
        }
    }
    let entry = read_u64(data, 24);
    if !loads
        .iter()
        .any(|s| s.flags & PF_X != 0 && entry >= s.vaddr && entry < s.vaddr + s.filesz)
    {
        return Err(invalid("entry point is not in executable file-backed code"));
    }
    if loads.len() > 128 {
        return Err(invalid("too many load segments"));
    }
    for dynamic in dynamics {
        let bytes = &data[dynamic.offset as usize..(dynamic.offset + dynamic.filesz) as usize];
        let mut rela = (0u64, 0u64, 24u64);
        let mut rel = (0u64, 0u64, 16u64);
        for item in bytes.as_chunks::<16>().0 {
            let tag = read_u64(item, 0);
            let value = read_u64(item, 8);
            match tag {
                0 => break,
                22 => {
                    return Err(invalid(
                        "text relocations are unsupported for memory integrity",
                    ));
                }
                30 if value & 4 != 0 => return Err(invalid("DF_TEXTREL is unsupported")),
                7 => rela.0 = value,
                8 => rela.1 = value,
                9 => rela.2 = value,
                17 => rel.0 = value,
                18 => rel.1 = value,
                19 => rel.2 = value,
                _ => {}
            }
        }
        for (address, size, stride) in [rela, rel] {
            if size == 0 {
                continue;
            }
            if stride < 16 || size % stride != 0 {
                return Err(invalid("invalid relocation table"));
            }
            let owner = loads
                .iter()
                .find(|s| {
                    address >= s.vaddr
                        && address
                            .checked_add(size)
                            .is_some_and(|end| end <= s.vaddr + s.filesz)
                })
                .ok_or_else(|| invalid("relocation table outside load segments"))?;
            let start = owner.offset + address - owner.vaddr;
            for item in data[start as usize..(start + size) as usize].chunks_exact(stride as usize)
            {
                let target = read_u64(item, 0);
                if loads.iter().any(|s| {
                    s.flags & PF_X != 0
                        && target < s.vaddr + s.memsz
                        && target.saturating_add(8) > s.vaddr
                }) {
                    return Err(invalid("relocation modifies executable code"));
                }
            }
        }
    }
    let note_ph = notes
        .into_iter()
        .find(|ph| *ph > last_load)
        .ok_or_else(|| invalid("no PT_NOTE after the last PT_LOAD to repurpose"))?;
    Ok(Layout {
        entry,
        note_ph,
        loads,
    })
}

pub fn placement(data: &[u8], layout: &Layout) -> Result<(u64, u64), InjectError> {
    let end = layout
        .loads
        .iter()
        .map(|s| s.vaddr + s.memsz)
        .max()
        .unwrap_or(0);
    let vaddr = align_up(end, PAGE)
        .checked_add(PAGE)
        .ok_or_else(|| invalid("load address overflow"))?;
    if vaddr >= (1 << 47) {
        return Err(invalid("injected address outside userspace"));
    }
    Ok((align_up(data.len() as u64, PAGE), vaddr))
}

pub fn inject(data: &mut Vec<u8>, note_ph: usize, offset: u64, vaddr: u64, blob: &[u8]) {
    data.resize(offset as usize, 0);
    data.extend_from_slice(blob);
    write_u32(data, note_ph, 1);
    write_u32(data, note_ph + 4, PF_R | PF_X);
    for (field, value) in [
        (8, offset),
        (16, vaddr),
        (24, vaddr),
        (32, blob.len() as u64),
        (40, blob.len() as u64),
        (48, PAGE),
    ] {
        write_u64(data, note_ph + field, value);
    }
    write_u64(data, 24, vaddr);
}

pub fn align_up(value: u64, align: u64) -> u64 {
    (value + align - 1) & !(align - 1)
}

pub fn read_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap())
}

pub fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

pub fn read_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

pub fn write_u32(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn write_u64(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
