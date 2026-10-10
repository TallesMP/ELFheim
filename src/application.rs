use std::ops::Range;

use crate::elf::{self, InjectError, Layout, PAGE, PF_R, PF_X, Segment};

pub struct Application {
    pub encrypted: Vec<Segment>,
    pub integrity: Vec<Segment>,
}

struct Section {
    name: String,
    kind: u32,
    flags: u64,
    address: u64,
    bytes: Range<usize>,
}

fn overlaps(a: &Range<u64>, b: &Range<u64>) -> bool {
    a.start < b.end && b.start < a.end
}

fn file_range(offset: u64, size: u64, data: &[u8]) -> Result<Range<usize>, InjectError> {
    let end = offset
        .checked_add(size)
        .filter(|end| *end <= data.len() as u64)
        .ok_or_else(|| elf::invalid("section or metadata outside the file"))?;
    Ok(offset as usize..end as usize)
}

fn sections(data: &[u8]) -> Result<(Vec<Section>, Range<usize>), InjectError> {
    let offset = elf::read_u64(data, 40);
    let count = elf::read_u16(data, 60);
    if offset == 0 {
        if count != 0 || elf::read_u16(data, 62) != 0 {
            return Err(elf::invalid("missing section header table"));
        }
        return Ok((Vec::new(), 0..0));
    }
    if elf::read_u16(data, 58) != 64 {
        return Err(elf::invalid("unsupported section header size"));
    }
    let first = file_range(offset, 64, data)?.start;
    let count = if count == 0 {
        elf::read_u64(data, first + 32)
    } else {
        u64::from(count)
    };
    let size = count
        .checked_mul(64)
        .filter(|size| *size != 0)
        .ok_or_else(|| elf::invalid("invalid section header count"))?;
    let table = file_range(offset, size, data)?;
    let mut names = u64::from(elf::read_u16(data, 62));
    if names == 65535 {
        names = u64::from(elf::read_u32(data, first + 40));
    }
    if names >= count {
        return Err(elf::invalid("invalid section name table index"));
    }
    let strings = if names == 0 {
        &[][..]
    } else {
        let entry = first + names as usize * 64;
        if elf::read_u32(data, entry + 4) != 3 {
            return Err(elf::invalid("invalid section name table"));
        }
        &data[file_range(
            elf::read_u64(data, entry + 24),
            elf::read_u64(data, entry + 32),
            data,
        )?]
    };
    let mut result = Vec::new();
    for entry in (table.start..table.end).step_by(64) {
        let kind = elf::read_u32(data, entry + 4);
        if kind == 0 {
            continue;
        }
        let index = elf::read_u32(data, entry) as usize;
        let name = if strings.is_empty() && index == 0 {
            String::new()
        } else {
            let bytes = strings
                .get(index..)
                .ok_or_else(|| elf::invalid("section name outside string table"))?;
            let end = bytes
                .iter()
                .position(|byte| *byte == 0)
                .ok_or_else(|| elf::invalid("unterminated section name"))?;
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        };
        let bytes = if kind == 8 {
            0..0
        } else {
            file_range(
                elf::read_u64(data, entry + 24),
                elf::read_u64(data, entry + 32),
                data,
            )?
        };
        result.push(Section {
            name,
            kind,
            flags: elf::read_u64(data, entry + 8),
            address: elf::read_u64(data, entry + 16),
            bytes,
        });
    }
    Ok((result, table))
}

fn mapped_bytes<'a>(
    data: &'a [u8],
    layout: &Layout,
    address: u64,
    size: u64,
) -> Result<&'a [u8], InjectError> {
    let end = address
        .checked_add(size)
        .ok_or_else(|| elf::invalid("dynamic metadata address overflow"))?;
    let owner = layout
        .loads
        .iter()
        .find(|segment| address >= segment.vaddr && end <= segment.vaddr + segment.filesz)
        .ok_or_else(|| elf::invalid("dynamic metadata outside load segments"))?;
    let offset = owner.offset + address - owner.vaddr;
    Ok(&data[file_range(offset, size, data)?])
}

fn validate_dynamic(
    data: &[u8],
    layout: &Layout,
    protected: &[Segment],
    dynamic: &[(u64, u64)],
    interpreted: bool,
) -> Result<(), InjectError> {
    let value = |tag| {
        dynamic
            .iter()
            .find(|(kind, _)| *kind == tag)
            .map_or(0, |(_, value)| *value)
    };
    if interpreted && value(33) != 0 {
        return Err(elf::invalid(
            "dynamic preinitializers run before decryption and are unsupported",
        ));
    }
    for &(tag, address) in dynamic {
        if address != 0
            && matches!(
                tag,
                4 | 5
                    | 6
                    | 7
                    | 17
                    | 23
                    | 36
                    | 0x6fff_fef5
                    | 0x6fff_fff0
                    | 0x6fff_fffc
                    | 0x6fff_fffe
            )
            && protected
                .iter()
                .any(|segment| address >= segment.vaddr && address < segment.vaddr + segment.filesz)
        {
            return Err(elf::invalid(
                "dynamic loader metadata overlaps application encryption",
            ));
        }
    }
    let symbol_table = value(6);
    let symbol_size = value(11);
    let mut tables = vec![
        (value(7), value(8), value(9)),
        (value(17), value(18), value(19)),
    ];
    if value(2) != 0 {
        let stride = match value(20) {
            7 => 24,
            17 => 16,
            _ => return Err(elf::invalid("unsupported PLT relocation format")),
        };
        tables.push((value(23), value(2), stride));
    }
    for (address, size, stride) in tables {
        if size == 0 {
            continue;
        }
        if !matches!(stride, 16 | 24) || size % stride != 0 {
            return Err(elf::invalid("invalid dynamic relocation table"));
        }
        for item in mapped_bytes(data, layout, address, size)?.chunks_exact(stride as usize) {
            let target = elf::read_u64(item, 0);
            let info = elf::read_u64(item, 8);
            if interpreted && info as u32 == 37 {
                return Err(elf::invalid(
                    "dynamic IFUNC resolvers run before decryption and are unsupported",
                ));
            }
            if protected.iter().any(|segment| {
                overlaps(
                    &(target..target.saturating_add(16)),
                    &(segment.vaddr..segment.vaddr + segment.filesz),
                )
            }) {
                return Err(elf::invalid(
                    "relocation modifies an encrypted application region",
                ));
            }
            let index = info >> 32;
            if interpreted && index != 0 {
                if symbol_size != 24 {
                    return Err(elf::invalid("unsupported dynamic symbol size"));
                }
                let address = index
                    .checked_mul(24)
                    .and_then(|offset| symbol_table.checked_add(offset))
                    .ok_or_else(|| elf::invalid("dynamic symbol address overflow"))?;
                let symbol = mapped_bytes(data, layout, address, 24)?;
                if symbol[4] & 15 == 10 && elf::read_u16(symbol, 6) != 0 {
                    return Err(elf::invalid("application IFUNC resolver is unsupported"));
                }
            }
        }
    }
    let relr_size = value(35);
    if relr_size != 0 {
        if value(37) != 8 || relr_size % 8 != 0 {
            return Err(elf::invalid("invalid RELR relocation table"));
        }
        let mut next = 0u64;
        for item in mapped_bytes(data, layout, value(36), relr_size)?
            .as_chunks::<8>()
            .0
        {
            let entry = elf::read_u64(item, 0);
            let targets = if entry & 1 == 0 {
                next = entry
                    .checked_add(8)
                    .ok_or_else(|| elf::invalid("RELR address overflow"))?;
                vec![entry]
            } else {
                let mut targets = Vec::new();
                for bit in 1..64 {
                    if entry & (1u64 << bit) != 0 {
                        targets.push(
                            next.checked_add((bit - 1) * 8)
                                .ok_or_else(|| elf::invalid("RELR address overflow"))?,
                        );
                    }
                }
                next = next
                    .checked_add(63 * 8)
                    .ok_or_else(|| elf::invalid("RELR address overflow"))?;
                targets
            };
            for target in targets {
                if protected.iter().any(|segment| {
                    overlaps(
                        &(target..target.saturating_add(8)),
                        &(segment.vaddr..segment.vaddr + segment.filesz),
                    )
                }) {
                    return Err(elf::invalid(
                        "RELR modifies an encrypted application region",
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn prepare(data: &mut [u8], layout: &Layout) -> Result<Application, InjectError> {
    let (sections, table) = sections(data)?;
    let phoff = elf::read_u64(data, 32) as usize;
    let phend = phoff + usize::from(elf::read_u16(data, 56)) * 56;
    let mut reserved = vec![0..64u64, phoff as u64..phend as u64];
    let mut mapped = Vec::new();
    let mut dynamic = Vec::new();
    let mut interpreted = false;
    for ph in (phoff..phend).step_by(56) {
        let kind = elf::read_u32(data, ph);
        let offset = elf::read_u64(data, ph + 8);
        let size = elf::read_u64(data, ph + 32);
        if size == 0 {
            continue;
        }
        let bytes = file_range(offset, size, data)?;
        mapped.push(offset..offset + size);
        if kind != 1 {
            reserved.push(offset..offset + size);
        }
        interpreted |= kind == 3;
        if kind == 2 {
            if !size.is_multiple_of(16) {
                return Err(elf::invalid("invalid dynamic segment size"));
            }
            for item in data[bytes].as_chunks::<16>().0 {
                let tag = elf::read_u64(item, 0);
                if tag == 0 {
                    break;
                }
                dynamic.push((tag, elf::read_u64(item, 8)));
            }
        }
    }
    let mut encrypted = Vec::new();
    let mut integrity: Vec<_> = layout
        .loads
        .iter()
        .filter(|segment| segment.flags & PF_X != 0)
        .cloned()
        .collect();
    for segment in &integrity {
        if segment.filesz == 0 {
            continue;
        }
        let bytes = segment.offset..segment.offset + segment.filesz;
        let mut ranges = vec![bytes];
        for keep in &reserved {
            let mut split = Vec::new();
            for range in ranges {
                if overlaps(&range, keep) {
                    if range.start < keep.start {
                        split.push(range.start..keep.start);
                    }
                    if keep.end < range.end {
                        split.push(keep.end..range.end);
                    }
                } else {
                    split.push(range);
                }
            }
            ranges = split;
        }
        for range in ranges {
            encrypted.push(Segment {
                offset: range.start,
                vaddr: segment.vaddr + range.start - segment.offset,
                filesz: range.end - range.start,
                memsz: range.end - range.start,
                flags: segment.flags,
            });
        }
    }
    for section in &sections {
        if section.kind != 1
            || section.flags & 7 != 2
            || section.bytes.is_empty()
            || !(section.name == ".rodata"
                || section.name.starts_with(".rodata.")
                || section.name == ".srodata"
                || section.name.starts_with(".srodata."))
        {
            continue;
        }
        let offset = section.bytes.start as u64;
        let size = section.bytes.len() as u64;
        let owner = layout.loads.iter().find(|segment| {
            (segment.flags == PF_R || segment.flags == (PF_R | PF_X))
                && offset >= segment.offset
                && offset + size <= segment.offset + segment.filesz
                && section.address == segment.vaddr + offset - segment.offset
        });
        let owner = owner
            .ok_or_else(|| elf::invalid("read-only data is not in an immutable load segment"))?;
        if reserved
            .iter()
            .any(|range| overlaps(range, &(offset..offset + size)))
        {
            return Err(elf::invalid("read-only data overlaps loader metadata"));
        }
        if sections.iter().any(|other| {
            !std::ptr::eq(section, other)
                && !other.bytes.is_empty()
                && overlaps(
                    &(offset..offset + size),
                    &(other.bytes.start as u64..other.bytes.end as u64),
                )
        }) {
            return Err(elf::invalid("overlapping read-only sections"));
        }
        if owner.flags & PF_X != 0 {
            if encrypted.iter().any(|region| {
                offset >= region.offset && offset + size <= region.offset + region.filesz
            }) {
                continue;
            }
            return Err(elf::invalid(
                "read-only data is not fully covered by encryption",
            ));
        }
        let region = Segment {
            offset,
            vaddr: section.address,
            filesz: size,
            memsz: size,
            flags: PF_R,
        };
        encrypted.push(region.clone());
        integrity.push(region);
    }
    if encrypted.is_empty() || encrypted.len() > 256 {
        return Err(elf::invalid(
            "unsupported number of encrypted application regions",
        ));
    }
    encrypted.sort_by_key(|segment| segment.vaddr);
    for (index, region) in encrypted.iter().enumerate() {
        let pages = (region.vaddr & !(PAGE - 1))..elf::align_up(region.vaddr + region.filesz, PAGE);
        if region.flags & !(PF_R | PF_X) != 0
            || layout.loads.iter().any(|other| {
                other.flags != region.flags
                    && overlaps(
                        &pages,
                        &((other.vaddr & !(PAGE - 1))
                            ..elf::align_up(other.vaddr + other.memsz, PAGE)),
                    )
            })
        {
            return Err(elf::invalid(
                "encrypted pages have conflicting load permissions",
            ));
        }
        if layout.loads.iter().any(|other| {
            overlaps(
                &(region.offset..region.offset + region.filesz),
                &(other.offset..other.offset + other.filesz),
            ) && i128::from(region.vaddr) - i128::from(region.offset)
                != i128::from(other.vaddr) - i128::from(other.offset)
        }) {
            return Err(elf::invalid(
                "encrypted file bytes have aliased load mappings",
            ));
        }
        if encrypted[index + 1..].iter().any(|other| {
            overlaps(
                &(region.offset..region.offset + region.filesz),
                &(other.offset..other.offset + other.filesz),
            )
        }) {
            return Err(elf::invalid("overlapping encrypted file regions"));
        }
    }
    validate_dynamic(data, layout, &encrypted, &dynamic, interpreted)?;
    if interpreted {
        for section in &sections {
            if section.kind == 11 {
                for symbol in data[section.bytes.clone()].as_chunks::<24>().0 {
                    if symbol[4] & 15 == 10 && elf::read_u16(symbol, 6) != 0 {
                        return Err(elf::invalid("application IFUNC resolver is unsupported"));
                    }
                }
            }
        }
    }
    let mut erase: Vec<_> = sections
        .iter()
        .filter(|section| section.flags & 2 == 0 && !section.bytes.is_empty())
        .map(|section| section.bytes.clone())
        .collect();
    if !table.is_empty() {
        erase.push(table);
    }
    for bytes in &erase {
        let range = bytes.start as u64..bytes.end as u64;
        if reserved
            .iter()
            .chain(mapped.iter())
            .any(|keep| overlaps(&range, keep))
        {
            return Err(elf::invalid(
                "removable metadata overlaps a loaded file region",
            ));
        }
    }
    for bytes in erase {
        data[bytes].fill(0);
    }
    elf::write_u64(data, 40, 0);
    data[58..64].fill(0);
    Ok(Application {
        encrypted,
        integrity,
    })
}
