#![no_std]
#![no_main]

//! ELFheim loader stub: new entry point that validates the embedded license
//! against the developer's public key, then jumps to the original entry (or
//! exits silently). Freestanding: no libc, direct syscalls.

mod crypto;
mod mem;

use core::panic::PanicInfo;

use crypto::{base64_decode, rsa_pkcs1v15_verify, sha256, RSA_BYTES};

/// Silent-termination code on invalid license (distinct from success for tests).
const SILENT_EXIT_CODE: i32 = 42;

/// Sentinels the protector overwrites (must match `SENTINELS` in `src/loader.rs`),
/// relative to the injected image base: [0] delta to original entry, [1] offset
/// to payload, [2] this array's own offset (to recover base from its RIP address).
#[no_mangle]
#[used]
static PATCH: [u64; 3] = [
    0xE1F0_0D01_C0DE_5A01,
    0xE1F0_0D02_C0DE_5A02,
    0xE1F0_0D03_C0DE_5A03,
];

// Entry trampoline: preserve initial rsp/rdx, validate, then jmp to the entry
// returned in rax (validator never returns on failure).
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "  mov r15, rsp", // preserve initial stack pointer (callee-saved)
    "  mov r14, rdx", // preserve rtld_fini (callee-saved)
    "  and rsp, -16", // align for the SysV call
    "  call stub_validate",
    "  mov rsp, r15",
    "  mov rdx, r14",
    "  jmp rax",
);

#[no_mangle]
extern "C" fn stub_validate() -> usize {
    unsafe {
        let patch_addr = core::ptr::addr_of!(PATCH) as usize;
        let patch_off = core::ptr::read_volatile(core::ptr::addr_of!(PATCH[2])) as usize;
        let base = patch_addr.wrapping_sub(patch_off);

        apply_relocs(base); // before touching any relocated global

        let delta_entry = core::ptr::read_volatile(core::ptr::addr_of!(PATCH[0])) as i64;
        let delta_payload = core::ptr::read_volatile(core::ptr::addr_of!(PATCH[1])) as i64;
        let orig_entry = base.wrapping_add(delta_entry as usize);
        let payload = base.wrapping_add(delta_payload as usize) as *const u8;

        if !validate(payload) {
            sys_exit_group(SILENT_EXIT_CODE);
        }
        orig_entry
    }
}

/// Self-relocation: applies the stub's own `R_X86_64_RELATIVE` entries against
/// `base` (walking `PT_DYNAMIC`/`.rela.dyn`), since the load address is unknown
/// at build time. Uses only direct memory access.
unsafe fn apply_relocs(base: usize) {
    const PT_DYNAMIC: u32 = 2;
    const DT_NULL: u64 = 0;
    const DT_RELA: u64 = 7;
    const DT_RELASZ: u64 = 8;
    const DT_RELAENT: u64 = 9;
    const R_X86_64_RELATIVE: u64 = 8;

    let e_phoff = rd64(base + 0x20) as usize;
    let e_phentsize = rd16(base + 0x36) as usize;
    let e_phnum = rd16(base + 0x38) as usize;

    let mut dyn_vaddr = 0usize;
    let mut i = 0;
    while i < e_phnum {
        let ph = base + e_phoff + i * e_phentsize;
        if rd32(ph) == PT_DYNAMIC {
            dyn_vaddr = rd64(ph + 0x10) as usize; // p_vaddr
            break;
        }
        i += 1;
    }
    if dyn_vaddr == 0 {
        return;
    }

    let dynp = base + dyn_vaddr;
    let mut rela = 0usize;
    let mut relasz = 0usize;
    let mut relaent = 24usize;
    let mut j = 0;
    loop {
        let tag = rd64(dynp + j * 16);
        let val = rd64(dynp + j * 16 + 8) as usize;
        match tag {
            DT_NULL => break,
            DT_RELA => rela = val,
            DT_RELASZ => relasz = val,
            DT_RELAENT => relaent = val,
            _ => {}
        }
        j += 1;
    }
    if rela == 0 || relaent == 0 {
        return;
    }

    let mut off = 0usize;
    while off < relasz {
        let ent = base + rela + off;
        let r_offset = rd64(ent) as usize;
        let r_info = rd64(ent + 8);
        let r_addend = rd64(ent + 16) as usize;
        if (r_info & 0xffff_ffff) == R_X86_64_RELATIVE {
            core::ptr::write_unaligned((base + r_offset) as *mut usize, base + r_addend);
        }
        off += relaent;
    }
}

unsafe fn rd16(addr: usize) -> u16 {
    core::ptr::read_unaligned(addr as *const u16)
}

unsafe fn rd32(addr: usize) -> u32 {
    core::ptr::read_unaligned(addr as *const u32)
}

unsafe fn rd64(addr: usize) -> u64 {
    core::ptr::read_unaligned(addr as *const u64)
}

/// Parses the injected payload (layout in `src/payload.rs`) and verifies it.
unsafe fn validate(payload: *const u8) -> bool {
    let magic = core::slice::from_raw_parts(payload, 8);
    if magic != b"ELFHDATA" {
        return false;
    }

    let mut off = 10; // skip magic (8) + version (2)
    let n_len = rd_u32(payload, off) as usize;
    off += 4;
    if n_len != RSA_BYTES {
        return false;
    }
    let modulus = core::slice::from_raw_parts(payload.add(off), n_len);
    off += n_len;

    let e_len = rd_u32(payload, off) as usize;
    off += 4;
    if e_len > RSA_BYTES {
        return false;
    }
    let exponent = core::slice::from_raw_parts(payload.add(off), e_len);
    off += e_len;

    let l_len = rd_u32(payload, off) as usize;
    off += 4;
    if l_len > 4096 {
        return false;
    }
    let license = core::slice::from_raw_parts(payload.add(off), l_len);

    verify_license(modulus, exponent, license)
}

/// Verifies the signature and expiration of a Base64 license token.
fn verify_license(modulus: &[u8], exponent: &[u8], license: &[u8]) -> bool {
    let mut decoded = [0u8; 512];
    let len = match base64_decode(license, &mut decoded) {
        Some(len) => len,
        None => return false,
    };
    // Token = metadata || signature, signature is one modulus wide.
    if len <= RSA_BYTES {
        return false;
    }
    let metadata = &decoded[..len - RSA_BYTES];
    let signature = &decoded[len - RSA_BYTES..len];

    let hash = sha256(metadata);
    if !rsa_pkcs1v15_verify(modulus, exponent, signature, &hash) {
        return false;
    }

    // expires_at: i64 LE at metadata offset 26 (see license.rs layout).
    if metadata.len() < 34 {
        return false;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&metadata[26..34]);
    let expires_at = i64::from_le_bytes(buf);
    if sys_time() > expires_at {
        return false;
    }

    true
}

unsafe fn rd_u32(p: *const u8, off: usize) -> u32 {
    let b = core::slice::from_raw_parts(p.add(off), 4);
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

unsafe fn sys_exit_group(code: i32) -> ! {
    core::arch::asm!(
        "syscall",
        in("rax") 231usize,
        in("rdi") code as usize,
        options(noreturn, nostack),
    );
}

fn sys_time() -> i64 {
    let seconds: usize;
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("rax") 201usize => seconds,
            in("rdi") 0usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    seconds as i64
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    unsafe { sys_exit_group(SILENT_EXIT_CODE) }
}
