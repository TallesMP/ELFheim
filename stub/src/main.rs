#![no_std]
#![no_main]

//! ELFheim loader stub and new entry point. Recovers the runtime secret, derives
//! the payload key from itself via `/proc/self/exe`, decrypts the payload, runs
//! anti-debug, self-hash and breakpoint checks, validates the embedded license,
//! then jumps to the original entry (or terminates silently). Freestanding: no
//! libc, direct syscalls.

mod antidebug;
mod crypto;
mod integrity;
mod mem;
mod obf;
mod obfstr;
mod response;
mod sys;

use core::panic::PanicInfo;

use crypto::{base64_decode, rsa_pkcs1v15_verify, sha256, Sha256, RSA_BYTES};
use obfstr::{dec, enc};

/// Sentinels the protector overwrites (must match `SENTINELS` in `src/loader.rs`),
/// all relative to the injected image base:
///   [0] delta to original entry     [1] offset to payload   [2] this array offset
///   [3] runtime secret x1           [4] bytes of self to hash for the key
///   [5] payload length              [6] code region offset  [7] code region length
///   [8] expected 0xCC count in code
#[no_mangle]
#[used]
static PATCH: [u64; 9] = [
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

/// `/proc/self/exe`, obfuscated; read to derive the payload key and to bind the
/// key to the on-disk image (any tamper corrupts it).
static EXE_PATH: [u8; 15] = enc(b"/proc/self/exe\0");

/// Payload magic, obfuscated so the literal does not reveal the payload format.
static MAGIC: [u8; 8] = enc(b"ELFHDATA");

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

/// The validation sequence, control-flow flattened (VII-B): the linear chain of
/// checks is driven by an opaque dispatcher state so the real order is not
/// recoverable from the CFG. Opaque predicates and decoys (VII-B/VII-C) are
/// interleaved. The behaviour is identical to the straight-line version: any
/// failed check terminates; success returns the original entry.
#[no_mangle]
extern "C" fn stub_validate() -> usize {
    unsafe {
        let patch_off = patch(2) as usize;
        let base = (core::ptr::addr_of!(PATCH) as usize).wrapping_sub(patch_off);
        let patch_len = core::mem::size_of::<[u64; 9]>();

        let mut x1 = 0u64;
        let mut key_bytes = 0usize;
        let mut payload_off = 0usize;
        let mut payload_len = 0usize;
        let mut text_off = 0usize;
        let mut text_len = 0usize;
        let mut cc_count = 0u64;
        let mut parsed: Option<Parsed> = None;

        let entry;
        let mut st = obf::next(0xA1);
        loop {
            st = match st {
                // Relocate before touching any relocated global.
                0xA1 => {
                    apply_relocs(base);
                    obf::next(0x3C)
                }
                // VI-C: anti-debug.
                0x3C => {
                    if antidebug::detected() {
                        response::terminate();
                    }
                    obf::next(0x77)
                }
                // Load the runtime placeholders.
                0x77 => {
                    x1 = patch(3);
                    key_bytes = patch(4) as usize;
                    payload_off = patch(1) as usize;
                    payload_len = patch(5) as usize;
                    text_off = patch(6) as usize;
                    text_len = patch(7) as usize;
                    cc_count = patch(8);
                    obf::next(0x12)
                }
                // VI-A: derive the key from x1 and the on-disk image, then decrypt.
                0x12 => {
                    let payload = base.wrapping_add(payload_off) as *mut u8;
                    let key = derive_key(x1, key_bytes);
                    crypto::keystream_xor(&key, core::slice::from_raw_parts_mut(payload, payload_len));
                    if obf::opaque_false() && obf::decoy_magic(payload, payload_len) {
                        response::terminate();
                    }
                    parsed = parse(payload, payload_len);
                    if parsed.is_none() {
                        response::terminate();
                    }
                    obf::next(0x5B)
                }
                // VI-B / VI-C: integrity of the security code (PATCH excluded).
                0x5B => {
                    let p = parsed.unwrap_unchecked();
                    let ok = integrity::self_hash_ok(
                        base, text_off, text_len, patch_off, patch_len, x1,
                        p.drm_mod(), p.drm_exp(), p.h1(),
                    );
                    if !(ok && obf::opaque_true()) {
                        response::terminate();
                    }
                    if obf::opaque_false() {
                        core::hint::black_box(obf::decoy_sum(base, text_len));
                    }
                    if !integrity::breakpoints_ok(base, text_off, text_len, patch_off, patch_len, cc_count) {
                        response::terminate();
                    }
                    obf::next(0x2E)
                }
                // Section IV: license.
                0x2E => {
                    let p = parsed.unwrap_unchecked();
                    if !verify_license(p.dev_mod(), p.dev_exp(), p.license()) {
                        response::terminate();
                    }
                    obf::next(0xFF)
                }
                // Terminal: hand control to the original entry.
                _ => {
                    entry = base.wrapping_add(patch(0) as usize);
                    break;
                }
            };
        }
        entry
    }
}

/// Reads `PATCH[i]` without letting the compiler assume the sentinel value.
unsafe fn patch(i: usize) -> u64 {
    core::ptr::read_volatile(core::ptr::addr_of!(PATCH[i]))
}

/// Derives the payload key: `SHA256(x1 || SHA256(/proc/self/exe[0..n]))`. Reading
/// the running image binds the key to it: any modification corrupts the key and
/// the payload fails to decrypt.
unsafe fn derive_key(x1: u64, n: usize) -> [u8; 32] {
    let mut path = [0u8; 15];
    dec(&EXE_PATH, &mut path);
    let fd = sys::openat(path.as_ptr());
    if fd < 0 {
        response::terminate();
    }
    let fd = fd as i32;

    let mut buf = [0u8; 4096];
    let want = n.min(buf.len());
    let mut got = 0;
    while got < want {
        let r = sys::read(fd, buf.as_mut_ptr().add(got), want - got);
        if r <= 0 {
            break;
        }
        got += r as usize;
    }
    sys::close(fd);

    let head = sha256(&buf[..got]);
    let mut seed = [0u8; 40];
    seed[..8].copy_from_slice(&x1.to_le_bytes());
    seed[8..40].copy_from_slice(&head);
    let mut h = Sha256::new();
    h.update(&seed);
    h.finalize()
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

/// The six length-prefixed fields of the decrypted payload (layout in
/// `src/payload.rs`): developer key, license, protector key, and integrity sig.
#[derive(Clone, Copy)]
struct Parsed {
    dev_mod: (*const u8, usize),
    dev_exp: (*const u8, usize),
    license: (*const u8, usize),
    drm_mod: (*const u8, usize),
    drm_exp: (*const u8, usize),
    h1: (*const u8, usize),
}

impl Parsed {
    unsafe fn dev_mod(&self) -> &[u8] {
        core::slice::from_raw_parts(self.dev_mod.0, self.dev_mod.1)
    }
    unsafe fn dev_exp(&self) -> &[u8] {
        core::slice::from_raw_parts(self.dev_exp.0, self.dev_exp.1)
    }
    unsafe fn license(&self) -> &[u8] {
        core::slice::from_raw_parts(self.license.0, self.license.1)
    }
    unsafe fn drm_mod(&self) -> &[u8] {
        core::slice::from_raw_parts(self.drm_mod.0, self.drm_mod.1)
    }
    unsafe fn drm_exp(&self) -> &[u8] {
        core::slice::from_raw_parts(self.drm_exp.0, self.drm_exp.1)
    }
    unsafe fn h1(&self) -> &[u8] {
        core::slice::from_raw_parts(self.h1.0, self.h1.1)
    }
}

/// Parses the decrypted payload; returns `None` on any bounds or magic mismatch
/// (which is what a wrong decryption key produces).
unsafe fn parse(payload: *const u8, len: usize) -> Option<Parsed> {
    if len < 10 {
        return None;
    }
    let mut magic = [0u8; 8];
    dec(&MAGIC, &mut magic);
    if core::slice::from_raw_parts(payload, 8) != magic {
        return None;
    }

    let mut off = 10; // magic (8) + version (2)
    let mut field = || -> Option<(*const u8, usize)> {
        if off + 4 > len {
            return None;
        }
        let l = unsafe { rd_u32(payload, off) } as usize;
        off += 4;
        if off + l > len {
            return None;
        }
        let ptr = unsafe { payload.add(off) };
        off += l;
        Some((ptr, l))
    };

    let dev_mod = field()?;
    let dev_exp = field()?;
    let license = field()?;
    let drm_mod = field()?;
    let drm_exp = field()?;
    let h1 = field()?;

    if dev_mod.1 != RSA_BYTES || dev_exp.1 > RSA_BYTES || drm_mod.1 != RSA_BYTES || h1.1 != RSA_BYTES
    {
        return None;
    }

    Some(Parsed {
        dev_mod,
        dev_exp,
        license,
        drm_mod,
        drm_exp,
        h1,
    })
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
    if sys::time() > expires_at {
        return false;
    }

    true
}

unsafe fn rd_u32(p: *const u8, off: usize) -> u32 {
    let b = core::slice::from_raw_parts(p.add(off), 4);
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    response::terminate()
}
