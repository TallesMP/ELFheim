use std::error::Error;

use base64::{Engine, engine::general_purpose::STANDARD};
use rand::RngCore;
use rand::rngs::OsRng;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};

use crate::payload::{self, ROOT_HASH_START, SECRET_START, SIGNATURE_END, SIGNATURE_START};
use crate::{application, elf};

const STUB: &[u8] = include_bytes!(env!("STUB_BIN_PATH"));

pub struct Protected {
    pub data: Vec<u8>,
    pub entry: u64,
    pub payload_vaddr: u64,
    pub segment_vaddr: u64,
    pub segment_len: u64,
}

fn signature_digest(secret: &[u8; 32], before: &[u8], after: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(secret);
    hash.update(before);
    hash.update([0u8; SIGNATURE_END - SIGNATURE_START]);
    hash.update(after);
    hash.finalize().into()
}

fn crypt(key: &[u8; 32], data: &mut [u8]) {
    for (counter, chunk) in data.chunks_mut(32).enumerate() {
        let mut hash = Sha256::new();
        hash.update(key);
        hash.update((counter as u64).to_le_bytes());
        let stream = hash.finalize();
        for (byte, mask) in chunk.iter_mut().zip(stream) {
            *byte ^= mask;
        }
    }
}

pub fn protect_binary(
    mut binary: Vec<u8>,
    dev_modulus: &[u8],
    dev_exponent: &[u8],
    license: &[u8],
) -> Result<Protected, Box<dyn Error>> {
    let layout = elf::inspect(&binary)?;
    let application = application::prepare(&mut binary, &layout)?;
    let (offset, vaddr) = elf::placement(&binary, &layout)?;
    let dev_key = payload::public_key(dev_modulus, dev_exponent)?;
    let license = STANDARD.decode(license)?;
    if license.len() != 290 || &license[..4] != b"ELFH" || elf::read_u16(&license, 4) != 1 {
        return Err("invalid license format".into());
    }
    let developer = RsaPublicKey::new(
        BigUint::from_bytes_be(dev_modulus),
        BigUint::from_bytes_be(dev_exponent),
    )?;
    developer.verify(
        Pkcs1v15Sign::new::<Sha256>(),
        &Sha256::digest(&license[..34]),
        &license[34..],
    )?;
    let issued = i64::from_le_bytes(license[18..26].try_into().unwrap());
    let expires = i64::from_le_bytes(license[26..34].try_into().unwrap());
    if issued < 0 || expires < issued {
        return Err("invalid license validity interval".into());
    }
    let mut rng = OsRng;
    let mut secret = [0u8; 32];
    rng.fill_bytes(&mut secret);
    let private = RsaPrivateKey::new(&mut rng, 2048)?;
    let public = private.to_public_key();
    let drm_key = payload::public_key(&public.n().to_bytes_be(), &public.e().to_bytes_be())?;
    let mut image = STUB.to_vec();
    if image.len() < 736 || &image[8..16] != b"ELFHRUN5" {
        return Err("invalid bootstrap layout".into());
    }
    let sealed = elf::read_u64(&image, 40) as usize;
    let payload_off = elf::read_u64(&image, 48) as usize;
    image.resize(payload_off, 0);
    rng.fill_bytes(&mut image[8..16]);
    let regions = image.len() as u64;
    for region in &application.integrity {
        image.extend_from_slice(&region.vaddr.to_le_bytes());
        image.extend_from_slice(&region.memsz.to_le_bytes());
        image.extend_from_slice(&region.offset.to_le_bytes());
    }
    let encrypted_regions = image.len() as u64;
    for region in &application.encrypted {
        for value in [
            region.vaddr,
            region.filesz,
            region.offset,
            u64::from(region.flags),
        ] {
            image.extend_from_slice(&value.to_le_bytes());
        }
    }
    let license_off = image.len() as u64;
    image.extend_from_slice(&license);
    let dev_table = payload::fragment_key(&mut image, &dev_key, &secret, &mut rng);
    let drm_table = payload::fragment_key(&mut image, &drm_key, &secret, &mut rng);
    image.resize(elf::align_up(image.len() as u64, elf::PAGE) as usize, 0);
    let total = image.len() as u64;
    if total > 16 * 1024 * 1024 || vaddr.checked_add(total).is_none_or(|end| end >= (1 << 47)) {
        return Err("injected image is too large".into());
    }
    for (field, value) in [
        (16, total),
        (24, vaddr),
        (32, layout.entry),
        (56, offset + total),
        (64, offset),
        (72, application.integrity.len() as u64),
        (80, regions),
        (88, license_off),
        (96, dev_table),
        (104, drm_table),
        (112, 1000),
        (120, 2000),
        (720, application.encrypted.len() as u64),
        (728, encrypted_regions),
    ] {
        elf::write_u64(&mut image, field, value);
    }
    image[SECRET_START..SECRET_START + 32].copy_from_slice(&secret);
    image[ROOT_HASH_START..ROOT_HASH_START + 32].copy_from_slice(&Sha256::digest(drm_key));
    payload::encrypt_strings(&mut image, sealed, &secret);
    elf::inject(&mut binary, layout.note_ph, offset, vaddr, &image);
    let mut memory = Sha256::new();
    memory.update(secret);
    for region in &application.integrity {
        memory.update(&binary[region.offset as usize..(region.offset + region.filesz) as usize]);
        let mut remaining = region.memsz - region.filesz;
        let zero = [0u8; 4096];
        while remaining != 0 {
            let n = remaining.min(zero.len() as u64) as usize;
            memory.update(&zero[..n]);
            remaining -= n as u64;
        }
    }
    memory.update(&image[..SIGNATURE_START]);
    memory.update([0u8; SIGNATURE_END - SIGNATURE_START]);
    memory.update(&image[SIGNATURE_END..]);
    let memory_signature = private.sign(Pkcs1v15Sign::new::<Sha256>(), &memory.finalize())?;
    for region in &application.encrypted {
        let mut derive = Sha256::new();
        derive.update(secret);
        derive.update(region.vaddr.to_le_bytes());
        derive.update(region.filesz.to_le_bytes());
        derive.update(b"ELFHAPP5");
        let key: [u8; 32] = derive.finalize().into();
        crypt(
            &key,
            &mut binary[region.offset as usize..(region.offset + region.filesz) as usize],
        );
    }
    let mut derive = Sha256::new();
    derive.update(secret);
    derive.update(Sha256::digest(&binary[..offset as usize]));
    let key: [u8; 32] = derive.finalize().into();
    crypt(&key, &mut binary[offset as usize + sealed..]);
    let start = offset as usize + SIGNATURE_START;
    let end = offset as usize + SIGNATURE_END;
    let digest = signature_digest(&secret, &binary[..start], &binary[end..]);
    let disk_signature = private.sign(Pkcs1v15Sign::new::<Sha256>(), &digest)?;
    binary[start..start + 256].copy_from_slice(&disk_signature);
    binary[start + 256..end].copy_from_slice(&memory_signature);
    Ok(Protected {
        data: binary,
        entry: vaddr,
        payload_vaddr: vaddr + payload_off as u64,
        segment_vaddr: vaddr,
        segment_len: total,
    })
}
