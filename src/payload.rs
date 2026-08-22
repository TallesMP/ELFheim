//! Data block injected into a protected binary, encrypted at rest with the
//! runtime-secret-derived key (see `loader.rs`). RSA keys are stored as raw
//! modulus/exponent (big-endian) so the stub needs no DER parser.
//!
//! Layout (little-endian), each field length-prefixed by a u32:
//!   magic          [u8; 8]  = b"ELFHDATA"
//!   version        u16
//!   dev_modulus    developer public key modulus   (big-endian)
//!   dev_exponent   developer public key exponent  (big-endian)
//!   license        license token (Base64 ASCII)
//!   drm_modulus    protector public key modulus   (big-endian)
//!   drm_exponent   protector public key exponent  (big-endian)
//!   h1             integrity signature over SHA256(code XOR x1)

const MAGIC: [u8; 8] = *b"ELFHDATA";
const VERSION: u16 = 3;

pub struct Payload {
    pub dev_modulus: Vec<u8>,
    pub dev_exponent: Vec<u8>,
    pub license: Vec<u8>,
    pub drm_modulus: Vec<u8>,
    pub drm_exponent: Vec<u8>,
    pub h1: Vec<u8>,
}

impl Payload {
    pub fn serialize(&self) -> Vec<u8> {
        let fields = [
            &self.dev_modulus,
            &self.dev_exponent,
            &self.license,
            &self.drm_modulus,
            &self.drm_exponent,
            &self.h1,
        ];
        let mut buf = Vec::with_capacity(
            MAGIC.len() + 2 + fields.iter().map(|f| 4 + f.len()).sum::<usize>(),
        );
        buf.extend_from_slice(&MAGIC);
        buf.extend_from_slice(&VERSION.to_le_bytes());
        for field in fields {
            buf.extend_from_slice(&(field.len() as u32).to_le_bytes());
            buf.extend_from_slice(field);
        }
        buf
    }
}
