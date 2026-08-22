//! Data block injected into a protected binary. The RSA key is stored as raw
//! modulus/exponent (big-endian) so the stub needs no DER parser.
//!
//! Layout (little-endian):
//!   magic         [u8; 8]  = b"ELFHDATA"
//!   version       u16
//!   modulus_len   u32,  modulus   [big-endian]
//!   exponent_len  u32,  exponent  [big-endian]
//!   license_len   u32,  license   [Base64 ASCII token]

const MAGIC: [u8; 8] = *b"ELFHDATA";
const VERSION: u16 = 2;

pub struct Payload {
    pub modulus: Vec<u8>,
    pub exponent: Vec<u8>,
    pub license: Vec<u8>,
}

impl Payload {
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            MAGIC.len()
                + 2
                + 4
                + self.modulus.len()
                + 4
                + self.exponent.len()
                + 4
                + self.license.len(),
        );
        buf.extend_from_slice(&MAGIC);
        buf.extend_from_slice(&VERSION.to_le_bytes());
        Self::put_field(&mut buf, &self.modulus);
        Self::put_field(&mut buf, &self.exponent);
        Self::put_field(&mut buf, &self.license);
        buf
    }

    fn put_field(buf: &mut Vec<u8>, field: &[u8]) {
        buf.extend_from_slice(&(field.len() as u32).to_le_bytes());
        buf.extend_from_slice(field);
    }
}
