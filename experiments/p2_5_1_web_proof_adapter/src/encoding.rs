use std::io::Cursor;

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Proof;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use crate::errors::WireError;

/// Canonical Fr wire encoding: exactly 64 lowercase hex characters representing
/// the 32-byte little-endian canonical field encoding, with no `0x` prefix.
/// Values greater than or equal to the field modulus are rejected.
pub fn decode_canonical_fr_hex(text: &str) -> Result<Fr, WireError> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(WireError::InvalidFrHex);
    }
    let mut bytes = [0u8; 32];
    for index in 0..32 {
        let pair = &text[index * 2..index * 2 + 2];
        bytes[index] = u8::from_str_radix(pair, 16).map_err(|_| WireError::InvalidFrHex)?;
    }
    let value = Fr::from_le_bytes_mod_order(&bytes);
    if value.into_bigint().to_bytes_le() != bytes {
        return Err(WireError::NonCanonicalFr);
    }
    Ok(value)
}

pub fn encode_canonical_fr_hex(value: &Fr) -> String {
    let bytes = value.into_bigint().to_bytes_le();
    let mut text = String::with_capacity(64);
    for byte in bytes {
        text.push(char::from_digit((byte >> 4) as u32, 16).expect("hex nibble"));
        text.push(char::from_digit((byte & 0x0f) as u32, 16).expect("hex nibble"));
    }
    text
}

pub fn encode_compressed_base64<T: CanonicalSerialize>(value: &T) -> String {
    let mut bytes = Vec::new();
    value
        .serialize_compressed(&mut bytes)
        .expect("in-memory canonical serialization cannot fail");
    STANDARD.encode(bytes)
}

pub fn encode_proof_compressed_base64(proof: &Proof<Bls12_381>) -> String {
    encode_compressed_base64(proof)
}

pub fn decode_proof_compressed_base64(text: &str) -> Result<Proof<Bls12_381>, WireError> {
    let bytes = STANDARD
        .decode(text.as_bytes())
        .map_err(|_| WireError::InvalidBase64)?;
    if bytes.is_empty() {
        return Err(WireError::InvalidProofEncoding);
    }
    let mut cursor = Cursor::new(bytes.as_slice());
    let proof = Proof::<Bls12_381>::deserialize_compressed(&mut cursor)
        .map_err(|_| WireError::InvalidProofEncoding)?;
    if cursor.position() as usize != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(proof)
}

pub fn validate_uuid_string(value: &str) -> Result<(), WireError> {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return Err(WireError::InvalidUuid);
    }
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return Err(WireError::InvalidUuid);
            }
        } else if !byte.is_ascii_hexdigit() {
            return Err(WireError::InvalidUuid);
        }
    }
    Ok(())
}
