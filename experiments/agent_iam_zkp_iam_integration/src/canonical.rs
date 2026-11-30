//! Restricted JCS-ASCII canonical encoding shared by Rust and Python.
//!
//! Profile: ZK-IAM-JCS-ASCII-V1.
//! - UTF-8 bytes, object keys sorted by Unicode code point (ASCII only here).
//! - No whitespace, no floating point, no null, no non-ASCII string values.
//! - Fr values are canonical decimal strings; hex values are lowercase.
//! - Signing input is `UTF8(domain) || 0x00 || CANON(payload)`.

use serde::de::{DeserializeOwned, Error as DeError, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonicalError {
    NullForbidden,
    FloatForbidden,
    NonAscii,
    ControlCharacter,
    InvalidNumber,
    SerializeFailed,
    Parse,
    DuplicateKey,
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CanonicalError {}

fn validate_string(s: &str) -> Result<(), CanonicalError> {
    for ch in s.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            return Err(CanonicalError::ControlCharacter);
        }
        if code > 0x7e {
            return Err(CanonicalError::NonAscii);
        }
    }
    Ok(())
}

fn validate_value(value: &Value) -> Result<(), CanonicalError> {
    match value {
        Value::Null => Err(CanonicalError::NullForbidden),
        Value::Bool(_) => Ok(()),
        Value::Number(n) => {
            if n.is_f64() {
                Err(CanonicalError::FloatForbidden)
            } else if n.as_u64().is_some() || n.as_i64().is_some() {
                Ok(())
            } else {
                Err(CanonicalError::InvalidNumber)
            }
        }
        Value::String(s) => validate_string(s),
        Value::Array(items) => {
            for item in items {
                validate_value(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (key, item) in map {
                validate_string(key)?;
                validate_value(item)?;
            }
            Ok(())
        }
    }
}

#[derive(Clone, Debug)]
enum StrictValue {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<StrictValue>),
    Object(BTreeMap<String, StrictValue>),
}

impl From<StrictValue> for Value {
    fn from(value: StrictValue) -> Self {
        match value {
            StrictValue::Null => Value::Null,
            StrictValue::Bool(v) => Value::Bool(v),
            StrictValue::Number(v) => Value::Number(v),
            StrictValue::String(v) => Value::String(v),
            StrictValue::Array(items) => Value::Array(items.into_iter().map(Into::into).collect()),
            StrictValue::Object(map) => {
                let out = map.into_iter().map(|(k, v)| (k, v.into())).collect();
                Value::Object(out)
            }
        }
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = StrictValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E: DeError>(self, v: bool) -> Result<Self::Value, E> {
        Ok(StrictValue::Bool(v))
    }

    fn visit_i64<E: DeError>(self, v: i64) -> Result<Self::Value, E> {
        Ok(StrictValue::Number(Number::from(v)))
    }

    fn visit_u64<E: DeError>(self, v: u64) -> Result<Self::Value, E> {
        Ok(StrictValue::Number(Number::from(v)))
    }

    fn visit_f64<E: DeError>(self, v: f64) -> Result<Self::Value, E> {
        Number::from_f64(v)
            .map(StrictValue::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E: DeError>(self, v: &str) -> Result<Self::Value, E> {
        Ok(StrictValue::String(v.to_string()))
    }

    fn visit_string<E: DeError>(self, v: String) -> Result<Self::Value, E> {
        Ok(StrictValue::String(v))
    }

    fn visit_unit<E: DeError>(self) -> Result<Self::Value, E> {
        Ok(StrictValue::Null)
    }

    fn visit_none<E: DeError>(self) -> Result<Self::Value, E> {
        Ok(StrictValue::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        while let Some(item) = seq.next_element()? {
            out.push(item);
        }
        Ok(StrictValue::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let value: StrictValue = map.next_value()?;
            if out.insert(key.clone(), value).is_some() {
                return Err(A::Error::custom(format!("duplicate JSON key: {key}")));
            }
        }
        Ok(StrictValue::Object(out))
    }
}

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor)
    }
}

/// Parse JSON while rejecting duplicate object keys at every nesting level.
pub fn parse_strict<T: DeserializeOwned>(input: &str) -> Result<T, CanonicalError> {
    let strict: StrictValue = serde_json::from_str(input).map_err(|_| CanonicalError::Parse)?;
    let value: Value = strict.into();
    serde_json::from_value(value).map_err(|_| CanonicalError::Parse)
}

/// Canonical bytes for a JSON value under ZK-IAM-JCS-ASCII-V1.
///
/// `serde_json::Map` is a `BTreeMap` unless the `preserve_order` feature is
/// enabled, so `serde_json::to_vec` emits sorted keys with no whitespace.
pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    validate_value(value)?;
    serde_json::to_vec(value).map_err(|_| CanonicalError::SerializeFailed)
}

/// Domain-separated bytes used as the Ed25519 verification input.
pub fn sign_bytes(domain: &str, payload: &Value) -> Result<Vec<u8>, CanonicalError> {
    validate_string(domain)?;
    let mut out = domain.as_bytes().to_vec();
    out.push(0u8);
    out.extend_from_slice(&canonical_bytes(payload)?);
    Ok(out)
}

/// Remove a top-level signature field before computing a signing payload.
pub fn signing_payload(value: &Value, signature_field: &str) -> Result<Value, CanonicalError> {
    let mut payload = value.clone();
    match payload.as_object_mut() {
        Some(map) => {
            map.remove(signature_field);
            Ok(payload)
        }
        None => Err(CanonicalError::SerializeFailed),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn _assert_btree_map_is_sorted(map: &Map<String, Value>) -> bool {
    let keys: Vec<&String> = map.keys().collect();
    keys.windows(2).all(|pair| pair[0] < pair[1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn credential_vector_matches_v2_profile() {
        let payload = json!({
            "aa_id": "aa-experiment-1",
            "aa_key_id": "aa-key-1",
            "approval_digest": "abc123",
            "approval_nonce": "nonce-vector-1",
            "attribute_commit": "987654321",
            "attribute_version": 1,
            "credential_id": "attrcred:vector-1",
            "domain": "zk-iam-attribute-credential-v1",
            "expires_at": 1803600000,
            "holder_commit": "555555555",
            "issued_at": 1800000000,
            "request_digest": "deadbeef",
            "request_ref": "req-vector-1",
            "schema_version": 1,
            "subject_binding": "123456789"
        });
        let canonical = canonical_bytes(&payload).expect("canonical");
        let expected = br#"{"aa_id":"aa-experiment-1","aa_key_id":"aa-key-1","approval_digest":"abc123","approval_nonce":"nonce-vector-1","attribute_commit":"987654321","attribute_version":1,"credential_id":"attrcred:vector-1","domain":"zk-iam-attribute-credential-v1","expires_at":1803600000,"holder_commit":"555555555","issued_at":1800000000,"request_digest":"deadbeef","request_ref":"req-vector-1","schema_version":1,"subject_binding":"123456789"}"#;
        assert_eq!(canonical.as_slice(), expected.as_slice());
        assert_eq!(
            sha256_hex(&canonical),
            "d3b5005deed54db45277fc1052f20c38ee9860d1189c0e8ddb19c90e91a244d3"
        );
        let signed = sign_bytes("zk-iam-attribute-credential-v1", &payload).expect("sign bytes");
        assert_eq!(
            sha256_hex(&signed),
            "8ab6d88e37ad7256e04ab40a5952770e267b26876b1f62e85f57af4ad8be8334"
        );
    }

    #[test]
    fn anchor_vector_matches_v2_profile() {
        let payload = json!({
            "anchor_id": "anchor-vector-1",
            "anchor_issuer": "anchor-issuer-1",
            "anchor_key_id": "anchor-key-1",
            "approval_digest": "abc123",
            "approval_issuer": "approval-issuer-1",
            "approval_key_id": "iaa-key-1",
            "attribute_credential_digest": "1234abcd",
            "domain": "zk-iam-approval-anchor-v1",
            "expires_at": 1803600000,
            "holder_commit": "555555555",
            "issued_at": 1800000000,
            "policy_version": 1,
            "public_inputs": {
                "approval_commit": "222",
                "approval_id": "111",
                "nullifier": "444",
                "op_digest": "333",
                "policy_version": "1"
            },
            "request_context_digest": "cafebabe",
            "schema_version": 1
        });
        let signed = sign_bytes("zk-iam-approval-anchor-v1", &payload).expect("sign bytes");
        assert_eq!(
            sha256_hex(&signed),
            "790e30cbfa17fc1bcbd87c5432ddc2729fea1f89326227eaf96656df517f2d9a"
        );
    }

    #[test]
    fn null_float_and_non_ascii_are_rejected() {
        assert!(canonical_bytes(&json!({"a": null})).is_err());
        assert!(canonical_bytes(&json!({"a": 1.5})).is_err());
        assert!(canonical_bytes(&json!({"a": "中文"})).is_err());
    }
}
