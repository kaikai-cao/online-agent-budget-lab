//! Publisher-signed stable resource identity binding.
//!
//! The frozen RootRecord signature message does not cover `RootId`. A caller
//! could therefore present an otherwise valid old RootRecord under a fresh id
//! and obtain a fresh anti-rollback anchor. This module adds a separate,
//! versioned signature object that binds the stable `resource_scope_id` to the
//! RootId and publisher identity. The anchor store is keyed by the signed
//! scope, never by the replaceable RootId alone.

use std::collections::HashMap;
use std::convert::TryFrom;
use std::fmt;

use crate::publisher_registry::{PublisherKeyId, PublisherKeyRecord};
use crate::record::{CanonicalFr, ResourceEdgeRootRecord, RootId};
use crate::signature::{verify_canonical_message, Ed25519Signature};
use crate::TrustError;

/// Separate from the frozen RootRecord signature domain.
pub const D_RESOURCE_IDENTITY_BINDING_SIGNATURE: &[u8] =
    b"P2_5_1_RESOURCE_IDENTITY_BINDING_SIGNATURE_V1";
pub const RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA: u32 = 1;

/// Stable logical resource identity assigned and governed by the trusted
/// Publisher. Cryptography cannot determine whether two scopes name the same
/// real-world resource; that governance decision stays with the Publisher trust
/// root configured by the server.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ResourceScopeId(String);

impl ResourceScopeId {
    pub fn new(value: impl Into<String>) -> Result<Self, TrustError> {
        let value = value.into();
        let bytes = value.as_bytes();
        if bytes.is_empty() || bytes.len() > 128 || bytes.contains(&0) {
            return Err(TrustError::InvalidResourceScopeId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ResourceScopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn push_length_prefixed(out: &mut Vec<u8>, tag: &[u8], value: &[u8]) -> Result<(), TrustError> {
    let tag_len =
        u32::try_from(tag.len()).map_err(|_| TrustError::InvalidIdentityEncoding("tag"))?;
    let value_len =
        u32::try_from(value.len()).map_err(|_| TrustError::InvalidIdentityEncoding("value"))?;
    out.extend_from_slice(&tag_len.to_le_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(&value_len.to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn check_domain_schema(domain: &[u8], schema: u32) -> Result<(), TrustError> {
    if domain != D_RESOURCE_IDENTITY_BINDING_SIGNATURE {
        return Err(TrustError::InvalidIdentityDomain);
    }
    if schema != RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA {
        return Err(TrustError::InvalidIdentitySchema);
    }
    Ok(())
}

/// Untrusted projection. Every field is validated before a
/// `RootIdentityBinding` can exist.
pub struct RootIdentityBindingInput<'a> {
    pub root_id: &'a str,
    pub resource_scope_id: &'a str,
    pub publisher_key_id: &'a str,
    pub publisher_commitment_le: &'a [u8],
    pub domain: &'a [u8],
    pub schema: u32,
    pub signature: &'a [u8],
}

impl RootIdentityBindingInput<'_> {
    /// Canonical message:
    /// `L32("domain") || domain || L32("schema") || schema_le ||
    ///  L32("root_id") || root_id_utf8 ||
    ///  L32("resource_scope_id") || resource_scope_id_utf8 ||
    ///  L32("publisher_key_id") || publisher_key_id_utf8 ||
    ///  L32("publisher_commitment") || publisher_commitment_32b_le`.
    ///
    /// `L32` is a 4-byte little-endian length prefix. The independent domain
    /// and schema version prevent cross-protocol signature reuse.
    pub fn canonical_signature_message(&self) -> Result<Vec<u8>, TrustError> {
        check_domain_schema(self.domain, self.schema)?;
        let root_id = RootId::new(self.root_id)?;
        let scope = ResourceScopeId::new(self.resource_scope_id)?;
        let key_id = PublisherKeyId::new(self.publisher_key_id)?;
        let commitment = CanonicalFr::from_canonical_le_bytes(self.publisher_commitment_le)
            .map_err(|_| TrustError::InvalidIdentityEncoding("publisher_commitment"))?;

        let mut out = Vec::new();
        push_length_prefixed(&mut out, b"domain", self.domain)?;
        push_length_prefixed(&mut out, b"schema", &self.schema.to_le_bytes())?;
        push_length_prefixed(&mut out, b"root_id", root_id.as_str().as_bytes())?;
        push_length_prefixed(&mut out, b"resource_scope_id", scope.as_str().as_bytes())?;
        push_length_prefixed(&mut out, b"publisher_key_id", key_id.as_str().as_bytes())?;
        push_length_prefixed(
            &mut out,
            b"publisher_commitment",
            &commitment.to_canonical_le_bytes(),
        )?;
        Ok(out)
    }
}

/// A fully validated, Publisher-signed identity binding. `new` is private;
/// no unchecked constructor is exposed.
#[derive(Clone, Debug)]
pub struct RootIdentityBinding {
    root_id: RootId,
    resource_scope_id: ResourceScopeId,
    publisher_key_id: PublisherKeyId,
    publisher_commitment: CanonicalFr,
    domain: Vec<u8>,
    schema: u32,
    signature: Ed25519Signature,
}

impl RootIdentityBinding {
    pub fn from_input(input: &RootIdentityBindingInput<'_>) -> Result<Self, TrustError> {
        input.canonical_signature_message()?;
        let signature = Ed25519Signature::from_bytes(input.signature)?;
        Ok(Self {
            root_id: RootId::new(input.root_id)?,
            resource_scope_id: ResourceScopeId::new(input.resource_scope_id)?,
            publisher_key_id: PublisherKeyId::new(input.publisher_key_id)?,
            publisher_commitment: CanonicalFr::from_canonical_le_bytes(
                input.publisher_commitment_le,
            )
            .map_err(|_| TrustError::InvalidIdentityEncoding("publisher_commitment"))?,
            domain: input.domain.to_vec(),
            schema: input.schema,
            signature,
        })
    }

    pub fn root_id(&self) -> &RootId {
        &self.root_id
    }

    pub fn resource_scope_id(&self) -> &ResourceScopeId {
        &self.resource_scope_id
    }

    pub fn publisher_key_id(&self) -> &PublisherKeyId {
        &self.publisher_key_id
    }

    pub fn publisher_commitment(&self) -> CanonicalFr {
        self.publisher_commitment
    }

    pub fn signature(&self) -> &Ed25519Signature {
        &self.signature
    }

    pub fn canonical_signature_message(&self) -> Result<Vec<u8>, TrustError> {
        let input = RootIdentityBindingInput {
            root_id: self.root_id.as_str(),
            resource_scope_id: self.resource_scope_id.as_str(),
            publisher_key_id: self.publisher_key_id.as_str(),
            publisher_commitment_le: &self.publisher_commitment.to_canonical_le_bytes(),
            domain: &self.domain,
            schema: self.schema,
            signature: &self.signature.to_bytes(),
        };
        input.canonical_signature_message()
    }

    /// Verify with a key that came only from the server registry.
    pub fn verify_signature(&self, key: &PublisherKeyRecord) -> Result<(), TrustError> {
        if self.publisher_key_id != *key.id()
            || self.publisher_commitment != key.publisher_commitment()
        {
            return Err(TrustError::RootIdentityBindingMismatch);
        }
        let message = self.canonical_signature_message()?;
        verify_canonical_message(&message, &self.signature, key)
    }

    /// The binding must describe the exact RootRecord and registry key being
    /// validated; no cross-record or cross-key reuse is allowed.
    pub fn check_consistency_with_record(
        &self,
        record: &ResourceEdgeRootRecord,
    ) -> Result<(), TrustError> {
        if self.root_id != *record.id()
            || self.publisher_key_id != *record.publisher_key_id()
            || self.publisher_commitment != record.publisher_commitment()
        {
            return Err(TrustError::RootIdentityBindingMismatch);
        }
        Ok(())
    }

    /// Stable fingerprint stored in the SQLite identity map. It includes the
    /// signed canonical message and the signature bytes.
    pub fn fingerprint(&self) -> Result<Vec<u8>, TrustError> {
        let mut out = self.canonical_signature_message()?;
        out.push(0x00);
        out.extend_from_slice(&self.signature.to_bytes());
        Ok(out)
    }
}

/// Server-side identity directory. Callers provide only a RootId; bindings are
/// installed by trusted server configuration/ingestion.
#[derive(Default)]
pub struct RootIdentityBindingDirectory {
    bindings: HashMap<RootId, RootIdentityBinding>,
}

impl RootIdentityBindingDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, binding: RootIdentityBinding) -> Result<(), TrustError> {
        if self.bindings.contains_key(binding.root_id()) {
            return Err(TrustError::RootIdScopeConflict);
        }
        self.bindings.insert(binding.root_id().clone(), binding);
        Ok(())
    }

    pub fn get(&self, root_id: &RootId) -> Result<&RootIdentityBinding, TrustError> {
        self.bindings
            .get(root_id)
            .ok_or(TrustError::UnknownRootIdentityBinding)
    }
}
