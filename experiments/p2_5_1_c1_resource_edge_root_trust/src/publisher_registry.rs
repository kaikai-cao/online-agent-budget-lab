//! Server-trusted Publisher key registry.

use std::collections::HashMap;
use std::fmt;

use crate::record::CanonicalFr;
use crate::TrustError;

/// Stable publisher key identifier referenced by a RootRecord.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PublisherKeyId(String);

impl PublisherKeyId {
    pub fn new(value: impl Into<String>) -> Result<Self, TrustError> {
        let value = value.into();
        if value.is_empty() || value.len() > 128 {
            return Err(TrustError::InvalidPublisherKeyId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PublisherKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublisherKeyStatus {
    Active,
    Revoked,
}

/// One trusted publishing key. The public key comes exclusively from server
/// configuration; a RootRecord cannot contribute or override it.
#[derive(Clone, Debug)]
pub struct PublisherKeyRecord {
    id: PublisherKeyId,
    publisher_commitment: CanonicalFr,
    public_key: [u8; 32],
    status: PublisherKeyStatus,
    valid_from: u64,
    valid_until: u64,
}

impl PublisherKeyRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: PublisherKeyId,
        publisher_commitment: CanonicalFr,
        public_key: [u8; 32],
        status: PublisherKeyStatus,
        valid_from: u64,
        valid_until: u64,
    ) -> Result<Self, TrustError> {
        if valid_from >= valid_until {
            return Err(TrustError::InvalidValidityWindow);
        }
        Ok(Self {
            id,
            publisher_commitment,
            public_key,
            status,
            valid_from,
            valid_until,
        })
    }

    pub fn id(&self) -> &PublisherKeyId {
        &self.id
    }

    pub fn publisher_commitment(&self) -> CanonicalFr {
        self.publisher_commitment
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub fn status(&self) -> PublisherKeyStatus {
        self.status
    }

    pub fn valid_from(&self) -> u64 {
        self.valid_from
    }

    pub fn valid_until(&self) -> u64 {
        self.valid_until
    }

    /// Validity interval is half-open: `[valid_from, valid_until)`.
    pub fn check_status_and_validity(&self, now: u64) -> Result<(), TrustError> {
        match self.status {
            PublisherKeyStatus::Revoked => Err(TrustError::RevokedPublisherKey),
            PublisherKeyStatus::Active => {
                if now < self.valid_from {
                    Err(TrustError::PublisherKeyNotYetValid)
                } else if now >= self.valid_until {
                    Err(TrustError::PublisherKeyExpired)
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// Trust root for publisher authentication. `new` accepts only records chosen
/// by the server; `unavailable` exists to make registry outages fail closed.
#[derive(Clone, Debug)]
pub struct PublisherKeyRegistry {
    available: bool,
    keys: HashMap<PublisherKeyId, PublisherKeyRecord>,
}

impl PublisherKeyRegistry {
    /// Compatibility constructor retained for existing test call sites that
    /// already own already-unique, in-memory records. It silently de-duplicates
    /// by ID and MUST NOT be used by production trusted-configuration loading.
    /// Production paths use [`PublisherKeyRegistry::try_new`], which fails closed
    /// on a duplicate ID.
    pub fn new(keys: Vec<PublisherKeyRecord>) -> Self {
        let keys = keys
            .into_iter()
            .map(|key| (key.id().clone(), key))
            .collect::<HashMap<_, _>>();
        Self {
            available: true,
            keys,
        }
    }

    /// Production constructor. A duplicate publisher key ID is rejected rather
    /// than silently overwritten, because an ID collision could replace the
    /// key that a signed RootRecord is attributed to.
    pub fn try_new(keys: Vec<PublisherKeyRecord>) -> Result<Self, TrustError> {
        let mut registry = Self {
            available: true,
            keys: HashMap::with_capacity(keys.len()),
        };
        for key in keys {
            let id = key.id().clone();
            if registry.keys.contains_key(&id) {
                return Err(TrustError::DuplicatePublisherKeyId);
            }
            registry.keys.insert(id, key);
        }
        Ok(registry)
    }

    pub fn unavailable() -> Self {
        Self {
            available: false,
            keys: HashMap::new(),
        }
    }

    pub fn lookup(&self, id: &PublisherKeyId, now: u64) -> Result<&PublisherKeyRecord, TrustError> {
        if !self.available {
            return Err(TrustError::RegistryUnavailable);
        }
        let key = self.keys.get(id).ok_or(TrustError::UnknownPublisher)?;
        key.check_status_and_validity(now)?;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::CanonicalFr;
    use ark_bls12_381::Fr;

    fn test_key(valid_from: u64, valid_until: u64) -> Result<PublisherKeyRecord, TrustError> {
        PublisherKeyRecord::new(
            PublisherKeyId::new("clock-boundary-key").expect("valid id"),
            CanonicalFr::from_fr(Fr::from(7u64)),
            [0x21; 32],
            PublisherKeyStatus::Active,
            valid_from,
            valid_until,
        )
    }

    #[test]
    fn validity_boundary_valid_from_is_inclusive() {
        let key = test_key(10, 20).expect("valid window");
        assert_eq!(key.check_status_and_validity(10), Ok(()));
    }

    #[test]
    fn validity_boundary_valid_until_is_exclusive() {
        let key = test_key(10, 20).expect("valid window");
        assert_eq!(
            key.check_status_and_validity(20),
            Err(TrustError::PublisherKeyExpired)
        );
    }

    #[test]
    fn validity_window_interior_is_active() {
        let key = test_key(10, 20).expect("valid window");
        assert_eq!(key.check_status_and_validity(19), Ok(()));
    }

    #[test]
    fn invalid_validity_window_is_rejected() {
        assert_eq!(
            test_key(10, 10).unwrap_err(),
            TrustError::InvalidValidityWindow
        );
    }

    #[test]
    fn try_new_rejects_duplicate_publisher_key_id() {
        let first = test_key(10, 20).expect("first key");
        let second = test_key(30, 40).expect("second key");
        assert_eq!(
            PublisherKeyRegistry::try_new(vec![first, second]).unwrap_err(),
            TrustError::DuplicatePublisherKeyId
        );
    }

    #[test]
    fn try_new_accepts_distinct_publisher_key_ids() {
        let first = test_key(10, 20).expect("first key");
        let second = PublisherKeyRecord::new(
            PublisherKeyId::new("clock-boundary-key-2").expect("valid id"),
            CanonicalFr::from_fr(Fr::from(8u64)),
            [0x22; 32],
            PublisherKeyStatus::Active,
            30,
            40,
        )
        .expect("second key");
        assert!(PublisherKeyRegistry::try_new(vec![first, second]).is_ok());
    }
}
