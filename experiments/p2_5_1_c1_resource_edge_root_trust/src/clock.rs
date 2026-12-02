//! Internal clock abstraction. Production always uses the server system clock;
//! no public production constructor accepts caller-supplied time.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::TrustError;

pub(crate) type ClockFn = fn() -> Result<u64, TrustError>;

/// Production clock: Unix timestamp in seconds since `UNIX_EPOCH`.
pub(crate) fn system_clock_unix_time() -> Result<u64, TrustError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| TrustError::ClockUnavailable)
}

#[cfg(test)]
pub(crate) fn failing_clock() -> Result<u64, TrustError> {
    Err(TrustError::ClockUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_clock_reads_unix_timestamp_after_epoch() {
        let now = system_clock_unix_time().expect("system clock is available");
        assert!(now > 0);
    }

    #[test]
    fn clock_read_failure_is_fail_closed() {
        assert_eq!(failing_clock().unwrap_err(), TrustError::ClockUnavailable);
    }
}
