//! Frozen size and timeout limits for the trusted runtime CLI protocol.
//!
//! These constants are defined once in B2-1 and are intended to be reused by
//! the B2-2 Gateway subprocess caller. B2-2 must not introduce its own
//! competing values.

/// Maximum bytes of a signed manifest envelope file.
pub const MAX_MANIFEST_ENVELOPE_BYTES: usize = 1024 * 1024; // 1 MiB
/// Maximum bytes of a single referenced configuration resource file.
pub const MAX_CONFIG_FILE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
/// Maximum combined bytes of all referenced configuration resource files.
pub const MAX_TOTAL_CONFIG_FILES_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
/// Maximum bytes of one CLI stdin JSON request.
pub const MAX_CLI_STDIN_BYTES: usize = 8 * 1024 * 1024; // 8 MiB
/// Maximum bytes of one CLI stdout JSON response.
pub const MAX_CLI_STDOUT_BYTES: usize = 1024 * 1024; // 1 MiB
/// Total timeout the Gateway will apply to one CLI invocation (B2-2 reuses).
pub const CLI_TOTAL_TIMEOUT_SECS: u64 = 30;

/// Environment variable holding the deployment-pinned Ed25519 manifest signer
/// public key (64 lowercase hex characters).
pub const ENV_MANIFEST_SIGNER_PUBKEY_HEX: &str = "P2_5_1_MANIFEST_SIGNER_PUBKEY_HEX";
/// Environment variable used to correlate Gateway logs with CLI diagnostics.
pub const ENV_REQUEST_ID: &str = "P2_5_1_REQUEST_ID";
