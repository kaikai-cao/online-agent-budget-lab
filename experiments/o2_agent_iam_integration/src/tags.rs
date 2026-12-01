//! AC-1 randomized execution tags.
//!
//! These tags deliberately derive only from public-input values and a random
//! anchor tag. They never use approval_digest, request_ref, member_id or
//! group_id as verifier-facing identifiers.

use crate::ac1_bridge::Ac1PublicInputsView;
use agent_iam_zkp_iam_integration::canonical;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const DOMAIN_EXECUTION_LINK_TAG: &str = "AC1_EXEC_LINK_TAG_V1";
pub const DOMAIN_OPERATION_ID: &str = "AC1_OPERATION_ID_V1";
pub const DOMAIN_BINDING_DIGEST: &str = "AC1_BINDING_DIGEST_V1";

fn digest_value(domain: &str, value: &Value) -> Result<String, String> {
    let bytes = canonical::sign_bytes(domain, value)
        .map_err(|e| format!("canonical tag encoding failed: {e:?}"))?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

pub fn execution_link_tag(
    public: &Ac1PublicInputsView,
    anchor_tag: &str,
) -> Result<String, String> {
    digest_value(
        DOMAIN_EXECUTION_LINK_TAG,
        &json!({
            "approval_tag": public.approval_tag,
            "op_digest": public.op_digest,
            "anchor_tag": anchor_tag,
        }),
    )
}

pub fn operation_id(
    public: &Ac1PublicInputsView,
    anchor_tag: &str,
    execution_link_tag: &str,
) -> Result<String, String> {
    digest_value(
        DOMAIN_OPERATION_ID,
        &json!({
            "approval_tag": public.approval_tag,
            "op_digest": public.op_digest,
            "nullifier": public.nullifier,
            "anchor_tag": anchor_tag,
            "execution_link_tag": execution_link_tag,
        }),
    )
}

pub fn binding_digest(
    public: &Ac1PublicInputsView,
    anchor_tag: &str,
    execution_link_tag: &str,
    operation_id: &str,
) -> Result<String, String> {
    digest_value(
        DOMAIN_BINDING_DIGEST,
        &json!({
            "approval_tag": public.approval_tag,
            "request_commit": public.request_commit,
            "op_digest": public.op_digest,
            "nullifier": public.nullifier,
            "anchor_tag": anchor_tag,
            "execution_link_tag": execution_link_tag,
            "operation_id": operation_id,
        }),
    )
}

pub fn all(
    public: &Ac1PublicInputsView,
    anchor_tag: &str,
) -> Result<(String, String, String), String> {
    let link = execution_link_tag(public, anchor_tag)?;
    let op = operation_id(public, anchor_tag, &link)?;
    let binding = binding_digest(public, anchor_tag, &link, &op)?;
    Ok((link, op, binding))
}
