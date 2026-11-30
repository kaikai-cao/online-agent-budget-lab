use agent_iam_zkp_iam_integration::bridge::{
    build_witness_and_public, IamRequestView, ApprovalView, MappingInput,
};

fn base_input() -> MappingInput {
    MappingInput {
        request: IamRequestView {
            provider_id: "p".into(), tenant_id: "t".into(), client_id: "c".into(),
            endpoint_scope: "groups".into(), request_ref: "r1".into(),
            member_id: "u1".into(), group_id: "team-alpha".into(),
            operation: "AddMember".into(), if_match: Some("\"v1\"".into()),
            request_digest: "sha256:aa".into(),
        },
        approval: ApprovalView {
            approval_digest: "sha256:bb".into(), approval_nonce: "n1".into(),
            policy_version: 1, member_id: "u1".into(), group_id: "team-alpha".into(),
            operation: "AddMember".into(), request_ref: "r1".into(),
            request_digest: "sha256:aa".into(),
        },
        holder_secret_seed: "s".into(),
    }
}

#[test]
fn approval_request_mismatch_is_rejected() {
    let mut input = base_input();
    input.approval.member_id = "u2".into();
    assert!(build_witness_and_public(&input).is_err());
}

#[test]
fn unsupported_operation_is_rejected() {
    let mut input = base_input();
    input.request.operation = "DeleteGroup".into();
    input.approval.operation = "DeleteGroup".into();
    assert!(build_witness_and_public(&input).is_err());
}

#[test]
fn group_outside_controlled_registry_is_rejected() {
    let mut input = base_input();
    input.request.group_id = "team-unknown".into();
    input.approval.group_id = "team-unknown".into();
    assert!(build_witness_and_public(&input).is_err());
}

#[test]
fn unsupported_policy_version_is_rejected() {
    let mut input = base_input();
    input.approval.policy_version = 2;
    assert!(build_witness_and_public(&input).is_err());
}
