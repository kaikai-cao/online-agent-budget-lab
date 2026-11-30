use agent_iam_zkp_iam_integration::bridge::{
    build_witness_and_public, IamRequestView, ApprovalView, MappingInput,
};
use agent_iam_zkp::relation::PUBLIC_INPUT_NAMES;

fn base_input() -> MappingInput {
    MappingInput {
        request: IamRequestView {
            provider_id: "scim-provider-1".into(),
            tenant_id: "tenant-a".into(),
            client_id: "client-1".into(),
            endpoint_scope: "groups".into(),
            request_ref: "req-add-1".into(),
            member_id: "user-1".into(),
            group_id: "team-alpha".into(),
            operation: "AddMember".into(),
            if_match: Some("\"v1\"".into()),
            request_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        },
        approval: ApprovalView {
            approval_digest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            approval_nonce: "nonce-1".into(),
            policy_version: 1,
            member_id: "user-1".into(),
            group_id: "team-alpha".into(),
            operation: "AddMember".into(),
            request_ref: "req-add-1".into(),
            request_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        },
        holder_secret_seed: "prover-secret-alpha".into(),
    }
}

#[test]
fn valid_mapping_builds_witness_and_public() {
    let (witness, public, mapping) = build_witness_and_public(&base_input()).expect("valid mapping");
    assert_eq!(mapping.op_code, 1);
    assert_eq!(mapping.target_code, 1);
    assert_eq!(PUBLIC_INPUT_NAMES.len(), 5);
    assert_eq!(public.as_vec().len(), 5);
    // op/target are wired from the IAM operation and group registry.
    assert_eq!(witness.op, witness.authorized_op);
    assert_eq!(witness.target, witness.authorized_target);
    // Public approval_id is derived from the approval digest.
    assert_eq!(mapping.approval_id_fr, mapping.public_inputs.approval_id);
}

#[test]
fn request_digest_change_alters_op_digest() {
    let a = base_input();
    let mut b = base_input();
    b.request.request_digest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into();
    b.approval.request_digest = b.request.request_digest.clone();
    let (_wa, pa, _ma) = build_witness_and_public(&a).unwrap();
    let (_wb, pb, _mb) = build_witness_and_public(&b).unwrap();
    assert_ne!(pa.op_digest, pb.op_digest);
}

#[test]
fn member_id_change_alters_op_digest() {
    let a = base_input();
    let mut b = base_input();
    b.request.member_id = "user-2".into();
    b.approval.member_id = "user-2".into();
    let (_wa, pa, _ma) = build_witness_and_public(&a).unwrap();
    let (_wb, pb, _mb) = build_witness_and_public(&b).unwrap();
    assert_ne!(pa.op_digest, pb.op_digest);
}

#[test]
fn operation_change_alters_op_code_and_digest() {
    let a = base_input();
    let mut b = base_input();
    b.request.operation = "RemoveMember".into();
    b.approval.operation = "RemoveMember".into();
    let (_wa, pa, ma) = build_witness_and_public(&a).unwrap();
    let (_wb, pb, mb) = build_witness_and_public(&b).unwrap();
    assert_eq!(ma.op_code, 1);
    assert_eq!(mb.op_code, 2);
    assert_ne!(pa.op_digest, pb.op_digest);
}
