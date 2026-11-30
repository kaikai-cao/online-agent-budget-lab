use agent_iam_zkp_iam_integration::bridge::{
    build_witness_and_public, IamRequestView, ApprovalView, MappingInput,
};

fn input() -> MappingInput {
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
fn holder_secret_change_preserves_public_binding_but_changes_nullifier() {
    let a = input();
    let mut b = input();
    b.holder_secret_seed = "different-secret".into();
    let (_wa, pa, _ma) = build_witness_and_public(&a).unwrap();
    let (_wb, pb, _mb) = build_witness_and_public(&b).unwrap();
    // approval_id and op_digest depend on the request/approval, not the secret.
    assert_eq!(pa.approval_id, pb.approval_id);
    assert_eq!(pa.op_digest, pb.op_digest);
    // nullifier depends on holder_secret, so a different prover gets a different one.
    assert_ne!(pa.nullifier, pb.nullifier);
}

#[test]
fn approval_digest_change_alters_approval_id() {
    let a = input();
    let mut b = input();
    b.approval.approval_digest = "sha256:cc".into();
    let (_wa, pa, _ma) = build_witness_and_public(&a).unwrap();
    let (_wb, pb, _mb) = build_witness_and_public(&b).unwrap();
    assert_ne!(pa.approval_id, pb.approval_id);
}

#[test]
fn request_ref_change_alters_op_digest() {
    let a = input();
    let mut b = input();
    b.request.request_ref = "r2".into();
    b.approval.request_ref = "r2".into();
    let (_wa, pa, _ma) = build_witness_and_public(&a).unwrap();
    let (_wb, pb, _mb) = build_witness_and_public(&b).unwrap();
    assert_ne!(pa.op_digest, pb.op_digest);
}
