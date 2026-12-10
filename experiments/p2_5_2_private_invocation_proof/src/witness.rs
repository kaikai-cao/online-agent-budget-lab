use agent_iam_zkp::relation::Scalar;

/// One parent-scope slot. Disabled slots must be (0, 0, 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub tool_id: u64,
    pub schema_id: u64,
    pub enabled: bool,
}

impl Slot {
    pub const DISABLED: Self = Self { tool_id: 0, schema_id: 0, enabled: false };
}

#[derive(Clone, Copy, Debug)]
pub struct DelegationWitness {
    pub tool_id: u64,
    pub schema_id: u64,
    pub quota: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub policy_version: u64,
    pub nonce: u128,
}

#[derive(Clone, Copy, Debug)]
pub struct CredentialWitness {
    pub clearance: u64,
    pub attribute_blinding: Scalar,
    pub holder_secret: Scalar,
    pub holder_blinding: Scalar,
    pub nonce: u128,
    pub valid_from: u64,
    pub valid_until: u64,
    pub policy_version: u64,
}

#[derive(Clone, Debug)]
pub struct Witness {
    // Parent identity.
    pub parent_member: u64,
    pub parent_group: u64,
    pub parent_tenant: u64,
    pub parent_provider: u64,
    pub parent_client: u64,
    pub parent_blinding: Scalar,

    // Parent scope.
    pub slots: [Slot; 4],
    pub parent_quota: u64,
    pub parent_valid_from: u64,
    pub parent_valid_until: u64,
    pub parent_policy_version: u64,
    pub scope_nonce: u128,

    // Child identity.
    pub child_member: u64,
    pub child_group: u64,
    pub child_tenant: u64,
    pub child_provider: u64,
    pub child_client: u64,
    pub identity_blinding: Scalar,

    // Delegation / invocation.
    pub delegation: DelegationWitness,
    pub credential: CredentialWitness,
    pub args: [u64; 5],
    pub cost: u64,
    pub operation_tag: u128,

    // Trusted admission time.
    pub now: u64,
    pub policy_version: u64,
}

impl Witness {
    pub fn valid() -> Self {
        Self {
            parent_member: 1001,
            parent_group: 2001,
            parent_tenant: 3001,
            parent_provider: 4001,
            parent_client: 5001,
            parent_blinding: Scalar::from(101u64),

            slots: [
                Slot { tool_id: 7, schema_id: 9, enabled: true },
                Slot::DISABLED,
                Slot::DISABLED,
                Slot::DISABLED,
            ],
            parent_quota: 1000,
            parent_valid_from: 1_800_000_000,
            parent_valid_until: 1_900_000_000,
            parent_policy_version: 1,
            scope_nonce: 0x1111_2222_3333_4444_5555_6666_7777_8888,

            child_member: 1002,
            child_group: 2002,
            child_tenant: 3002,
            child_provider: 4002,
            child_client: 5002,
            identity_blinding: Scalar::from(202u64),

            delegation: DelegationWitness {
                tool_id: 7,
                schema_id: 9,
                quota: 500,
                valid_from: 1_800_000_100,
                valid_until: 1_850_000_000,
                policy_version: 1,
                nonce: 0x2222_3333_4444_5555_6666_7777_8888_9999,
            },
            credential: CredentialWitness {
                clearance: 4,
                attribute_blinding: Scalar::from(303u64),
                holder_secret: Scalar::from(404u64),
                holder_blinding: Scalar::from(505u64),
                nonce: 0x3333_4444_5555_6666_7777_8888_9999_aaaa,
                valid_from: 1_800_000_000,
                valid_until: 1_890_000_000,
                policy_version: 1,
            },
            args: [11, 22, 33, 44, 55],
            cost: 100,
            operation_tag: 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef,
            now: 1_800_000_500,
            policy_version: 1,
        }
    }
}
