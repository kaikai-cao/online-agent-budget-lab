"""P2.5.2 commitment formulas, mirrored from the frozen P2-A crate.

Runtime independently recomputes only the four composite commitments:
``parent_scope_commit``, ``delegation_commit``, ``credential_commit`` and
``invocation_commit``. Base commitments and the nullifier stay anchored in
signatures or in the Groth16 relation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from .p252_poseidon import PoseidonSponge, domain_fr

DOMAIN_PARENT_ID = "P252_PARENT_ID_V1"
DOMAIN_SCOPE = "P252_SCOPE_V1"
DOMAIN_DELEGATION = "P252_DELEGATION_V1"
DOMAIN_CREDENTIAL = "P252_CREDENTIAL_V1"
DOMAIN_INVOCATION = "P252_INVOCATION_V1"
DOMAIN_NULLIFIER = "P252_NULLIFIER_V1"
DOMAIN_IDENTITY = "AC1_IDENTITY_COMMIT_V1"
DOMAIN_ATTRIBUTE = "AC1_ATTRIBUTE_COMMIT_V1"
DOMAIN_HOLDER = "AC1_HOLDER_COMMIT_V1"

U64_MAX = (1 << 64) - 1
U128_MAX = (1 << 128) - 1


@dataclass(frozen=True)
class Slot:
    tool_id: int
    schema_id: int
    enabled: bool

    @staticmethod
    def disabled() -> "Slot":
        return Slot(0, 0, False)


@dataclass(frozen=True)
class DelegationWitness:
    tool_id: int
    schema_id: int
    quota: int
    valid_from: int
    valid_until: int
    policy_version: int
    nonce: int


@dataclass(frozen=True)
class CredentialWitness:
    clearance: int
    attribute_blinding: int
    holder_secret: int
    holder_blinding: int
    nonce: int
    valid_from: int
    valid_until: int
    policy_version: int


@dataclass(frozen=True)
class P252Witness:
    parent_member: int
    parent_group: int
    parent_tenant: int
    parent_provider: int
    parent_client: int
    parent_blinding: int
    slots: tuple[Slot, Slot, Slot, Slot]
    parent_quota: int
    parent_valid_from: int
    parent_valid_until: int
    parent_policy_version: int
    scope_nonce: int
    child_member: int
    child_group: int
    child_tenant: int
    child_provider: int
    child_client: int
    identity_blinding: int
    delegation: DelegationWitness
    credential: CredentialWitness
    args: tuple[int, int, int, int, int]
    cost: int
    operation_tag: int
    now: int
    policy_version: int

    @staticmethod
    def valid() -> "P252Witness":
        return P252Witness(
            parent_member=1001,
            parent_group=2001,
            parent_tenant=3001,
            parent_provider=4001,
            parent_client=5001,
            parent_blinding=101,
            slots=(
                Slot(7, 9, True),
                Slot.disabled(),
                Slot.disabled(),
                Slot.disabled(),
            ),
            parent_quota=1000,
            parent_valid_from=1_800_000_000,
            parent_valid_until=1_900_000_000,
            parent_policy_version=1,
            scope_nonce=0x1111_2222_3333_4444_5555_6666_7777_8888,
            child_member=1002,
            child_group=2002,
            child_tenant=3002,
            child_provider=4002,
            child_client=5002,
            identity_blinding=202,
            delegation=DelegationWitness(
                tool_id=7,
                schema_id=9,
                quota=500,
                valid_from=1_800_000_100,
                valid_until=1_850_000_000,
                policy_version=1,
                nonce=0x2222_3333_4444_5555_6666_7777_8888_9999,
            ),
            credential=CredentialWitness(
                clearance=4,
                attribute_blinding=303,
                holder_secret=404,
                holder_blinding=505,
                nonce=0x3333_4444_5555_6666_7777_8888_9999_AAAA,
                valid_from=1_800_000_000,
                valid_until=1_890_000_000,
                policy_version=1,
            ),
            args=(11, 22, 33, 44, 55),
            cost=100,
            operation_tag=0x0123_4567_89AB_CDEF_0123_4567_89AB_CDEF,
            now=1_800_000_500,
            policy_version=1,
        )


def nonce_limbs(nonce: int) -> tuple[int, int]:
    if not 0 <= nonce <= U128_MAX:
        raise ValueError("nonce must be a 128-bit unsigned integer")
    return nonce & U64_MAX, (nonce >> 64) & U64_MAX


def tag_scalar(tag: int, modulus: int) -> int:
    low, high = nonce_limbs(tag)
    return (low + high * (1 << 64)) % modulus


class P252Commitments:
    def __init__(self, sponge: PoseidonSponge | None = None) -> None:
        self.sponge = sponge or PoseidonSponge()
        self.p = self.sponge.modulus

    def _d(self, domain: str) -> int:
        return domain_fr(domain, self.p)

    def hash(self, values: Sequence[int]) -> int:
        return self.sponge.hash(list(values))

    def parent_commit(self, w: P252Witness) -> int:
        return self.hash(
            [
                self._d(DOMAIN_PARENT_ID),
                w.parent_member,
                w.parent_group,
                w.parent_tenant,
                w.parent_provider,
                w.parent_client,
                w.parent_blinding,
            ]
        )

    def identity_commit(self, w: P252Witness) -> int:
        return self.hash(
            [
                self._d(DOMAIN_IDENTITY),
                w.child_member,
                w.child_group,
                w.child_tenant,
                w.child_provider,
                w.child_client,
                w.identity_blinding,
            ]
        )

    def attribute_commit(self, w: P252Witness) -> int:
        return self.hash(
            [self._d(DOMAIN_ATTRIBUTE), w.credential.clearance, w.credential.attribute_blinding]
        )

    def holder_commit(self, w: P252Witness) -> int:
        return self.hash(
            [self._d(DOMAIN_HOLDER), w.credential.holder_secret, w.credential.holder_blinding]
        )

    def scope_commit_fields(
        self,
        parent_commit: int,
        slots: Sequence[Slot],
        parent_quota: int,
        valid_from: int,
        valid_until: int,
        policy_version: int,
        scope_nonce: int,
    ) -> int:
        low, high = nonce_limbs(scope_nonce)
        values = [self._d(DOMAIN_SCOPE), parent_commit]
        for slot in slots:
            values.extend([slot.tool_id, slot.schema_id, int(slot.enabled)])
        values.extend([parent_quota, valid_from, valid_until, policy_version, low, high])
        if len(values) != 20:
            raise AssertionError("parent scope commitment must absorb 20 elements")
        return self.hash(values)

    def delegation_commit_fields(
        self,
        parent_commit: int,
        child_commit: int,
        tool_id: int,
        schema_id: int,
        quota: int,
        valid_from: int,
        valid_until: int,
        policy_version: int,
        delegation_nonce: int,
    ) -> int:
        low, high = nonce_limbs(delegation_nonce)
        return self.hash(
            [
                self._d(DOMAIN_DELEGATION),
                parent_commit,
                child_commit,
                tool_id,
                schema_id,
                quota,
                valid_from,
                valid_until,
                policy_version,
                low,
                high,
            ]
        )

    def credential_commit_fields(
        self,
        child_commit: int,
        attribute_commit: int,
        holder_commit: int,
        policy_version: int,
        valid_from: int,
        valid_until: int,
        credential_nonce: int,
    ) -> int:
        low, high = nonce_limbs(credential_nonce)
        return self.hash(
            [
                self._d(DOMAIN_CREDENTIAL),
                child_commit,
                attribute_commit,
                holder_commit,
                policy_version,
                valid_from,
                valid_until,
                low,
                high,
            ]
        )

    def invocation_commit_fields(
        self,
        tool_id: int,
        schema_id: int,
        args: Sequence[int],
        cost: int,
        operation_tag: int,
        delegation_commit: int,
    ) -> int:
        if len(args) != 5:
            raise ValueError("invocation must carry exactly five arguments")
        return self.hash(
            [
                self._d(DOMAIN_INVOCATION),
                tool_id,
                schema_id,
                *args,
                cost,
                tag_scalar(operation_tag, self.p),
                delegation_commit,
            ]
        )

    def parent_scope_commit(self, w: P252Witness) -> int:
        return self.scope_commit_fields(
            self.parent_commit(w),
            w.slots,
            w.parent_quota,
            w.parent_valid_from,
            w.parent_valid_until,
            w.parent_policy_version,
            w.scope_nonce,
        )

    def delegation_commit(self, w: P252Witness) -> int:
        return self.delegation_commit_fields(
            self.parent_commit(w),
            self.identity_commit(w),
            w.delegation.tool_id,
            w.delegation.schema_id,
            w.delegation.quota,
            w.delegation.valid_from,
            w.delegation.valid_until,
            w.delegation.policy_version,
            w.delegation.nonce,
        )

    def credential_commit(self, w: P252Witness) -> int:
        return self.credential_commit_fields(
            self.identity_commit(w),
            self.attribute_commit(w),
            self.holder_commit(w),
            w.credential.policy_version,
            w.credential.valid_from,
            w.credential.valid_until,
            w.credential.nonce,
        )

    def invocation_commit(self, w: P252Witness) -> int:
        return self.invocation_commit_fields(
            w.delegation.tool_id,
            w.delegation.schema_id,
            w.args,
            w.cost,
            w.operation_tag,
            self.delegation_commit(w),
        )

    def nullifier(self, w: P252Witness) -> int:
        """P2-A only. Runtime admission must not call this helper."""
        low, high = nonce_limbs(w.delegation.nonce)
        return self.hash(
            [
                self._d(DOMAIN_NULLIFIER),
                low,
                high,
                w.credential.holder_secret,
                tag_scalar(w.operation_tag, self.p),
            ]
        )


DEFAULT_COMMITMENTS = P252Commitments()
