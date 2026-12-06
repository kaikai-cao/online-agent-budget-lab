"""Unified Trust Root verification composition for the IAM MVP (MVP-02-03).

This module only composes the two independently reviewed verification layers:

* MVP-02-01: ``verify_trust_root`` (including Bootstrap Anchor validation);
* MVP-02-02: ``validate_trust_root_key_records``.

It does not extend either protocol, does not recompute or copy digests, does
not mutate its inputs, and does not emit any ``CONFIG_LAYER_*`` status. Every
deterministic failure from an underlying layer is propagated unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from online_budget.iam_trust_root import (
    TrustRootVerificationResult,
    verify_trust_root,
)
from online_budget.iam_trust_root_keys import (
    KeyRecordValidationResult,
    validate_trust_root_key_records,
)


@dataclass(frozen=True)
class TrustRootConfigurationVerificationResult:
    """Immutable composition of the two successful verification results.

    The underlying result objects are retained as-is: no digest is recomputed
    and no field is duplicated here.
    """

    trust_root: TrustRootVerificationResult
    key_records: KeyRecordValidationResult


def verify_trust_root_configuration(
    anchor: Any,
    trust_root: Any,
    *,
    current_time: int,
    current_epoch: int,
) -> TrustRootConfigurationVerificationResult:
    """Verify the fixed Bootstrap Root, then the authenticated key tables.

    Fixed call order:

    1. ``verify_trust_root(anchor, trust_root)`` -- includes Bootstrap Anchor
       validation, Trust Root structure, digest checks and Ed25519 verification;
    2. ``validate_trust_root_key_records(...)`` -- only after step 1 succeeds.

    No exception is caught or translated. If any layer fails, this function
    cannot return a result object.
    """
    trust_root_result = verify_trust_root(anchor, trust_root)
    key_record_result = validate_trust_root_key_records(
        trust_root,
        current_time=current_time,
        current_epoch=current_epoch,
    )
    return TrustRootConfigurationVerificationResult(
        trust_root=trust_root_result,
        key_records=key_record_result,
    )
