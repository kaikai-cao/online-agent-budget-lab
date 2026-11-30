# S5.2-E.1 First Fault Injection Run

OVERALL = PASS

## Acceptance

| Field | Result |
|---|---|
| PROVIDER_ATOMIC_LOCAL_COMMIT | PASS |
| REQUEST_IDEMPOTENCY | PASS |
| RESPONSE_LOSS_RECOVERY | PASS |
| APPROVAL_NONCE_SINGLE_CONSUMPTION | PASS |
| PROVIDER_EVENT_SIGNATURE | PASS |
| OUTBOX_AT_LEAST_ONCE | PASS |
| EVENT_INBOX_DEDUP | PASS |
| IF_MATCH_CONFLICT | PASS |
| NO_CHANGE_DISTINGUISHED | PASS |
| DESIRED_STATE_RECOVERY | PASS |
| APPROVAL_REVOKE_FAIL_CLOSED | PASS |

## Scenario Summary

| ID | Outcome | Dispatch | Mutations | Outbox | Inbox | Journal INTENT | Journal RESULT | Final members | ETag |
|---|---|---:|---:|---:|---:|---:|---:|---|---|
| E1 | NO_COMMIT | 1 | 0 | 0 | 0 | 0 | 0 | - | "v1" |
| E2 | APPLIED | 2 | 1 | 0 | 0 | 1 | 1 | member-1 | "v2" |
| E3 | CONFLICT | 2 | 1 | 0 | 0 | 0 | 0 | member-1 | "v2" |
| E4 | NO_CHANGE | 1 | 0 | 0 | 0 | 0 | 0 | member-1 | "v2" |
| E5 | APPLIED | 1 | 1 | 1 | 1 | 0 | 0 | member-1 | "v2" |
| E6 | CONFLICT | 1 | 0 | 0 | 0 | 0 | 0 | member-1 | "v2" |
| E7 | ONE_CONSUMED | 0 | 0 | 0 | 0 | 0 | 0 | - | "v1" |
| E8 | APPLIED | 2 | 1 | 0 | 0 | 1 | 1 | member-1 | "v2" |
| E9 | TARGET_ALREADY_SATISFIED | 1 | 1 | 0 | 0 | 1 | 1 | member-1 | "v2" |
| E10 | FAIL_CLOSED | 0 | 0 | 0 | 0 | 0 | 0 | - | "v1" |
| IF_MATCH_ABSENT | CONFLICT | 1 | 0 | 0 | 0 | 0 | 0 | - | "v1" |
| IF_MATCH_SAME_OLD | CONFLICT | 1 | 0 | 0 | 0 | 0 | 0 | member-1 | "v2" |
| IF_MATCH_REREAD_NEW | NO_CHANGE | 1 | 0 | 0 | 0 | 0 | 0 | member-1 | "v2" |

## Complete Runtime Timeline (E2)

1. Signed Approval issued for AddMember(member-1, group-1)
2. Journal INTENT appended once: operation_id=sha256:55f2f0fabed7d0757036991dacca47d5a13bf60400975f366d00c2856e008d7a
3. Provider local transaction committed once; response was deliberately lost
4. Provider Evidence: txn=sha256:e9111fbb5318c0b4c7719cf1c8a27f9f1a7efdbb2fb86f4125af69640b8f8ea6, jti=sha256:e19b465f892452a137b205048fda65e3e62a414a489bd5aea6bd135eafc5608a, outcome=APPLIED
5. Journal RESULT appended once: receipt status=SUCCEEDED
6. Retry with the original request_ref/digest returned the original result; dispatch_count=2, state_mutation_count=1

## Honest Boundaries

- SQLite SCIM Provider is a local simulator, not a real enterprise SCIM service.
- No Halo2/Groth16/ZKP circuit is used in this stage.
- No D10/D11 budget credential is validated or fabricated; receipt digest fields are structural test markers.
- InProcessChannel is a test path and does not provide OS identity isolation.
- Provider signed evidence is a signed fact, not a cryptographic proof of real-world state transition.
- No production performance claim is made from this testbed.
