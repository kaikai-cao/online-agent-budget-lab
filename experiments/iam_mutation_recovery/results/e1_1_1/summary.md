# S5.2-E.1.1.1 — Receipt/Journal Result Cross-Binding Closure

OVERALL = PASS

## Acceptance

| Field | Result |
|---|---|
| CONSISTENT_RECOVERY | PASS |
| RECEIPT_RESULT_VS_JOURNAL_RESULT | PASS |
| RECEIPT_OPERATION_ID_CROSS_BINDING | PASS |
| RECEIPT_BINDING_DIGEST_CROSS_BINDING | PASS |
| REVOKE_CONSUME_RACE_LINEARIZABLE | PASS |

## Targeted Tests

| Test | Result |
|---|---|
| test_01_consistent_recovery_succeeds | PASS |
| test_02_signed_receipt_for_result_a_not_b_fails_closed | PASS |
| test_03_valid_receipt_with_replaced_operation_id_fails_closed | PASS |
| test_04_valid_receipt_with_replaced_binding_digest_fails_closed | PASS |
| test_05_journal_and_receipt_operation_id_both_differ_from_recovery | PASS |
| test_06_revoke_consume_race_is_linearizable_over_many_rounds | PASS |

## Revoke/Consume Race Rounds

Rounds = 20; linearization counts = {'CONSUME_FIRST': 12, 'REVOKE_FIRST': 8}

| Round | Event order | Linearization | Final status | Consumption rows | Provider dispatch | Journal INTENT/RESULT | Current operation | Explanation |
|---:|---|---|---|---:|---:|---|---|---|
| 1 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 2 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 3 | CONSUME:BEGIN -> REVOKE:BEGIN -> REVOKE:COMMIT -> CONSUME:REJECTED | REVOKE_FIRST | REVOKED | 0 | 0 | 0/0 | FAIL_CLOSED | REVOKE committed before CONSUME; consume saw status REVOKED, no nonce was consumed, and Provider was not called. |
| 4 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 5 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 6 | CONSUME:BEGIN -> REVOKE:BEGIN -> REVOKE:COMMIT -> CONSUME:REJECTED | REVOKE_FIRST | REVOKED | 0 | 0 | 0/0 | FAIL_CLOSED | REVOKE committed before CONSUME; consume saw status REVOKED, no nonce was consumed, and Provider was not called. |
| 7 | CONSUME:BEGIN -> REVOKE:BEGIN -> REVOKE:COMMIT -> CONSUME:REJECTED | REVOKE_FIRST | REVOKED | 0 | 0 | 0/0 | FAIL_CLOSED | REVOKE committed before CONSUME; consume saw status REVOKED, no nonce was consumed, and Provider was not called. |
| 8 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 9 | CONSUME:BEGIN -> REVOKE:BEGIN -> REVOKE:COMMIT -> CONSUME:REJECTED | REVOKE_FIRST | REVOKED | 0 | 0 | 0/0 | FAIL_CLOSED | REVOKE committed before CONSUME; consume saw status REVOKED, no nonce was consumed, and Provider was not called. |
| 10 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 11 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 12 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 13 | CONSUME:BEGIN -> REVOKE:BEGIN -> REVOKE:COMMIT -> CONSUME:REJECTED | REVOKE_FIRST | REVOKED | 0 | 0 | 0/0 | FAIL_CLOSED | REVOKE committed before CONSUME; consume saw status REVOKED, no nonce was consumed, and Provider was not called. |
| 14 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 15 | CONSUME:BEGIN -> REVOKE:BEGIN -> REVOKE:COMMIT -> CONSUME:REJECTED | REVOKE_FIRST | REVOKED | 0 | 0 | 0/0 | FAIL_CLOSED | REVOKE committed before CONSUME; consume saw status REVOKED, no nonce was consumed, and Provider was not called. |
| 16 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 17 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 18 | CONSUME:BEGIN -> REVOKE:BEGIN -> REVOKE:COMMIT -> CONSUME:REJECTED | REVOKE_FIRST | REVOKED | 0 | 0 | 0/0 | FAIL_CLOSED | REVOKE committed before CONSUME; consume saw status REVOKED, no nonce was consumed, and Provider was not called. |
| 19 | CONSUME:BEGIN -> REVOKE:BEGIN -> CONSUME:COMMIT -> REVOKE:COMMIT | CONSUME_FIRST | REVOKED | 1 | 1 | 1/1 | SUCCEEDED/APPLIED | CONSUME committed before REVOKE; this operation remains recoverable while a different request cannot reuse the nonce. |
| 20 | CONSUME:BEGIN -> REVOKE:BEGIN -> REVOKE:COMMIT -> CONSUME:REJECTED | REVOKE_FIRST | REVOKED | 0 | 0 | 0/0 | FAIL_CLOSED | REVOKE committed before CONSUME; consume saw status REVOKED, no nonce was consumed, and Provider was not called. |

## Honest Boundaries

- Adversarial Journal entries are injected at the JournalClient boundary; the frozen Journal Service signature path is not modified.
- Forged Receipt payloads are re-signed with the experiment executor test key; they test cross-binding, not compromise of a production key.
- The revoke/consume race uses two threads in one process over SQLite BEGIN IMMEDIATE; it is not a multi-process or distributed race proof.
- No ZKP, Halo2, Groth16, real SCIM deployment, Outbox extension or production performance measurement is added.
- Only the two specified linearizations are accepted; contradictory approval, consumption and execution states fail the test.
