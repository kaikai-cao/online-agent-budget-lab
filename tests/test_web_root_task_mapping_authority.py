"""P6-C-2-1 tests for the Trusted Root Task Mapping Authority.

The commitment / Fr literals below are the cross-language vectors also asserted
by ``experiments/p2_5_1_web_proof_adapter/tests/root_task_mapping.rs``.
"""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from online_budget.root_task_mapping_authority import (  # noqa: E402
    ROOT_TASK_MAPPING_CONFLICT,
    ROOT_TASK_MAPPING_FR_MISMATCH,
    ROOT_TASK_MAPPING_ISSUER_NOT_PINNED,
    ROOT_TASK_MAPPING_NOT_FOUND,
    ROOT_TASK_MAPPING_REVOKED,
    ROOT_TASK_MAPPING_SIGNATURE_INVALID,
    ROOT_TASK_MAPPING_VERSION_ROLLBACK,
    ROOT_TASK_PIN_MISMATCH,
    RootTaskDescription,
    RootTaskMappingAuthority,
    RootTaskMappingError,
    RootTaskMappingRecord,
    RootTaskMappingView,
    root_task_commit_from_commitment,
    root_task_preimage,
    web_root_task_commitment,
)

SEED = bytes.fromhex(
    "7c1d5a93e0b847f26d91c4a05b83e7f214da6c0985be31f74a2d0e6b8c93f150"
)
TOKEN = "p6-c-2-1-web-token"
ISSUER_KEY_ID = "p6-c-2-1-issuer"
PUBLIC_KEY_HEX = "631a9b8212f6580e798ca725350639e01c256c4424f5c2dc2977766b9d46c4a2"
PROVENANCE = "web:create_task"

# Cross-language vectors (identical to the Rust test file).
EXPECTED_PREIMAGE = "50365f435f325f315f5745425f524f4f545f5441534b5f434f4d4d49545f563100010000002433663262396331342d376435312d346130652d396236322d316338646535663430613731000000085472616e73666572000000156c65646765723a2f2f61636d652f706179726f6c6c00000009616363742d303030310100000008547265617375727900000000000004e20f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f00000014323032362d31322d31315430303a30303a30305a"
EXPECTED_COMMITMENT = "6774316239e3fa225299936012e21975932c14af0c375647fe15581ba59fadea"
EXPECTED_ROOT_TASK_COMMIT = "79cc7062a400afb56f880abc5e29db27bac40628ea071e507c32c8601c5a7565"
EXPECTED_SIGNATURE = (
    "2c69e62b79f477ac0e229cdb674998d92cee017045f2ed14482778fcbc80a7dd"
    "fc3b8e6821bc9b2cc28fe779e0b785398ce991ca224eb2778235cd08863f7407"
)


def signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(SEED)


def public_key():
    return signing_key().public_key()


def description(**overrides) -> RootTaskDescription:
    base = dict(
        root_task_ref="3f2b9c14-7d51-4a0e-9b62-1c8de5f40a71",
        op="Transfer",
        target="ledger://acme/payroll",
        resource="acct-0001",
        role="Treasury",
        requested_cost=1250,
        arguments_digest="0f" * 32,
        created_at="2026-12-11T00:00:00Z",
    )
    base.update(overrides)
    return RootTaskDescription(**base)


def _write_row(db_path: Path, record: RootTaskMappingRecord) -> None:
    row = record.to_row()
    assignments = ", ".join(f"{name} = :{name}" for name in row if name != "root_task_ref")
    connection = sqlite3.connect(str(db_path))
    try:
        connection.execute(
            f"UPDATE root_task_mapping SET {assignments} WHERE root_task_ref = :root_task_ref",
            row,
        )
        connection.commit()
    finally:
        connection.close()


class AuthorityTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "root_task_mapping.sqlite3"
        self.authority = self.make_authority()

    def make_authority(self, key: Ed25519PrivateKey | None = None) -> RootTaskMappingAuthority:
        return RootTaskMappingAuthority(
            self.db_path,
            issuer_key_id=ISSUER_KEY_ID,
            signing_key=key or signing_key(),
            trusted_issuer_keys={ISSUER_KEY_ID: public_key()},
        )


class CommitmentVectorTests(unittest.TestCase):
    def test_cross_language_preimage_commitment_and_fr(self) -> None:
        item = description()
        self.assertEqual(root_task_preimage(item).hex(), EXPECTED_PREIMAGE)
        commitment = web_root_task_commitment(item)
        self.assertEqual(commitment, EXPECTED_COMMITMENT)
        self.assertEqual(
            root_task_commit_from_commitment(commitment), EXPECTED_ROOT_TASK_COMMIT
        )

    def test_commitment_is_domain_and_field_bound(self) -> None:
        base = web_root_task_commitment(description())
        for change in (
            {"op": "Transfer "},
            {"target": "ledger://acme/payroll2"},
            {"resource": "acct-0002"},
            {"role": None},
            {"requested_cost": 1251},
            {"arguments_digest": "0e" * 32},
            {"created_at": "2026-12-11T00:00:01Z"},
        ):
            with self.subTest(change=change):
                self.assertNotEqual(
                    web_root_task_commitment(description(**change)), base
                )

    def test_role_absent_and_present_differ(self) -> None:
        self.assertNotEqual(
            web_root_task_commitment(description(role=None)),
            web_root_task_commitment(description(role="Auditor")),
        )
        with self.assertRaises(RootTaskMappingError):
            description(role="")

    def test_u64_boundary_is_accepted(self) -> None:
        boundary = RootTaskDescription(
            root_task_ref="ffffffff-ffff-4fff-8fff-ffffffffffff",
            op="MaxCost",
            target="t2",
            resource="r2",
            role=None,
            requested_cost=(1 << 64) - 1,
            arguments_digest="ab" * 32,
            created_at="2026-12-31T23:59:59Z",
        )
        commitment = web_root_task_commitment(boundary)
        self.assertEqual(
            commitment, "84cc46f7890d23c16a419f3293ae265be8d7a2a2803878a41b32626308dc0434"
        )
        self.assertEqual(
            root_task_commit_from_commitment(commitment),
            "e5d5def4387c3f8d6780f569cbe5d7bb29bce4c2f79696689b8bab6605f2a854",
        )

    def test_non_printable_and_non_canonical_inputs_are_rejected(self) -> None:
        for bad in ({"op": "Trans\nfer"}, {"target": 'a"b'}, {"created_at": "a\\b"}):
            with self.subTest(bad=bad):
                with self.assertRaises(RootTaskMappingError):
                    description(**bad)
        with self.assertRaises(RootTaskMappingError):
            description(root_task_ref="3F2B9C14-7D51-4A0E-9B62-1C8DE5F40A71")
        with self.assertRaises(RootTaskMappingError):
            description(requested_cost=1 << 64)


class AuthorityTests(AuthorityTestBase):
    # 1. 正常创建并查询映射 -> 接受
    def test_issue_then_lookup_succeeds(self) -> None:
        issued = self.authority.issue(description(), provenance=PROVENANCE)
        self.assertEqual(issued.root_task_commit, EXPECTED_ROOT_TASK_COMMIT)
        self.assertEqual(issued.signature.hex(), EXPECTED_SIGNATURE)
        self.assertEqual(issued.state_version, 0)
        self.assertEqual(issued.epoch, 1)

        verified = self.authority.verify_proof_pi2(
            description().root_task_ref, EXPECTED_ROOT_TASK_COMMIT
        )
        self.assertEqual(verified.root_task_commit, EXPECTED_ROOT_TASK_COMMIT)
        self.assertEqual(verified.web_root_task_commitment, EXPECTED_COMMITMENT)
        self.assertEqual(verified.issuer_key_id, ISSUER_KEY_ID)

    # 2. 相同 ref 重复绑定相同 commitment -> 幂等
    def test_repeated_identical_binding_is_idempotent(self) -> None:
        first = self.authority.issue(description(), provenance=PROVENANCE)
        second = self.authority.issue(description(), provenance=PROVENANCE)
        self.assertEqual(first, second)

    # 3. 相同 ref 绑定不同 commitment -> 拒绝
    def test_same_ref_different_commitment_is_rejected(self) -> None:
        self.authority.issue(description(), provenance=PROVENANCE)
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.issue(
                description(target="ledger://acme/other"), provenance=PROVENANCE
            )
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_CONFLICT)

    # 4. 未知 ref -> 拒绝
    def test_unknown_ref_is_rejected(self) -> None:
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.lookup("00000000-0000-4000-8000-000000000000")
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_NOT_FOUND)

    # 5. 错误签名 -> 拒绝
    def test_bad_signature_is_rejected(self) -> None:
        issued = self.authority.issue(description(), provenance=PROVENANCE)
        flipped = bytearray(issued.signature)
        flipped[0] ^= 0xFF
        _write_row(self.db_path, replace(issued, signature=bytes(flipped)))
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.lookup(description().root_task_ref)
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_SIGNATURE_INVALID)

    # 6. 未 pinned 的签发者 -> 拒绝
    def test_unpinned_issuer_is_rejected(self) -> None:
        self.authority.issue(description(), provenance=PROVENANCE)
        other_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("11" * 32))
        other = RootTaskMappingAuthority(
            self.db_path,
            issuer_key_id="other-issuer",
            signing_key=other_key,
            trusted_issuer_keys={"other-issuer": other_key.public_key()},
        )
        with self.assertRaises(RootTaskMappingError) as raised:
            other.lookup(description().root_task_ref)
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_ISSUER_NOT_PINNED)

    # 7. commitment 篡改 -> 拒绝
    def test_tampered_commitment_is_rejected(self) -> None:
        issued = self.authority.issue(description(), provenance=PROVENANCE)
        tampered = "ff" + issued.web_root_task_commitment[2:]
        _write_row(self.db_path, replace(issued, web_root_task_commitment=tampered))
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.lookup(description().root_task_ref)
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_SIGNATURE_INVALID)

    # 8. Fr 映射不一致 -> 拒绝（签名正确但内容不自洽）
    def test_fr_mapping_inconsistency_is_rejected(self) -> None:
        issued = self.authority.issue(description(), provenance=PROVENANCE)
        inconsistent = self.authority._sign(  # noqa: SLF001 - deliberate negative test
            replace(issued, root_task_commit="11" * 32, signature=b"")
        )
        _write_row(self.db_path, inconsistent)
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.lookup(description().root_task_ref)
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_FR_MISMATCH)

    # 9. 版本回滚 -> 拒绝
    def test_version_rollback_is_rejected(self) -> None:
        issued = self.authority.issue(description(), provenance=PROVENANCE)
        self.authority.revoke(description().root_task_ref, reason="superseded")
        _write_row(self.db_path, issued)  # restore the older signed record
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.lookup(description().root_task_ref)
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_VERSION_ROLLBACK)

    # 10. 已撤销映射 -> 拒绝
    def test_revoked_mapping_is_rejected(self) -> None:
        self.authority.issue(description(), provenance=PROVENANCE)
        revoked = self.authority.revoke(
            description().root_task_ref, reason="superseded"
        )
        self.assertTrue(revoked.revoked)
        self.assertEqual(revoked.state_version, 1)
        self.assertEqual(revoked.epoch, 2)
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.lookup(description().root_task_ref)
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_REVOKED)

    # 11. 重启后重新查询 -> 正确恢复
    def test_reopen_restores_mapping(self) -> None:
        self.authority.issue(description(), provenance=PROVENANCE)
        reopened = self.make_authority()
        verified = reopened.lookup(description().root_task_ref)
        self.assertEqual(verified.root_task_commit, EXPECTED_ROOT_TASK_COMMIT)
        self.assertEqual(verified.state_version, 0)

    # 12. PI[2] 与可信映射不一致 -> 拒绝
    def test_pi2_mismatch_is_rejected(self) -> None:
        self.authority.issue(description(), provenance=PROVENANCE)
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.verify_proof_pi2(description().root_task_ref, "00" * 32)
        self.assertEqual(raised.exception.code, ROOT_TASK_PIN_MISMATCH)


class TrustBoundaryTests(unittest.TestCase):
    """R2: trust is a method call on the Authority, not an object property."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "mapping.sqlite3"
        self.authority = RootTaskMappingAuthority(
            self.db_path,
            issuer_key_id=ISSUER_KEY_ID,
            signing_key=signing_key(),
            trusted_issuer_keys={ISSUER_KEY_ID: public_key()},
        )
        self.authority.issue(description(), provenance=PROVENANCE)

    def test_module_exposes_no_capability_token(self) -> None:
        import online_budget.root_task_mapping_authority as module

        # The R1 sentinel is gone entirely: there is nothing to steal.
        self.assertFalse(hasattr(module, "_CAPABILITY_TOKEN"))
        self.assertFalse(hasattr(module, "VerifiedRootTaskMapping"))
        self.assertNotIn("_CAPABILITY_TOKEN", dir(module))

    def test_lookup_result_carries_no_token(self) -> None:
        view = self.authority.lookup(description().root_task_ref)
        self.assertFalse(hasattr(view, "_token"))
        self.assertFalse(hasattr(view, "require_pi2"))

    def test_forged_view_cannot_assert_pi2_binding(self) -> None:
        # A caller can build a plain view claiming any Fr value...
        forged = RootTaskMappingView(
            root_task_ref=description().root_task_ref,
            web_root_task_commitment=EXPECTED_COMMITMENT,
            root_task_commit="11" * 32,
            issuer_key_id=ISSUER_KEY_ID,
            state_version=0,
            epoch=1,
        )
        self.assertEqual(forged.root_task_commit, "11" * 32)
        # ...but it grants nothing: the Authority re-verifies from its database.
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.verify_proof_pi2(
                description().root_task_ref, forged.root_task_commit
            )
        self.assertEqual(raised.exception.code, ROOT_TASK_PIN_MISMATCH)

    def test_forged_view_does_not_suppress_revocation(self) -> None:
        self.authority.revoke(description().root_task_ref, reason="superseded")
        forged = RootTaskMappingView(
            root_task_ref=description().root_task_ref,
            web_root_task_commitment=EXPECTED_COMMITMENT,
            root_task_commit=EXPECTED_ROOT_TASK_COMMIT,
            issuer_key_id=ISSUER_KEY_ID,
            state_version=0,
            epoch=1,
        )
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.verify_proof_pi2(
                description().root_task_ref, forged.root_task_commit
            )
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_REVOKED)

    def test_authority_accepts_matching_pi2(self) -> None:
        view = self.authority.verify_proof_pi2(
            description().root_task_ref, EXPECTED_ROOT_TASK_COMMIT
        )
        self.assertEqual(view.root_task_commit, EXPECTED_ROOT_TASK_COMMIT)

    def test_verify_proof_pi2_rejects_malformed_pi2(self) -> None:
        for bad in ("", "0x" + "00" * 32, "00" * 31, "zz" * 32, None):
            with self.subTest(bad=bad):
                with self.assertRaises(RootTaskMappingError) as raised:
                    self.authority.verify_proof_pi2(
                        description().root_task_ref, bad  # type: ignore[arg-type]
                    )
                self.assertEqual(raised.exception.code, "INVALID_FR_HEX")

    def test_verify_proof_pi2_rejects_unknown_ref(self) -> None:
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.verify_proof_pi2(
                "00000000-0000-4000-8000-000000000000", EXPECTED_ROOT_TASK_COMMIT
            )
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_NOT_FOUND)


class AuthorityTrustBoundaryTests(AuthorityTestBase):
    def test_authority_rejects_signing_key_not_matching_pin(self) -> None:
        with self.assertRaises(RootTaskMappingError) as raised:
            RootTaskMappingAuthority(
                self.db_path,
                issuer_key_id=ISSUER_KEY_ID,
                signing_key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex("22" * 32)),
                trusted_issuer_keys={ISSUER_KEY_ID: public_key()},
            )
        self.assertEqual(
            raised.exception.code, "ROOT_TASK_MAPPING_ISSUER_MISMATCH"
        )

    def test_authority_requires_at_least_one_pinned_key(self) -> None:
        with self.assertRaises(RootTaskMappingError):
            RootTaskMappingAuthority(
                self.db_path,
                issuer_key_id=ISSUER_KEY_ID,
                signing_key=signing_key(),
                trusted_issuer_keys={},
            )

    def test_provenance_change_with_same_commitment_conflicts(self) -> None:
        self.authority.issue(description(), provenance=PROVENANCE)
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.issue(description(), provenance="web:other")
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_CONFLICT)

    def test_revoke_unknown_ref_is_rejected(self) -> None:
        with self.assertRaises(RootTaskMappingError) as raised:
            self.authority.revoke("00000000-0000-4000-8000-000000000000", reason="x")
        self.assertEqual(raised.exception.code, ROOT_TASK_MAPPING_NOT_FOUND)

    def test_revoke_is_idempotent(self) -> None:
        self.authority.issue(description(), provenance=PROVENANCE)
        first = self.authority.revoke(description().root_task_ref, reason="a")
        second = self.authority.revoke(description().root_task_ref, reason="b")
        self.assertEqual(first, second)

    def test_public_key_pin_is_ed25519_raw(self) -> None:
        raw = public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.assertEqual(raw.hex(), PUBLIC_KEY_HEX)


class GatewayWiringTests(unittest.TestCase):
    """The Web Gateway derives a root Task digest from the Authority."""

    def _start(self, authority):
        import json
        import threading
        import uuid
        from http.client import HTTPConnection

        from web.server import (
            DEFAULT_ROOT_TASK_COMMITMENT,
            GatewayConfig,
            WebGateway,
            WebGatewayServer,
        )

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        db_path = Path(self._tmp.name) / "gateway.sqlite3"
        config = GatewayConfig(
            token=TOKEN,
            actor_id="actor-a",
            db_path=db_path,
            app_dir=ROOT / "web" / "app",
            root_task_mapping_authority=authority,
        )
        self.default_commitment = DEFAULT_ROOT_TASK_COMMITMENT
        gateway = WebGateway(config)
        server = WebGatewayServer(("127.0.0.1", 0), gateway)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(thread.join, 5)
        self._connection = HTTPConnection(*server.server_address[:2], timeout=10)
        self._json = json
        self._uuid = uuid

    def _post_task(self):
        body = {
            "parent_task_id": None,
            "subtask_index": None,
            "op": "Transfer",
            "target": "ledger://acme/payroll",
            "resource": "acct-0001",
            "role": None,
            "requested_cost": 1250,
            "arguments_digest": "0f" * 32,
            "assigned_agent_id": None,
        }
        self._connection.request(
            "POST",
            "/tasks",
            body=self._json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {TOKEN}",
                "Idempotency-Key": str(self._uuid.uuid4()),
            },
        )
        response = self._connection.getresponse()
        payload = self._json.loads(response.read().decode("utf-8"))
        self.assertEqual(response.status, 201, payload)
        return payload

    def test_root_task_commitment_comes_from_authority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            authority = RootTaskMappingAuthority(
                Path(tmp) / "mapping.sqlite3",
                issuer_key_id=ISSUER_KEY_ID,
                signing_key=signing_key(),
                trusted_issuer_keys={ISSUER_KEY_ID: public_key()},
            )
            self._start(authority)
            payload = self._post_task()
            task_id = payload["id"]
            stored = authority.current(task_id)
            self.assertIsNotNone(stored)
            self.assertEqual(payload["root_task_commitment"], stored.web_root_task_commitment)
            self.assertNotEqual(payload["root_task_commitment"], self.default_commitment)
            verified = authority.lookup(task_id)
            self.assertEqual(
                verified.root_task_commit,
                root_task_commit_from_commitment(stored.web_root_task_commitment),
            )

    def test_without_authority_the_pinned_default_is_used(self) -> None:
        self._start(None)
        payload = self._post_task()
        self.assertEqual(payload["root_task_commitment"], self.default_commitment)


if __name__ == "__main__":
    unittest.main()
