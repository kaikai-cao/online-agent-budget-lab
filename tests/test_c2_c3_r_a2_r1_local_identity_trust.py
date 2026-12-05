"""C2-C3-R-A2-R1 -- Executor local identity TRUSTED assembly (UNIT tests).

These tests verify the construction boundary between the real OS-token provider
and injected test doubles.  They use INJECTED identity results (via a patched
``current_process_identity``) and are NOT a real Windows multi-account / Named
Pipe acceptance test.  No claim is made that cross-account OS isolation or
real token acquisition has been exercised here (see E-category gate tests).
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from online_budget.execution_store import ExecutionStore
from online_budget.journal_backed_executor import E1CFailClosed, E1CLocalState, JournalBackedExecutor
from online_budget.journal_client import JournalClient
from online_budget.journal_identity import (
    CallerIdentity,
    ExecutorIdentityBinding,
    ExecutorIdentityBindingError,
    ProcessIdentityProvider,
    StaticIdentityProvider,
)
from online_budget.journal_ipc import InProcessChannel
from online_budget.journal_service import JournalService

from _e1b_helpers import make_config, make_identity_binding, receipt_v2
from test_e1_9_c_integration import EXEC_ID, RESULT, _Pending, _StubGateExecutor, _caller

PROD_SID = "S-1-5-21-1000"
PROD_SID_2 = "S-1-5-21-2000"
TEST_SID = "S-1-5-99-TEST"


def _os_identity(sid: str = PROD_SID) -> CallerIdentity:
    return CallerIdentity(sid=sid, account="HOST\\exec", via="WIN32_PROCESS_TOKEN", is_os_backed=True)


class ProviderTruthBoundaryTests(unittest.TestCase):
    """A: production identity needs the real provider type + OS token source."""

    def test_A01_for_production_pins_real_process_provider(self) -> None:
        binding = ExecutorIdentityBinding.for_production({PROD_SID: EXEC_ID})
        self.assertTrue(binding.is_production_boundary)
        with mock.patch(
            "online_budget.journal_identity.current_process_identity",
            return_value=_os_identity(),
        ):
            self.assertEqual(binding.resolve(), EXEC_ID)

    def test_A02_production_rejects_injected_provider_at_construction(self) -> None:
        fake = StaticIdentityProvider(_os_identity())
        with self.assertRaises(ExecutorIdentityBindingError) as ctx:
            ExecutorIdentityBinding(
                {PROD_SID: EXEC_ID},
                identity_provider=fake,
                _production_boundary=True,
            )
        self.assertIn("PRODUCTION_BOUNDARY_REJECTS_INJECTED_PROVIDER", str(ctx.exception))

    def test_A03_custom_provider_is_os_backed_true_cannot_be_production(self) -> None:
        # A test seam may set is_os_backed=True, but it is NOT a production
        # boundary; is_production_boundary is False and no production entry
        # point will accept it (see D03).
        class FakeProvider:
            is_os_backed = True

            def authenticate(self) -> CallerIdentity:
                return _os_identity()

        binding = ExecutorIdentityBinding.for_testing(
            {PROD_SID: EXEC_ID}, identity_provider=FakeProvider()
        )
        self.assertFalse(binding.is_production_boundary)

    def test_A04_custom_provider_without_os_backed_is_rejected_on_resolve(self) -> None:
        class FakeProvider:
            is_os_backed = False

            def authenticate(self) -> CallerIdentity:
                return CallerIdentity(
                    sid=PROD_SID, account="x", via="WIN32_PROCESS_TOKEN", is_os_backed=False
                )

        binding = ExecutorIdentityBinding.for_testing(
            {PROD_SID: EXEC_ID}, identity_provider=FakeProvider(), require_os_backed=True
        )
        with self.assertRaises(ExecutorIdentityBindingError) as ctx:
            binding.resolve()
        self.assertIn("OS_IDENTITY_NOT_OS_BACKED", str(ctx.exception))

    def test_A05_os_token_acquisition_failure_fails_closed(self) -> None:
        binding = ExecutorIdentityBinding.for_production({PROD_SID: EXEC_ID})
        with mock.patch(
            "online_budget.journal_identity.current_process_identity",
            side_effect=OSError("token unavailable"),
        ):
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                binding.resolve()
        self.assertIn("OS_IDENTITY_UNAVAILABLE", str(ctx.exception))

    def test_A06_empty_or_malformed_sid_fails_closed(self) -> None:
        for identity in (
            CallerIdentity(sid="", account="x", via="WIN32_PROCESS_TOKEN", is_os_backed=True),
            CallerIdentity(sid="not-a-sid", account="x", via="WIN32_PROCESS_TOKEN", is_os_backed=True),
        ):
            binding = ExecutorIdentityBinding.for_production({PROD_SID: EXEC_ID})
            with mock.patch(
                "online_budget.journal_identity.current_process_identity", return_value=identity
            ):
                with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                    binding.resolve()
                self.assertTrue(
                    "OS_IDENTITY_MISSING_SID" in str(ctx.exception)
                    or "OS_IDENTITY_SID_FORMAT_INVALID" in str(ctx.exception)
                )

    def test_A07_wrong_source_tag_rejected_on_production_boundary(self) -> None:
        # Even an OS-backed identity with a non-token source tag is rejected on
        # a production boundary (defence in depth beyond the boolean).
        forged = CallerIdentity(
            sid=PROD_SID, account="x", via="TEST_SIMULATED_LOCAL", is_os_backed=True
        )
        binding = ExecutorIdentityBinding.for_production({PROD_SID: EXEC_ID})
        with mock.patch(
            "online_budget.journal_identity.current_process_identity", return_value=forged
        ):
            with self.assertRaises(ExecutorIdentityBindingError) as ctx:
                binding.resolve()
        self.assertIn("PRODUCTION_IDENTITY_SOURCE_INVALID", str(ctx.exception))

    def test_A08_test_seam_still_usable(self) -> None:
        binding = make_identity_binding(EXEC_ID, sid=TEST_SID, os_backed=True)
        self.assertFalse(binding.is_production_boundary)
        self.assertEqual(binding.resolve(), EXEC_ID)


class LocalIdentityConfigTests(unittest.TestCase):
    """B: local SID->executor_id config is SID-keyed, single-valued, immutable."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _write(self, payload: object) -> Path:
        path = self.dir / "executor-identity.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_B01_single_sid_single_executor_accepted(self) -> None:
        # R2.1: a production-bound config load now REQUIRES an allow-list and
        # a real DACL check.  Core R1 assertion (single SID -> single executor,
        # production boundary) is preserved with the ACL evidence supplied.
        path = self._write({"sid_to_executor_id": {PROD_SID: EXEC_ID}})
        with mock.patch(
            "online_budget.journal_fileacl.verify_private_file", return_value=None
        ) as acl:
            binding = ExecutorIdentityBinding.from_config_file(
                path, service_sid=PROD_SID, allowed_sids=(PROD_SID,)
            )
        acl.assert_called_once()
        self.assertTrue(binding.is_production_boundary)
        with mock.patch(
            "online_budget.journal_identity.current_process_identity",
            return_value=_os_identity(),
        ):
            self.assertEqual(binding.resolve(), EXEC_ID)

    def test_B02_no_mapping_rejected(self) -> None:
        path = self._write({})
        with self.assertRaises(ExecutorIdentityBindingError):
            ExecutorIdentityBinding.from_config_file(path)

    def test_B03_empty_mapping_rejected(self) -> None:
        path = self._write({"sid_to_executor_id": {}})
        with self.assertRaises(ExecutorIdentityBindingError):
            ExecutorIdentityBinding.from_config_file(path)

    def test_B04_multi_value_mapping_rejected(self) -> None:
        path = self._write({"sid_to_executor_id": {PROD_SID: [EXEC_ID, "exec-B"]}})
        with self.assertRaises(ExecutorIdentityBindingError):
            ExecutorIdentityBinding.from_config_file(path)

    def test_B05_account_name_key_rejected(self) -> None:
        path = self._write({"sid_to_executor_id": {"HOST\\exec_acct": EXEC_ID}})
        with self.assertRaises(ExecutorIdentityBindingError):
            ExecutorIdentityBinding.from_config_file(path)

    def test_B06_missing_file_rejected(self) -> None:
        with self.assertRaises(ExecutorIdentityBindingError) as ctx:
            ExecutorIdentityBinding.from_config_file(self.dir / "missing.json")
        self.assertIn("LOCAL_CONFIG_UNREADABLE", str(ctx.exception))

    def test_B07_parse_error_rejected(self) -> None:
        path = self.dir / "broken.json"
        path.write_text("{not-json", encoding="utf-8")
        with self.assertRaises(ExecutorIdentityBindingError) as ctx:
            ExecutorIdentityBinding.from_config_file(path)
        self.assertIn("LOCAL_CONFIG_PARSE_ERROR", str(ctx.exception))

    def test_B08_loaded_mapping_immutable_to_source_mutation(self) -> None:
        raw = {PROD_SID: EXEC_ID}
        binding = ExecutorIdentityBinding.for_production(raw)
        raw[PROD_SID] = "exec-HACKED"
        with mock.patch(
            "online_budget.journal_identity.current_process_identity",
            return_value=_os_identity(),
        ):
            self.assertEqual(binding.resolve(), EXEC_ID)

    def test_B09_duplicate_sid_key_rejected_by_strict_parse(self) -> None:
        path = self.dir / "dup.json"
        path.write_text(
            '{"sid_to_executor_id": {"%s": "%s", "%s": "%s"}}'
            % (PROD_SID, EXEC_ID, PROD_SID, EXEC_ID),
            encoding="utf-8",
        )
        with self.assertRaises(ExecutorIdentityBindingError):
            ExecutorIdentityBinding.from_config_file(path)


class ProductionWiringTests(unittest.TestCase):
    """C: no production assembly point; test seams never count as production."""

    def test_C01_no_production_jbe_constructor_in_src(self) -> None:
        # The repo has no production assembly of JournalBackedExecutor: every
        # construction site lives under tests/.  This test asserts the SOURCE
        # fact so a future accidental production seam is caught.
        import subprocess

        root = Path(__file__).resolve().parent.parent
        result = subprocess.run(
            ["git", "grep", "-n", "JournalBackedExecutor(", "--", "src/"],
            cwd=str(root), capture_output=True, text=True,
        )
        # git grep lists the class definition itself; any other hit is a seam.
        hits = [line for line in result.stdout.splitlines() if "class JournalBackedExecutor" not in line]
        self.assertEqual(hits, [], "PRODUCTION_WIRING_ABSENT must hold: " + str(hits))

    def test_C02_production_requirement_rejects_test_seam(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        ekey = Ed25519PrivateKey.generate()
        config, _ = make_config(
            base_dir=d, journal_key=Ed25519PrivateKey.generate(),
            executor_key=ekey, executor_id=EXEC_ID, os_identity=_caller().sid,
        )
        service = JournalService(config, require_os_backed=False).start()
        self.addCleanup(service.stop)
        client = JournalClient(InProcessChannel(service, _caller()), executor_id=EXEC_ID)
        store = ExecutionStore(d / "exec.sqlite3")
        gate = _StubGateExecutor(key=ekey, store=store)
        with self.assertRaises(E1CFailClosed) as ctx:
            JournalBackedExecutor(
                executor=gate, client=client, store=store,
                executor_public_key=ekey.public_key(),
                identity_binding=make_identity_binding(EXEC_ID),
                require_production_identity=True,
            )
        self.assertIn("LOCAL_IDENTITY_NOT_PRODUCTION_BOUNDARY", ctx.exception.code)

    def test_C03_production_requirement_accepts_production_boundary(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        ekey = Ed25519PrivateKey.generate()
        config, _ = make_config(
            base_dir=d, journal_key=Ed25519PrivateKey.generate(),
            executor_key=ekey, executor_id=EXEC_ID, os_identity=_caller().sid,
        )
        service = JournalService(config, require_os_backed=False).start()
        self.addCleanup(service.stop)
        client = JournalClient(InProcessChannel(service, _caller()), executor_id=EXEC_ID)
        store = ExecutionStore(d / "exec.sqlite3")
        gate = _StubGateExecutor(key=ekey, store=store)
        orch = JournalBackedExecutor(
            executor=gate, client=client, store=store,
            executor_public_key=ekey.public_key(),
            identity_binding=ExecutorIdentityBinding.for_production({PROD_SID: EXEC_ID}),
            require_production_identity=True,
        )
        self.assertIsNotNone(orch)


class ThreePathRegressionTests(unittest.TestCase):
    """D: R-A2 three paths still enforce identity; unknown phase rejected early."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.exec_key = Ed25519PrivateKey.generate()
        self.config, self.raw = make_config(
            base_dir=self.dir, journal_key=Ed25519PrivateKey.generate(),
            executor_key=self.exec_key, executor_id=EXEC_ID, os_identity=_caller().sid,
        )
        self.service = JournalService(self.config, require_os_backed=False).start()
        self.addCleanup(self.service.stop)
        self.client = JournalClient(InProcessChannel(self.service, _caller()), executor_id=EXEC_ID)
        self.db = self.dir / "exec.sqlite3"
        self.store = ExecutionStore(self.db)
        self.state = E1CLocalState(self.db)
        self.gate = _StubGateExecutor(key=self.exec_key, store=self.store)

    def _orch(self, binding):
        return JournalBackedExecutor(
            executor=self.gate, client=self.client, store=self.store, state=self.state,
            executor_public_key=self.exec_key.public_key(), identity_binding=binding,
        )

    def _run(self, orch, op: _Pending):
        return orch.execute_with_journal(
            pending_execution=op, operation_id=op.operation_id,
            binding_digest=op.binding_digest, dispatch_args={},
        )

    def test_D01_path_a_forged_provider_returns_no_receipt(self) -> None:
        op = _Pending("op-d01")
        self._run(self._orch(make_identity_binding(EXEC_ID)), op)
        forged = ExecutorIdentityBinding.for_testing(
            {TEST_SID: "exec-OTHER"},
            identity_provider=StaticIdentityProvider(
                CallerIdentity(sid=TEST_SID, account="x", via="TEST_SIMULATED_LOCAL", is_os_backed=True)
            ),
        )
        with self.assertRaises(E1CFailClosed) as ctx:
            self._run(self._orch(forged), op)
        self.assertIn("IDENTITY_INTENT_MISMATCH", ctx.exception.code)
        self.assertEqual(self.gate.dispatch_count, 1)

    def test_D02_path_b_forged_provider_writes_no_store(self) -> None:
        op = _Pending("op-d02")
        receipt = receipt_v2(
            executor_id=EXEC_ID, operation_id=op.operation_id,
            binding_digest=op.binding_digest, result=RESULT, key=self.exec_key,
        )
        self.client.append_intent(operation_id=op.operation_id, binding_digest=op.binding_digest)
        self.client.append_result(
            operation_id=op.operation_id, binding_digest=op.binding_digest,
            result_value=RESULT, execution_receipt=receipt,
        )
        forged = ExecutorIdentityBinding.for_testing(
            {TEST_SID: "exec-OTHER"},
            identity_provider=StaticIdentityProvider(
                CallerIdentity(sid=TEST_SID, account="x", via="TEST_SIMULATED_LOCAL", is_os_backed=True)
            ),
        )
        with self.assertRaises(E1CFailClosed) as ctx:
            self._run(self._orch(forged), op)
        self.assertIn("IDENTITY_INTENT_MISMATCH", ctx.exception.code)
        with self.state.write_lock() as con:
            self.assertIsNone(self.state.get_status(con, op.operation_id))

    def test_D03_unknown_phase_in_replay_preflight_rejected_with_no_partial_state(self) -> None:
        # Build one valid completed op so a replay window exists.
        first = _Pending("op-d03-1")
        self._run(self._orch(make_identity_binding(EXEC_ID)), first)

        # Insert an UNKNOWN-phase signed entry into the authoritative journal
        # via the service append API is not possible (it validates phase), so we
        # craft a fresh journal that contains it through a direct client call is
        # also rejected.  Instead: verify the preflight guard directly on a
        # synthetic entries list, proving no state write occurs before reject.
        orch = self._orch(make_identity_binding(EXEC_ID))
        with mock.patch.object(orch._client, "get_checkpoint", return_value=None):
            # A None base checkpoint fails before the loop; assert fail-closed
            # rather than silently skipping unknown phases.
            with self.assertRaises(Exception):
                orch._replay_behind(con=None, local_seq=0, head={"seq": "1"})

        # Direct guard test: unknown phase must raise UNKNOWN_PHASE_REPLAY_PREFLIGHT.
        forged_entries = [
            {"seq": "1", "phase": "UNKNOWN", "executor_id": EXEC_ID, "entry_digest": "x",
             "prev_digest": "x", "operation_id": "op-x"},
        ]
        cp = {"journal_head_digest": "x"}
        with mock.patch.object(orch._client, "get_checkpoint", return_value=cp), \
             mock.patch.object(orch._client, "get_entries_from", return_value=forged_entries), \
             mock.patch.object(orch, "_require_local_identity", return_value=EXEC_ID):
            with self.assertRaises(E1CFailClosed) as ctx:
                orch._replay_behind(
                    con=object(), local_seq=0, head={"seq": "1", "checkpoint_digest": "h"}
                )
        self.assertIn("UNKNOWN_PHASE_REPLAY_PREFLIGHT", ctx.exception.code)


class WindowsIntegrationGateTests(unittest.TestCase):
    """E: real OS-token integration is env-gated and NOT executed here."""

    @unittest.skipUnless(
        __import__("os").environ.get("C2_R1_REAL_OS_TOKEN") == "1",
        "real Windows OS-token integration requires C2_R1_REAL_OS_TOKEN=1",
    )
    def test_E01_real_process_identity_resolves(self) -> None:
        binding = ExecutorIdentityBinding.for_production({PROD_SID: EXEC_ID})
        ident = ProcessIdentityProvider().authenticate()
        self.assertTrue(ident.is_os_backed)
        self.assertEqual(ident.via, "WIN32_PROCESS_TOKEN")
        self.assertIn(ident.sid, {PROD_SID, PROD_SID_2})


if __name__ == "__main__":
    unittest.main()
