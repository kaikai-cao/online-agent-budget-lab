# Online Agent Budget Lab

Research prototype on **authorization and execution boundaries for delegated
tool-using agents**. The current work is PC-1A: a runtime delegation layer built
around an existing zero-knowledge authorization relation, with explicit failure
semantics for budget consumption and tool dispatch.

This repository is a research artifact, not a production system. Each claim below
is tied to a manuscript section, an experiment directory or a test file.

## Research overview

Agents increasingly act on behalf of a parent principal: they receive a
delegation, carry a credential, consume a budget and call external tools. A
zero-knowledge authorization relation can prove that a request satisfies a
circuit-defined predicate, but it does not by itself establish:

- that a *parent* actually issued the delegation carried by a child;
- that the delegation is still valid, unrevoked and current *now*;
- what the system knows when budget consumption or tool dispatch fails partway.

PC-1A studies how far these questions can be answered by a runtime layer that
leaves the proof relation untouched.

## PC-1A (current work)

**Research question.** How can an agent runtime enforce an authentic, currently
valid Parent-to-Child delegation around an *unchanged* zero-knowledge
authorization relation, while keeping trust boundaries explicit and maintaining
auditable, at-most-once semantics when budget consumption or tool dispatch fails
partway?

**Reused unchanged.** The `R_auth` relation, its Groth16 setup and verification
key, the manifest, Grant v2 and the 17-public-input layout are reused as they
are. PC-1A does not introduce a new SNARK, circuit or trusted setup.

**Added at runtime.** A `ParentDelegation` envelope signed over a canonical
encoding, a parent key registry with revision, validity and revocation state, an
ordered signature-first admission preflight, host-side public-input equalities
(PI2, PI7, PI16), and an authorization state machine that records budget and
dispatch evidence separately.

**What is evaluated.** Task-preparation latency (direct vs delegated), a 42-case
attack/evidence matrix, and fault-injection scenarios for local admission
rejection, lost post-dispatch confirmation and response-processing crash
recovery. Headline numbers: `prepare_task` median 0.1586 ms direct versus
5.28315 ms delegated (p95 0.2176 / 5.9801 ms, nearest-rank) on one host and one
build; the 42 cases are graded 19 / 7 / 6 / 2 / 6 / 2 across six evidence levels.

## Paper

| Item | Path |
|---|---|
| Manuscript draft (Sections 1–9) | [`research/paper_pc1a/MANUSCRIPT_DRAFT_V0.md`](research/paper_pc1a/MANUSCRIPT_DRAFT_V0.md) |
| Read-only PDF | [`research/paper_pc1a/export/PC-1A_Manuscript_Draft.pdf`](research/paper_pc1a/export/PC-1A_Manuscript_Draft.pdf) |
| Editable DOCX | [`research/paper_pc1a/export/PC-1A_Manuscript_Draft.docx`](research/paper_pc1a/export/PC-1A_Manuscript_Draft.docx) |
| Export validation record | [`research/paper_pc1a/export/export_validation_report.md`](research/paper_pc1a/export/export_validation_report.md) |
| Export build script | [`research/paper_pc1a/export/build_manuscript_export.py`](research/paper_pc1a/export/build_manuscript_export.py) |
| Frozen outline | [`research/paper_pc1a/PAPER_OUTLINE_V1.md`](research/paper_pc1a/PAPER_OUTLINE_V1.md) |
| Claim–evidence map | [`research/paper_pc1a/CONTRIBUTION_EVIDENCE_MAP_V1.md`](research/paper_pc1a/CONTRIBUTION_EVIDENCE_MAP_V1.md) |
| Related-work matrix | [`research/paper_pc1a/RELATED_WORK_MATRIX_V1.md`](research/paper_pc1a/RELATED_WORK_MATRIX_V1.md) |
| Contribution positioning | [`research/paper_pc1a/CONTRIBUTION_POSITIONING_V1.md`](research/paper_pc1a/CONTRIBUTION_POSITIONING_V1.md) |
| Evidence baseline | [`research/paper_pc1a/PAPER_EVIDENCE_BASELINE.md`](research/paper_pc1a/PAPER_EVIDENCE_BASELINE.md) |

## Evidence

| Evidence | Location |
|---|---|
| Runtime latency benchmark (raw 400 samples, summary, report) | [`experiments/s1_4_runtime_benchmark/`](experiments/s1_4_runtime_benchmark/) |
| 42-case security coverage matrix | [`experiments/s1_5_pc1a_t5_security_coverage/`](experiments/s1_5_pc1a_t5_security_coverage/) |
| Failure and effect-evidence coverage (PC-42, PC-40-B) | [`experiments/s1_5_pc1a_t5_effect_failure_coverage/`](experiments/s1_5_pc1a_t5_effect_failure_coverage/) |
| Failure classification (PC-40-A) | [`experiments/s1_5_pc1a_pc40a_failure_classification/`](experiments/s1_5_pc1a_pc40a_failure_classification/) |
| Figure sources (Fig. 1–3) | [`research/paper_pc1a/figures/`](research/paper_pc1a/figures/) |
| Fig. 3 plotting script | [`research/paper_pc1a/figures/fig3_prepare_task_latency.py`](research/paper_pc1a/figures/fig3_prepare_task_latency.py) |

Primary implementation files: [`src/online_budget/parent_delegation.py`](src/online_budget/parent_delegation.py),
[`src/online_budget/parent_registry.py`](src/online_budget/parent_registry.py),
[`src/online_budget/parent_delegation_runtime.py`](src/online_budget/parent_delegation_runtime.py),
[`src/online_budget/agent_runtime.py`](src/online_budget/agent_runtime.py),
[`src/online_budget/root_authorization_anchor.py`](src/online_budget/root_authorization_anchor.py),
[`src/online_budget/executor.py`](src/online_budget/executor.py),
[`src/online_budget/execution_store.py`](src/online_budget/execution_store.py),
and the web state machine in [`web/server.py`](web/server.py) and [`web/store.py`](web/store.py).
Tests of record: [`tests/test_parent_delegation.py`](tests/test_parent_delegation.py),
[`tests/test_parent_registry.py`](tests/test_parent_registry.py),
[`tests/test_runtime_parent_delegation_gate.py`](tests/test_runtime_parent_delegation_gate.py),
[`tests/test_root_authorization_anchor.py`](tests/test_root_authorization_anchor.py),
[`tests/test_web_authorization_state_machine.py`](tests/test_web_authorization_state_machine.py).

## Limitations and non-claims

These are current boundaries, not planned features described as done:

- **Single-hop only.** Direct Parent → Child delegation. No multi-hop chains and
  no cumulative multi-hop budget accounting.
- **PI1 is not wired.** The root authorization anchor module exists as a
  standalone component; it is not integrated into the runtime proof gate.
- **P-1 open.** The equivalence between the PI2 opening and the envelope scope is
  not proven; PI2, PI7 and PI16 are host-side equality checks, not circuit
  constraints.
- **P-2B open.** The first production anchor generation/signing/deployment
  ceremony has not been executed.
- **P-3 open.** The mapping from web operation/target labels to circuit IDs is not
  frozen.
- **No sink-side guarantees.** There is no sink oracle, no sink-side
  idempotency or deduplication, and no reconciliation loop. The system does not
  claim exactly-once external effects; `UNKNOWN` is terminal for automatic retry
  but does not mean the external effect did not happen.
- **Measurement scope.** `prepare_task` latency excludes proof verification,
  coordinator network time and dispatch latency. Results come from one machine
  and one build; there is no cross-machine replication.
- **Not a new proof system.** No new SNARK, circuit or trusted setup is claimed.

## Repository structure

```
research/paper_pc1a/    manuscript, frozen outline/evidence documents, figures, export
experiments/            benchmark and fault-injection evidence; earlier phase folders retained for provenance
src/online_budget/      runtime authorization, delegation, registry, executor, receipts
web/                    web gateway, runtime execution service, proof CLI bridge, SQLite state
tests/                  unit and end-to-end tests (75 files)
docs/                   protocol and design notes from earlier phases
```

Earlier folders in `experiments/` and the D9 coordinator material in `docs/`
belong to prior project phases (D9–D11, P2.x, I1.x). They are kept for
provenance and are not part of the PC-1A claim set.

## Status

- Manuscript draft V0 (Sections 1–9, abstract, keywords, references) complete;
  stage-by-stage internal review completed through the final export.
- DOCX native visual inspection is still pending (no Word/LibreOffice on the
  build machine); the PDF has been rendered and checked page by page.
- Mentor review and journal formatting remain to be done.
