# Export validation report — PC-1A manuscript draft

Task: `PAPER-PC1A-P3.10-R3`
Parent commit: `32429044a432afc53d47b4a625afd6ccb5fde1b0`
Manuscript source: `research/paper_pc1a/MANUSCRIPT_DRAFT_V0.md` (unchanged)

## Artifacts

| File | Size | SHA256 |
|---|---|---|
| `PC-1A_Manuscript_Draft.docx` | 772,584 bytes | `7285885ec0d5155df900dcb27a1e48305ca59a5a2079ffc008d54f60ecb60905` |
| `PC-1A_Manuscript_Draft.pdf` | 1,047,421 bytes | `89662d0d99855c9ab67a38cc656ddc96326815fed7e33a6620be570e0e230cc9` |

Both files are produced by `build_manuscript_export.py` from the frozen
manuscript and the R1-approved figure sources. No manuscript text is edited by
the exporter.

## DOCX checks (OOXML level)

- Page size `w:pgSz w:w="11906" w:h="16838"` (A4).
- `Normal` style: `w:ascii="Times New Roman" w:hAnsi="Times New Roman"`, 10.5 pt.
- Body runs using Times New Roman: 757.
- Table text runs using Segoe UI: 217.
- Symbol runs using Segoe UI Symbol: 133, with `ascii`, `hAnsi`, `eastAsia` and
  `cs` all set to the same family.
- Symbol counts in `word/document.xml`: ● 26, ○ 87, ◐ 20.
- Tables: 9. Inline images: 3. Paragraphs: 375.
- Footer `word/footer1.xml` contains a `PAGE` field, centred, 8 pt.

`DOCX_NATIVE_VISUAL_INSPECTION=NOT_PERFORMED` — no Microsoft Word or
LibreOffice is installed on this machine. Font mapping is verified at OOXML
level only; the PDF render must not be treated as evidence for DOCX layout.

## PDF checks

- Pages: 29; page size 21.0 × 29.7 cm (A4).
- Embedded fonts: TimesNewRomanPSMT, TimesNewRomanPS-BoldMT, DejaVuSans,
  Consolas. Helvetica is referenced only as a base-14 fallback and is not
  embedded.
- Symbol counts in extracted text: ● 26, ○ 87, ◐ 20 — identical to the DOCX.
- Every page has extractable text (no empty page).

All 29 pages were rendered to PNG and inspected for empty pages, clipped
figures and broken tables. Pages reviewed visually: 9 (Fig. 1), 12 (Fig. 2 and
Table 2), 23 (Fig. 3), 29 (References); page 3 (Table 1) was reviewed in the R2
round with the same pipeline.

## Fig. 3 assertions

- 200 direct and 200 delegated raw samples (`assert` in the exporter).
- Median 0.15860 / 5.28315 ms; nearest-rank p95 0.21760 / 5.98010 ms, asserted
  against `results/summary.json`.
- Horizontal axis fixed at 0.1 / 0.2 / 0.5 / 1 / 2 / 5 / 10.
- Raw CSV and summary JSON unchanged; no filtering, interpolation or synthesis.

## Content consistency

Abstract, Keywords, Sections 1–9, Figures 1–3, Tables 1–5 and the 13 reference
entries are present. The following boundaries are unchanged from the frozen
manuscript: no exactly-once external effect, `CONFIRMED_NOT_APPLIED` limited to
evidenced non-dispatch, PC-42 restricted to Web-side response-processing crash
recovery, PC-40-B post-dispatch evidence loss stays `UNKNOWN`, PI1 not
integrated, single-hop delegation, and `19 of 42` carrying the
`REAL_HTTP_REAL_CLI_VERIFIED` label.

## Reproduce

```
python -m py_compile research/paper_pc1a/export/build_manuscript_export.py
python research/paper_pc1a/export/build_manuscript_export.py
```

The exporter regenerates `figures/*.png` on every run; they are build
intermediates and are not committed.
