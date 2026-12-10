"""Build the mentor-review export of the PC-1A manuscript.

Reads research/paper_pc1a/MANUSCRIPT_DRAFT_V0.md and writes
PC-1A_Manuscript_Draft.docx and PC-1A_Manuscript_Draft.pdf next to this script.

Figures: Fig. 1 and Fig. 2 are converted from their SVG sources; Fig. 3 is
re-rendered as PNG from the frozen CSV so the bitmap stays crisp in both outputs.
No manuscript text is altered by this build.
"""

import csv
import math
import re
import statistics
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from svglib.svglib import svg2rlg
from reportlab.graphics import renderPM

from reportlab.lib import colors
from reportlab.lib.enums import TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    Image,
    KeepTogether,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)

ROOT = Path(__file__).resolve().parents[3]
MD = ROOT / "research/paper_pc1a/MANUSCRIPT_DRAFT_V0.md"
FIGDIR = ROOT / "research/paper_pc1a/figures"
OUTDIR = Path(__file__).resolve().parent
IMG = OUTDIR / "figures"
RAW = ROOT / "experiments/s1_4_runtime_benchmark/results/prepare_task_raw.csv"
SUMMARY = ROOT / "experiments/s1_4_runtime_benchmark/results/summary.json"

BODY_FONT = "Times New Roman"
MONO_FONT = "Consolas"
TABLE_FONT = "Segoe UI"
# Word resolves fonts by installed family name, so the symbol font must exist on
# the machine that opens the DOCX. DejaVuSans ships with matplotlib but is not an
# installed Windows family; Segoe UI Symbol is installed and covers U+25CB,
# U+25CF and U+25D0. The PDF path embeds DejaVuSans directly instead.
DOCX_SYMBOL_FONT = "Segoe UI Symbol"
SYMBOLS = {"●", "○", "◐", "◑"}

INLINE = re.compile(r"(\*\*.+?\*\*|`[^`]+`|\*[^*]+\*)")


def inline_runs(text):
    runs = []
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            runs.append((part[2:-2], {"bold": True}))
        elif part.startswith("`") and part.endswith("`"):
            runs.append((part[1:-1], {"mono": True}))
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            runs.append((part[1:-1], {"italic": True}))
        else:
            runs.append((part, {}))
    return runs


def split_symbol_runs(text):
    pieces, buffer, last = [], "", None
    for char in text:
        is_symbol = char in SYMBOLS
        if last is None or is_symbol == last:
            buffer += char
        else:
            pieces.append((buffer, last))
            buffer = char
        last = is_symbol
    if buffer:
        pieces.append((buffer, last))
    return pieces


def apply_symbol_font(run, name=DOCX_SYMBOL_FONT):
    run.font.name = name
    r_fonts = run._element.get_or_add_rPr().get_or_add_rFonts()
    for attr in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
        r_fonts.set(qn(attr), name)


def add_docx_runs(paragraph, text, size=None, base_font=BODY_FONT, force_bold=False):
    for chunk, fmt in inline_runs(text):
        for piece, is_symbol in split_symbol_runs(chunk):
            run = paragraph.add_run(piece)
            if size is not None:
                run.font.size = size
            if is_symbol:
                apply_symbol_font(run)
            elif fmt.get("mono"):
                run.font.name = MONO_FONT
                run.font.size = Pt(9)
            else:
                run.font.name = base_font
            run.bold = force_bold or fmt.get("bold", False)
            run.italic = fmt.get("italic", False)


def parse_blocks(text):
    lines = text.splitlines()
    blocks = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            i += 1
            body = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                body.append(lines[i])
                i += 1
            i += 1
            if lang == "text" and any("Baseline:" in b for b in body):
                continue  # editorial metadata block
            blocks.append({"type": "code", "text": "\n".join(body)})
            continue

        if not stripped:
            i += 1
            continue

        if stripped == "---":
            i += 1
            continue

        if stripped.startswith("# "):
            blocks.append({"type": "h1", "text": stripped[2:].strip()})
            i += 1
            continue
        if stripped.startswith("## "):
            blocks.append({"type": "h2", "text": stripped[3:].strip()})
            i += 1
            continue
        if stripped.startswith("### "):
            blocks.append({"type": "h3", "text": stripped[4:].strip()})
            i += 1
            continue

        image = re.match(r"!\[[^\]]*\]\(([^)]+)\)", stripped)
        if image:
            blocks.append({"type": "image", "path": image.group(1)})
            i += 1
            continue

        if stripped.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                row = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{2,}:?", c) for c in row):
                    rows.append(row)
                i += 1
            blocks.append({"type": "table", "rows": rows})
            continue

        if stripped.startswith("- "):
            blocks.append({"type": "bullet", "text": stripped[2:].strip()})
            i += 1
            continue

        numbered = re.match(r"(\d+)\.\s+(.*)", stripped)
        if numbered:
            blocks.append({"type": "num", "text": numbered.group(2), "n": numbered.group(1)})
            i += 1
            continue

        if stripped.startswith("> "):
            quote = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip().lstrip(">").strip())
                i += 1
            blocks.append({"type": "quote", "text": " ".join(quote)})
            continue

        para = [stripped]
        i += 1
        while i < len(lines):
            nxt = lines[i].strip()
            if (
                not nxt
                or nxt.startswith(("#", "|", "```", "![", "- ", "> ", "---"))
                or re.match(r"\d+\.\s", nxt)
            ):
                break
            para.append(nxt)
            i += 1
        blocks.append({"type": "para", "text": " ".join(para)})
    return blocks


def convert_svg_to_png(name, scale=2.2):
    target = IMG / (name + ".png")
    drawing = svg2rlg(str(FIGDIR / (name + ".svg")))
    drawing.scale(scale, scale)
    drawing.width *= scale
    drawing.height *= scale
    renderPM.drawToFile(drawing, str(target), fmt="PNG", bg=0xFFFFFF)
    return target


def render_fig3_png():
    groups = {"direct": [], "delegated": []}
    with RAW.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            groups[row["group"].strip().lower()].append(float(row["elapsed_ns"]) / 1e6)
    import json

    summary = json.loads(SUMMARY.read_text(encoding="utf-8"))
    assert len(groups["direct"]) == 200, "direct must keep 200 raw samples"
    assert len(groups["delegated"]) == 200, "delegated must keep 200 raw samples"
    frozen = {"direct": (0.15860, 0.21760), "delegated": (5.28315, 5.98010)}
    for name in ("direct", "delegated"):
        record = summary["prepare_task_" + name]
        assert abs(record["median_ms"] - frozen[name][0]) <= 5e-5, "frozen median drift"
        assert abs(record["p95_ms"] - frozen[name][1]) <= 5e-5, "frozen p95 drift"
        ordered = sorted(groups[name])
        nearest_rank = ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]
        assert abs(nearest_rank - record["p95_ms"]) <= 1e-4, "p95 is not nearest-rank"
    fig, ax = plt.subplots(figsize=(8.0, 5.0), dpi=300)
    palette = {"direct": "#1f4e79", "delegated": "#c55a11"}
    for name in ("direct", "delegated"):
        values = sorted(groups[name])
        ys = [(k + 1) / len(values) for k in range(len(values))]
        ax.step(values, ys, where="post", color=palette[name], linewidth=1.8,
                label="%s prepare_task (n=%d)" % (name.capitalize(), len(values)))
        ax.plot(values, ys, linestyle="none", marker=".", markersize=1.6,
                color=palette[name], alpha=0.55)
        key = "prepare_task_" + name
        median = summary[key]["median_ms"]
        p95 = summary[key]["p95_ms"]
        ax.axvline(median, color=palette[name], linestyle="--", linewidth=0.9, alpha=0.8)
        ax.axvline(p95, color=palette[name], linestyle=":", linewidth=0.9, alpha=0.8)
        if name == "delegated":
            label_xy, align = (median * 0.97, 0.80), "right"
        else:
            label_xy, align = (median * 1.35, 0.34), "left"
        ax.annotate("median %.4f ms\np95 %.4f ms (nearest-rank)" % (median, p95),
                    xy=(median, 0.5), xytext=label_xy, ha=align,
                    fontsize=8, color=palette[name])
    ax.set_xscale("log")
    ax.set_xticks([0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0])
    ax.set_xticklabels(["0.1", "0.2", "0.5", "1", "2", "5", "10"])
    ax.xaxis.set_minor_formatter(matplotlib.ticker.NullFormatter())
    ax.set_xlabel("prepare_task latency per sample (ms, log scale)")
    ax.set_ylabel("empirical CDF over raw samples")
    ax.set_title("Direct vs delegated prepare_task, 400 raw samples (200 per group)")
    ax.set_ylim(0.0, 1.02)
    ax.grid(True, which="both", linewidth=0.4, alpha=0.35)
    ax.legend(loc="lower right", fontsize=8.5, frameon=True)
    fig.tight_layout()
    target = IMG / "fig3_prepare_task_latency.png"
    fig.savefig(target, dpi=300)
    plt.close(fig)
    return target


def prepare_images():
    IMG.mkdir(parents=True, exist_ok=True)
    mapping = {
        "figures/fig1_system_trust_boundaries.svg": convert_svg_to_png(
            "fig1_system_trust_boundaries"),
        "figures/fig2_admission_effect_states.svg": convert_svg_to_png(
            "fig2_admission_effect_states"),
        "figures/fig3_prepare_task_latency.svg": render_fig3_png(),
    }
    return mapping


def build_docx(blocks, images):
    doc = Document()
    section = doc.sections[0]
    section.page_height, section.page_width = Cm(29.7), Cm(21.0)
    for attr in ("top_margin", "bottom_margin"):
        setattr(section, attr, Cm(2.4))
    section.left_margin = section.right_margin = Cm(2.5)

    normal = doc.styles["Normal"]
    normal.font.name = BODY_FONT
    normal.font.size = Pt(10.5)

    footer_para = section.footer.paragraphs[0]
    footer_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    label = footer_para.add_run("PC-1A manuscript draft — page ")
    label.font.size = Pt(8)
    label.font.name = TABLE_FONT
    field = OxmlElement("w:fldSimple")
    field.set(qn("w:instr"), "PAGE")
    field_run = OxmlElement("w:r")
    field_text = OxmlElement("w:t")
    field_text.text = "1"
    field_run.append(field_text)
    field.append(field_run)
    footer_para._p.append(field)

    for block in blocks:
        kind = block["type"]
        if kind == "h1":
            p = doc.add_paragraph()
            run = p.add_run(block["text"])
            run.bold = True
            run.font.size = Pt(18)
            run.font.name = BODY_FONT
        elif kind == "h2":
            p = doc.add_paragraph()
            run = p.add_run(block["text"])
            run.bold = True
            run.font.size = Pt(13.5)
            run.font.name = BODY_FONT
        elif kind == "h3":
            p = doc.add_paragraph()
            run = p.add_run(block["text"])
            run.bold = True
            run.font.size = Pt(11.5)
            run.font.name = BODY_FONT
        elif kind in ("para", "quote"):
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            add_docx_runs(p, block["text"])
        elif kind in ("bullet", "num"):
            style = "List Bullet" if kind == "bullet" else "List Number"
            p = doc.add_paragraph(style=style)
            add_docx_runs(p, block["text"])
        elif kind == "code":
            p = doc.add_paragraph()
            run = p.add_run(block["text"])
            run.font.name = MONO_FONT
            run.font.size = Pt(8)
        elif kind == "image":
            path = images.get(block["path"])
            if path:
                doc.add_picture(str(path), width=Cm(15.5))
                doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
        elif kind == "table":
            rows = block["rows"]
            if not rows:
                continue
            width = max(len(r) for r in rows)
            table = doc.add_table(rows=0, cols=width)
            table.style = "Table Grid"
            for r_index, row in enumerate(rows):
                cells = table.add_row().cells
                for c_index in range(width):
                    text = row[c_index] if c_index < len(row) else ""
                    cell = cells[c_index]
                    cell.text = ""
                    para = cell.paragraphs[0]
                    add_docx_runs(para, text, size=Pt(7.5), base_font=TABLE_FONT,
                                  force_bold=r_index == 0)
            doc.add_paragraph()

    target = OUTDIR / "PC-1A_Manuscript_Draft.docx"
    doc.save(str(target))
    return target


def register_fonts():
    candidates = {
        "Body": [Path("C:/Windows/Fonts/times.ttf")],
        "BodyBold": [Path("C:/Windows/Fonts/timesbd.ttf")],
        "BodyItalic": [Path("C:/Windows/Fonts/timesi.ttf")],
        "Mono": [Path("C:/Windows/Fonts/consola.ttf")],
    }
    mpl_fonts = Path(matplotlib.__file__).parent / "mpl-data/fonts/ttf"
    symbol_path = mpl_fonts / "DejaVuSans.ttf"
    for name, paths in candidates.items():
        for path in paths:
            if path.exists():
                pdfmetrics.registerFont(TTFont(name, str(path)))
                break
    if symbol_path.exists():
        pdfmetrics.registerFont(TTFont("Sym", str(symbol_path)))
    registered = pdfmetrics.getRegisteredFontNames()
    return {
        "body": "Body" if "Body" in registered else "Times-Roman",
        "bold": "BodyBold" if "BodyBold" in registered else "Times-Bold",
        "mono": "Mono" if "Mono" in registered else "Courier",
        "sym": "Sym" if "Sym" in registered else "Helvetica",
    }


def rich(text, fonts, base="body"):
    out = []
    for chunk, fmt in inline_runs(text):
        escaped = (
            chunk.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        )
        for sym in SYMBOLS:
            escaped = escaped.replace(sym, '<font face="%s">%s</font>' % (fonts["sym"], sym))
        if fmt.get("bold"):
            escaped = "<b>%s</b>" % escaped
        if fmt.get("italic"):
            escaped = "<i>%s</i>" % escaped
        if fmt.get("mono"):
            escaped = '<font face="%s" size="8">%s</font>' % (fonts["mono"], escaped)
        out.append(escaped)
    return "".join(out)


def build_pdf(blocks, images):
    fonts = register_fonts()
    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontName=fonts["body"],
                          fontSize=10, leading=14, alignment=TA_JUSTIFY, spaceAfter=6)
    h1 = ParagraphStyle("h1", parent=body, fontName=fonts["bold"], fontSize=17,
                        leading=21, spaceBefore=6, spaceAfter=10, alignment=0)
    h2 = ParagraphStyle("h2", parent=body, fontName=fonts["bold"], fontSize=13,
                        leading=17, spaceBefore=12, spaceAfter=6, alignment=0)
    h3 = ParagraphStyle("h3", parent=body, fontName=fonts["bold"], fontSize=11,
                        leading=15, spaceBefore=9, spaceAfter=4, alignment=0)
    quote = ParagraphStyle("quote", parent=body, leftIndent=12, rightIndent=12,
                           textColor=colors.HexColor("#333333"))
    code = ParagraphStyle("code", parent=body, fontName=fonts["mono"], fontSize=7.5,
                          leading=9.5, leftIndent=10, spaceBefore=2, spaceAfter=8)
    bullet = ParagraphStyle("bullet", parent=body, leftIndent=16, bulletIndent=6)
    cell = ParagraphStyle("cell", parent=body, fontName=fonts["sym"], fontSize=7,
                          leading=8.5, alignment=0, spaceAfter=0)

    story = []
    for block in blocks:
        kind = block["type"]
        if kind == "h1":
            story.append(Paragraph(block["text"], h1))
        elif kind == "h2":
            story.append(Paragraph(block["text"], h2))
        elif kind == "h3":
            story.append(Paragraph(block["text"], h3))
        elif kind == "para":
            story.append(Paragraph(rich(block["text"], fonts), body))
        elif kind == "quote":
            story.append(Paragraph(rich(block["text"], fonts), quote))
        elif kind in ("bullet", "num"):
            prefix = "•" if kind == "bullet" else block["n"] + "."
            story.append(Paragraph(prefix + " " + rich(block["text"], fonts), bullet))
        elif kind == "code":
            safe = block["text"].replace("&", "&amp;").replace("<", "&lt;")
            story.append(Preformatted(safe, code))
        elif kind == "image":
            path = images.get(block["path"])
            if path:
                from PIL import Image as PILImage

                with PILImage.open(path) as img:
                    w, h = img.size
                max_w = 16.0 * cm
                max_h = 17.0 * cm
                scale = min(max_w / w, max_h / h)
                story.append(KeepTogether([Image(str(path), width=w * scale, height=h * scale)]))
        elif kind == "table":
            rows = block["rows"]
            if not rows:
                continue
            width = max(len(r) for r in rows)
            data = []
            for r_index, row in enumerate(rows):
                padded = list(row) + [""] * (width - len(row))
                data.append([Paragraph(rich(t, fonts), cell) for t in padded])
            avail = A4[0] - 5.0 * cm
            longest_token = []
            weights = []
            for c_index in range(width):
                cells = [re.sub(r"[`*]", "", r[c_index]) for r in rows if c_index < len(r)]
                tokens = [tok for cell in cells for tok in cell.split()]
                token_len = max((len(tok) for tok in tokens), default=4)
                longest_token.append(token_len)
                weights.append(max(max(len(c) for c in cells) if cells else 4, 5))
            min_widths = [(t * 0.145 + 0.30) * cm for t in longest_token]
            spare = avail - sum(min_widths)
            total = sum(weights)
            if spare > 0:
                col_widths = [m + spare * w / total for m, w in zip(min_widths, weights)]
            else:
                col_widths = [avail * w / total for w in weights]
            table = Table(data, colWidths=col_widths, repeatRows=1)
            table.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#999999")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#efefef")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]))
            story.append(table)
            story.append(Spacer(1, 8))

    target = OUTDIR / "PC-1A_Manuscript_Draft.pdf"

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont(fonts["sym"], 8)
        canvas.setFillColor(colors.HexColor("#666666"))
        canvas.drawString(2.5 * cm, 1.4 * cm, "PC-1A manuscript draft")
        canvas.drawRightString(A4[0] - 2.5 * cm, 1.4 * cm, "page %d" % doc.page)
        canvas.restoreState()

    doc = BaseDocTemplate(str(target), pagesize=A4, leftMargin=2.5 * cm,
                          rightMargin=2.5 * cm, topMargin=2.4 * cm, bottomMargin=2.2 * cm,
                          title="PC-1A Manuscript Draft", author="PC-1A")
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="normal")
    doc.addPageTemplates([PageTemplate(id="main", frames=[frame], onPage=footer)])
    doc.build(story)
    return target


def apply_title(blocks):
    """Use the working title as the document title instead of the file name."""
    if not blocks or blocks[0]["type"] != "h1" or not blocks[0]["text"].startswith("MANUSCRIPT_DRAFT"):
        return blocks
    for index, block in enumerate(blocks):
        if block["type"] == "para" and block["text"].startswith("Working title:"):
            raw = block["text"][len("Working title:"):].strip()
            if raw.startswith("*") and raw.endswith("*"):
                raw = raw[1:-1]
            blocks[0]["text"] = raw
            del blocks[index]
            break
    return blocks


def main():
    text = MD.read_text(encoding="utf-8")
    blocks = apply_title(parse_blocks(text))
    images = prepare_images()
    docx_path = build_docx(blocks, images)
    pdf_path = build_pdf(blocks, images)
    print("blocks", len(blocks))
    print("docx", docx_path.name, docx_path.stat().st_size)
    print("pdf ", pdf_path.name, pdf_path.stat().st_size)


if __name__ == "__main__":
    main()
