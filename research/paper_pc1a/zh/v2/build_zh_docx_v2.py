import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

BASE = Path(r"D:\Research\online-agent-budget-lab-fresh\research\paper_pc1a")
SRC = BASE / "zh" / "v2" / "src"
FIGS = BASE / "figures"
OUT = BASE / "zh" / "PC-1A_Chinese_Manuscript_v2.0.docx"
PNG_DIR = BASE / "zh" / "v2" / "figures_png"
PNG_DIR.mkdir(parents=True, exist_ok=True)

BODY_FONT = "宋体"
HEAD_FONT = "黑体"
LATIN = "Times New Roman"


def set_run_font(run, name, size=None, bold=None, latin=None):
    latin = latin or LATIN
    run.font.name = latin
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    rfonts.set(qn("w:ascii"), latin)
    rfonts.set(qn("w:hAnsi"), latin)
    rfonts.set(qn("w:eastAsia"), name)
    rfonts.set(qn("w:cs"), latin)
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.font.bold = bold


def add_page_number(paragraph):
    run = paragraph.add_run()
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = "PAGE"
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin)
    run._r.append(instr)
    run._r.append(fld_end)
    set_run_font(run, BODY_FONT, 9)


SVG_FILES = {
    "fig1": "fig1_system_trust_boundaries",
    "fig2": "fig2_admission_effect_states",
    "fig3": "fig3_prepare_task_latency",
}


def render_svg(name):
    target = PNG_DIR / f"{name}.png"
    if target.exists():
        return target
    from reportlab.graphics import renderPM
    from svglib.svglib import svg2rlg

    drawing = svg2rlg(str(FIGS / f"{SVG_FILES.get(name, name)}.svg"))
    scale = 2.0
    drawing.scale(scale, scale)
    drawing.width *= scale
    drawing.height *= scale
    renderPM.drawToFile(drawing, str(target), fmt="PNG", dpi=144 * scale / 2)
    return target


def parse_table(lines, i):
    header = [c.strip() for c in lines[i].strip().strip("|").split("|")]
    rows = []
    j = i + 2
    while j < len(lines) and lines[j].strip().startswith("|"):
        rows.append([c.strip() for c in lines[j].strip().strip("|").split("|")])
        j += 1
    return header, rows, j


TABLE_WIDTHS = {
    11: [2.5, 2.3, 1.15, 1.0, 0.85, 1.35, 1.35, 1.25, 1.25, 1.25, 1.2],
    4: [2.5, 3.9, 5.3, 4.1],
}
TABLE_WIDTHS_BY_CAPTION = {
    "表 A1": [1.4, 5.1, 6.0, 2.8],
    "表 7": [6.0, 2.0, 7.6],
    "表 9": [4.2, 3.0, 8.4],
    "表 4": [4.2, 3.8, 5.2, 2.6],
}


def format_table(table, ncols, caption=None):
    key = None
    if caption:
        for k in TABLE_WIDTHS_BY_CAPTION:
            if caption.startswith(k):
                key = k
                break
    tblPr = table._tbl.tblPr
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tblPr.append(layout)
    mar = OxmlElement("w:tblCellMar")
    for side in ("left", "right"):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:w"), "40" if key == "表 A1" else "80")
        el.set(qn("w:type"), "dxa")
        mar.append(el)
    tblPr.append(mar)
    for row in table.rows:
        trPr = row._tr.get_or_add_trPr()
        cant = OxmlElement("w:cantSplit")
        trPr.append(cant)
    hdr = table.rows[0]._tr.get_or_add_trPr()
    th = OxmlElement("w:tblHeader")
    hdr.append(th)
    widths = TABLE_WIDTHS_BY_CAPTION.get(key) if key else None
    if widths is None:
        widths = TABLE_WIDTHS.get(ncols)
    if widths:
        for idx, w in enumerate(widths):
            table.columns[idx].width = Cm(w)
        for row in table.rows:
            for idx, cell in enumerate(row.cells):
                cell.width = Cm(widths[idx])
    for row in table.rows:
        for cell in row.cells:
            for p in cell.paragraphs:
                p.paragraph_format.line_spacing = 1.0
                p.paragraph_format.space_before = Pt(0)
                p.paragraph_format.space_after = Pt(0)
                if key == "表 A1":
                    for run in p.runs:
                        run.font.size = Pt(8)


doc = Document()
section = doc.sections[0]
section.page_width = Cm(21.0)
section.page_height = Cm(29.7)
section.left_margin = Cm(2.6)
section.right_margin = Cm(2.6)
section.top_margin = Cm(2.54)
section.bottom_margin = Cm(2.54)

normal = doc.styles["Normal"]
normal.font.name = LATIN
normal.font.size = Pt(10.5)
normal.element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
normal.paragraph_format.line_spacing = 1.5
normal.paragraph_format.space_after = Pt(0)

footer_p = section.footer.paragraphs[0]
footer_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
add_page_number(footer_p)

files = sorted(SRC.glob("*.md"))
title_done = False
chapter_index = 0
first_chapter_break = False
pending_break = False
in_refs = False

for path in files:
    lines = path.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        line = raw.strip()
        if not line:
            i += 1
            continue
        if line.startswith("# ") and not title_done:
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(12)
            p.paragraph_format.space_after = Pt(12)
            set_run_font(p.add_run(line[2:].strip()), HEAD_FONT, 20, True)
            title_done = True
            i += 1
            continue
        if line == "[[PB]]":
            pending_break = True
            i += 1
            continue
        if line.startswith("[[CAP:") and line.endswith("]]"):
            text = line[6:-2].strip()
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(4)
            if text.startswith("表") or text.startswith("图"):
                set_run_font(p.add_run(text), BODY_FONT, 9)
            else:
                set_run_font(p.add_run(text), BODY_FONT, 10.5)
            i += 1
            continue
        if line.startswith("[[FIG:"):
            body = line[6:-2]
            name, caption = body.split("|", 1)
            png = render_svg(name.strip())
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(10)
            p.paragraph_format.keep_with_next = True
            p.add_run().add_picture(str(png), width=Cm(15.2))
            cap = doc.add_paragraph()
            cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
            cap.paragraph_format.space_after = Pt(10)
            set_run_font(cap.add_run(caption.strip()), BODY_FONT, 9, True)
            i += 1
            continue
        if line.startswith("## "):
            text = line[3:].strip()
            pb = False
            if text.startswith("参考文献"):
                pb = True
                in_refs = True
            elif text.startswith("附录"):
                pb = True
            elif text.startswith("第"):
                chapter_index += 1
                pb = True
            p = doc.add_paragraph()
            if pb:
                p.paragraph_format.page_break_before = True
            p.paragraph_format.space_before = Pt(6)
            p.paragraph_format.space_after = Pt(12)
            p.paragraph_format.keep_with_next = True
            set_run_font(p.add_run(text), HEAD_FONT, 16, True)
            i += 1
            continue
        if line.startswith("### "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(12)
            p.paragraph_format.space_after = Pt(6)
            p.paragraph_format.keep_with_next = True
            set_run_font(p.add_run(line[4:].strip()), HEAD_FONT, 13, True)
            i += 1
            continue
        if line.startswith("|"):
            header, rows, j = parse_table(lines, i)
            caption = None
            k = j
            while k < len(lines) and not lines[k].strip():
                k += 1
            if k < len(lines) and lines[k].strip().startswith("[[CAP:表"):
                caption = lines[k].strip()[6:-2].strip()
                j = k + 1
            if caption:
                p = doc.add_paragraph()
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p.paragraph_format.space_before = Pt(8)
                p.paragraph_format.space_after = Pt(3)
                p.paragraph_format.keep_with_next = True
                if pending_break:
                    p.paragraph_format.page_break_before = True
                    pending_break = False
                set_run_font(p.add_run(caption), BODY_FONT, 9, True)
            table = doc.add_table(rows=1, cols=len(header))
            table.style = "Table Grid"
            table.alignment = WD_TABLE_ALIGNMENT.CENTER
            for idx, cell_text in enumerate(header):
                cell = table.rows[0].cells[idx]
                cell.text = ""
                run = cell.paragraphs[0].add_run(cell_text)
                set_run_font(run, BODY_FONT, 8.5, True)
                cell.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
            for row in rows:
                cells = table.add_row().cells
                for idx, cell_text in enumerate(row[: len(header)]):
                    cells[idx].text = ""
                    run = cells[idx].paragraphs[0].add_run(cell_text)
                    set_run_font(run, BODY_FONT, 8.5)
                    if idx and len(cell_text) <= 3:
                        cells[idx].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
            format_table(table, len(header), caption)
            doc.add_paragraph()
            i = j
            continue
        if line.startswith("- "):
            p = doc.add_paragraph(style="List Bullet")
            p.paragraph_format.line_spacing = 1.5
            text = line[2:].strip()
            parts = re.split(r"(\*\*.+?\*\*|`[^`]+`)", text)
            for part in parts:
                if not part:
                    continue
                if part.startswith("**") and part.endswith("**"):
                    set_run_font(p.add_run(part[2:-2]), BODY_FONT, 10.5, True)
                elif part.startswith("`") and part.endswith("`"):
                    set_run_font(p.add_run(part[1:-1]), "Consolas", 9.5)
                else:
                    set_run_font(p.add_run(part), BODY_FONT, 10.5)
            i += 1
            continue
        p = doc.add_paragraph()
        if in_refs and line.startswith("["):
            p.paragraph_format.left_indent = Pt(21)
            p.paragraph_format.first_line_indent = Pt(-21)
            p.paragraph_format.space_after = Pt(3)
            p.paragraph_format.line_spacing = 1.3
        else:
            p.paragraph_format.first_line_indent = Pt(21)
            p.paragraph_format.space_after = Pt(0)
        parts = re.split(r"(\*\*.+?\*\*|`[^`]+`)", line)
        for part in parts:
            if not part:
                continue
            if part.startswith("**") and part.endswith("**"):
                set_run_font(p.add_run(part[2:-2]), BODY_FONT, 10.5, True)
            elif part.startswith("`") and part.endswith("`"):
                set_run_font(p.add_run(part[1:-1]), "Consolas", 9.5)
            else:
                set_run_font(p.add_run(part), BODY_FONT, 10.5)
        i += 1

doc.core_properties.title = "PC-1A 中文版 v2.0"
doc.core_properties.subject = "面向 AI Agent 的运行时委托授权执行与失败语义研究"
doc.core_properties.comments = "数据源：PC_MATRIX.csv；本文件为中文权威版 v2.0。"
doc.save(OUT)
print("SAVED", OUT, OUT.stat().st_size)
print("paragraphs", len(doc.paragraphs), "tables", len(doc.tables))
