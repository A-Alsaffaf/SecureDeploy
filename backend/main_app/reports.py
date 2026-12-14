import re
from io import BytesIO
from uuid import uuid4
from xml.sax.saxutils import escape

from django.core.files.base import ContentFile
from django.db import transaction
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer

from .models import Report

HEADING = re.compile(r"^\s{0,3}(#{1,4})\s+(.*)$")
BULLET = re.compile(r"^(\s*)[*-]\s+(.*)$")
NUMBERED = re.compile(r"^(\s*)(\d+)\.\s+(.*)$")
RULE = re.compile(r"^\s*-{3,}\s*$")
BOLD = re.compile(r"\*\*(.+?)\*\*")
CODE = re.compile(r"`([^`]+)`")
MAX_LEVEL = 4


def inline(text):
    """Escape first, then add our own tags, so model text can never inject markup."""
    out = []
    for i, part in enumerate(CODE.split(text)):
        part = escape(part)
        if i % 2:
            out.append(f'<font face="Courier">{part}</font>')
        else:
            out.append(BOLD.sub(r"<b>\1</b>", part))
    return "".join(out)


def safe_paragraph(text, style, **kwargs):
    try:
        return Paragraph(inline(text), style, **kwargs)
    except Exception:
        return Paragraph(escape(text), style, **kwargs)


def indented(style, indent):
    level = min(MAX_LEVEL, 1 + len(indent.expandtabs(4)) // 2)
    return ParagraphStyle(
        f"{style.name}-{level}", parent=style,
        leftIndent=14 * level, bulletIndent=14 * level - 12,
    )


def markdown_to_flowables(text, styles):
    body = styles["BodyText"]
    flowables = []
    for line in (text or "").splitlines():
        line = line.rstrip()
        if not line.strip():
            if flowables and not isinstance(flowables[-1], Spacer):
                flowables.append(Spacer(1, 6))
        elif RULE.match(line):
            flowables.append(HRFlowable(width="100%", thickness=0.5))
        elif match := HEADING.match(line):
            style = styles["Heading2" if len(match.group(1)) <= 2 else "Heading3"]
            flowables.append(safe_paragraph(match.group(2), style))
        elif match := BULLET.match(line):
            flowables.append(safe_paragraph(
                match.group(2), indented(body, match.group(1)), bulletText="•"))
        elif match := NUMBERED.match(line):
            flowables.append(safe_paragraph(
                match.group(3), indented(body, match.group(1)),
                bulletText=f"{match.group(2)}."))
        else:
            flowables.append(safe_paragraph(line.strip(), body))
    return flowables


def build_report_pdf(scan):
    buffer = BytesIO()
    styles = getSampleStyleSheet()
    score = scan.score if scan.score is not None else "Unavailable"

    sections = [
        Paragraph(f"SecureDeploy scan {scan.pk}", styles["Title"]),
        Paragraph(escape(scan.project.name), styles["Heading2"]),
        Paragraph(
            f"Level: {scan.level} | Status: {scan.status} | Score: {score}",
            styles["BodyText"],
        ),
        Paragraph("Findings", styles["Heading2"]),
    ]

    findings = list(scan.findings.order_by("pk"))
    summary = scan.ai_summary or "AI summary unavailable."
    sections.insert(-1, Paragraph("AI-generated overview", styles["Heading2"]))
    sections[-1:-1] = markdown_to_flowables(summary, styles)
    if not findings:
        sections.append(Paragraph("No findings recorded.", styles["BodyText"]))

    for finding in findings:
        title = f"{finding.severity.upper()} - {finding.title}"
        sections.append(Paragraph(escape(title), styles["Heading3"]))
        sections.append(
            Paragraph(escape(finding.description), styles["BodyText"])
        )
        details = [
            f"Finding #{finding.pk}", f"Tool: {finding.tool}",
            f"Location: {finding.file}:{finding.line or ''}",
        ]
        if finding.cve:
            details.append(f"CVE: {finding.cve}")
        if finding.cwe:
            details.append(f"CWE: {finding.cwe}")
        sections.append(Paragraph(escape(" | ".join(details)), styles["BodyText"]))
        if finding.ai_explanation:
            sections.append(Paragraph("AI explanation", styles["Heading3"]))
            sections.extend(markdown_to_flowables(finding.ai_explanation, styles))

    SimpleDocTemplate(buffer).build(sections)
    return ContentFile(buffer.getvalue())


def get_or_create_scan_report(scan, refresh=False):
    """Create one PDF per scan. The caller must lock the scan row."""
    existing_report = Report.objects.filter(scan=scan).first()
    if existing_report is not None and not refresh:
        return existing_report, False

    report = existing_report or Report(scan=scan)
    old_name = report.pdf_file.name
    filename = f"scan-{scan.pk}-{uuid4().hex}.pdf"
    report.pdf_file.save(filename, build_report_pdf(scan), save=False)

    try:
        report.save()
    except Exception:
        report.pdf_file.delete(save=False)
        raise

    if old_name:
        storage = report.pdf_file.storage
        transaction.on_commit(lambda: storage.delete(old_name))
    return report, existing_report is None
