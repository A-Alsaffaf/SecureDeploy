import re
from io import BytesIO
from uuid import uuid4
from xml.sax.saxutils import escape

from django.core.files.base import ContentFile
from django.db import transaction
from django.utils.timezone import localtime
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .models import Report
from .scoring import count_by_severity

HEADING = re.compile(r"^\s{0,3}(#{1,4})\s+(.*)$")
BULLET = re.compile(r"^(\s*)[*-]\s+(.*)$")
NUMBERED = re.compile(r"^(\s*)(\d+)\.\s+(.*)$")
RULE = re.compile(r"^\s*-{3,}\s*$")
BOLD = re.compile(r"\*\*(.+?)\*\*")
CODE = re.compile(r"`([^`]+)`")
MAX_LEVEL = 4
SEVERITIES = ["critical", "high", "medium", "low", "info"]
MAX_DESCRIPTION = 300
DETAIL_SEVERITIES = ("critical", "high")
DETAILS_NOTE = ("Medium, low and info findings are listed in the table above; "
                "open the finding in SecureDeploy for full details.")
TABLE_STYLE = TableStyle([
    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
    ("VALIGN", (0, 0), (-1, -1), "TOP"),
])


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


def scan_date(scan):
    when = scan.finished_at or scan.started_at
    return localtime(when).strftime("%d %b %Y, %H:%M %Z") if when else "Not started"


def sorted_findings(scan):
    rank = {severity: i for i, severity in enumerate(SEVERITIES)}
    return sorted(scan.findings.all(),
                  key=lambda f: (rank.get(f.severity, len(SEVERITIES)), f.file, f.pk))


def tool_issues(scan):
    issues = []
    for tool, run in (scan.tool_runs or {}).get("tools", {}).items():
        status = run.get("status")
        if status in ("failed", "timed_out"):
            detail = f"{run.get('message', '')} ({run.get('error_code', '')})"
        elif status == "skipped":
            detail = run.get("reason", "")
        elif run.get("incomplete"):
            status, detail = "incomplete", "Results incomplete (output limit reached)."
        else:
            continue
        issues.append((tool, status.replace("_", " ").capitalize(), detail))
    return issues


def finding_groups(findings):
    """One (first finding, count) per (tool, rule), in the order of the sorted findings."""
    groups = {}
    for f in findings:
        key = (f.tool, f.rule_id or f.title)
        if key in groups:
            groups[key][1] += 1
        else:
            groups[key] = [f, 1]
    return list(groups.values())


def short(text, limit=MAX_DESCRIPTION):
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


def rule_cell(finding):
    parts = [f"<b>{escape(finding.rule_id or finding.title)}</b>"]
    if finding.rule_id:
        parts.append(escape(finding.title))
    if finding.cve:
        parts.append(escape(f"CVE: {finding.cve}"))
    if finding.cwe:
        parts.append(escape(f"CWE: {finding.cwe}"))
    return "<br/>".join(parts)


def build_report_pdf(scan):
    buffer = BytesIO()
    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    small = ParagraphStyle("cell", parent=body, fontSize=8, leading=10)
    # Long paths and rule ids have no spaces, so let them break anywhere inside the cell.
    wrap = ParagraphStyle("cell-wrap", parent=small, wordWrap="CJK")
    score = scan.score if scan.score is not None else "Unavailable"

    sections = [
        Paragraph(f"SecureDeploy scan {scan.pk}", styles["Title"]),
        Paragraph(escape(scan.project.name), styles["Heading2"]),
        Paragraph(escape(
            f"Date: {scan_date(scan)} | Level: {scan.level} | Status: {scan.status} | Score: {score}"
        ), body),
    ]
    if scan.status == "partial" and scan.error:
        sections.append(Paragraph(escape(scan.error), body))

    sections.append(Paragraph("AI-generated overview", styles["Heading2"]))
    sections.extend(markdown_to_flowables(scan.ai_summary or "AI summary unavailable.", styles))

    counts = count_by_severity(scan)
    sections.append(Paragraph("Findings by severity", styles["Heading2"]))
    sections.append(Table(
        [[s.capitalize() for s in SEVERITIES] + ["Total"],
         [counts.get(s, 0) for s in SEVERITIES] + [sum(counts.values())]],
        style=TABLE_STYLE,
    ))

    findings = sorted_findings(scan)
    sections.append(Paragraph("Findings", styles["Heading2"]))
    if findings:
        rows = [[Paragraph(f"<b>{name}</b>", small) for name in ("Severity", "Tool", "Rule", "File", "Line")]]
        for f in findings:
            rows.append([
                Paragraph(escape(f.severity), small),
                Paragraph(escape(f.tool), wrap),
                Paragraph(rule_cell(f), wrap),
                Paragraph(escape(f.file), wrap),
                Paragraph(str(f.line or ""), small),
            ])
        sections.append(Table(rows, colWidths=[50, 60, 188, 130, 40], repeatRows=1, style=TABLE_STYLE))

        sections.append(Paragraph("Finding details", styles["Heading2"]))
        for first, count in finding_groups(findings):
            if first.severity not in DETAIL_SEVERITIES:
                continue
            heading = f"{first.severity.upper()} · {first.tool} · {first.rule_id or first.title}"
            sections.append(Paragraph(escape(heading), styles["Heading3"]))
            sections.append(Paragraph(f"<b>{escape(first.title)}</b>", body))
            if first.description:
                sections.append(Paragraph(escape(short(first.description)), body))
            sections.append(Paragraph(f"Found in {count} place{'s' if count != 1 else ''}", body))
        sections.append(Paragraph(DETAILS_NOTE, body))
    else:
        sections.append(Paragraph("No findings recorded.", body))

    explained = [f for f in findings if f.ai_explanation]
    if explained:
        sections.append(Paragraph("AI explanations", styles["Heading2"]))
        for f in explained:
            sections.append(Paragraph(escape(f"Finding #{f.pk} - {f.rule_id or f.title}"), styles["Heading3"]))
            sections.extend(markdown_to_flowables(f.ai_explanation, styles))

    issues = tool_issues(scan)
    sections.append(Paragraph("Appendix: tool errors", styles["Heading2"]))
    if issues:
        rows = [[Paragraph(f"<b>{name}</b>", small) for name in ("Tool", "Status", "Details")]]
        rows += [[Paragraph(escape(t), small), Paragraph(escape(s), small), Paragraph(escape(d), wrap)]
                 for t, s, d in issues]
        sections.append(Table(rows, colWidths=[80, 70, 318], repeatRows=1, style=TABLE_STYLE))
    else:
        sections.append(Paragraph("All tools completed.", body))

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
