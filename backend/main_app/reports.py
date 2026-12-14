from io import BytesIO
from uuid import uuid4
from xml.sax.saxutils import escape

from django.core.files.base import ContentFile
from django.db import transaction
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate

from .models import Report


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
    sections.insert(-1, Paragraph(escape(summary).replace("\n", "<br/>"), styles["BodyText"]))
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
            sections.append(Paragraph(
                escape(finding.ai_explanation).replace("\n", "<br/>"),
                styles["BodyText"],
            ))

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
