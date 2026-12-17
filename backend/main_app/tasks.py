import logging
import os

from celery import shared_task
from celery.exceptions import SoftTimeLimitExceeded
from django.db import transaction
from django.utils import timezone

from .finding_store import SEVERITY_ORDER, save_findings
from .models import Scan, ScanRule
from .reports import get_or_create_scan_report
from .scan_ai import summarize_scan
from .parsers import parse_semgrep, parse_trivy
from .tool_runner import ToolError, run_tool
from .workspace import UnsafeArchiveError, cleanup_workspace, extract_project_zip, workspace_path

logger = logging.getLogger(__name__)
FINAL_STATUSES = ("completed", "partial", "failed")

# tool name -> parser. A tool with no entry has no runner yet (it is recorded as skipped).
PARSERS = {"semgrep": parse_semgrep, "trivy": parse_trivy}
INCOMPLETE_ERRORS = ("TooManyLines", "LineTooLong")   # reader errors that mean part of the output was not read
GENERIC_ERROR = "The scan failed unexpectedly (internal error)."
SEMGREP_NOTE = "Semgrep skips its default folders (for example node_modules and .git)."


@shared_task(acks_late=True, soft_time_limit=90, time_limit=120)
def generate_scan_summary(scan_id):
    scan = Scan.objects.filter(pk=scan_id, status__in=("completed", "partial")).first()
    if scan is None:
        return

    try:
        summarize_scan(scan)
    except Exception:
        logger.exception("AI summary unavailable for scan %s", scan_id)

    try:
        with transaction.atomic():
            scan = Scan.objects.select_for_update().filter(pk=scan_id).first()
            if scan is not None:
                get_or_create_scan_report(scan, refresh=bool(scan.ai_summary))
    except Exception:
        logger.exception("AI report generation failed for scan %s", scan_id)


def queue_scan_summary(scan_id):
    try:
        generate_scan_summary.delay(scan_id)
    except Exception:
        logger.exception("Could not queue AI summary for scan %s", scan_id)


class ScanFailed(Exception):
    """A planned failure. str(exc) is safe to show to the user."""


def _run_rule(scan, rule, tools):
    """Run one tool. Returns True if it ran and its findings were saved."""
    entry = tools[rule.tool] = {"level": rule.level, "min_severity": rule.min_severity,
                                "timeout": rule.timeout_seconds}
    parser = PARSERS.get(rule.tool)
    if parser is None:
        entry["status"] = "skipped: no runner yet"
        return False

    result = run_tool(rule, workspace_path(scan.pk))
    if not result.ok:
        entry["status"] = "failed"
        entry["error_code"] = result.error_code
        raise ScanFailed(result.error_message)   # already reads "Scan failed (SD-...). ..."
    try:
        findings, parse_errors = parser(result.output_path)
    except ToolError as exc:
        entry["status"] = "failed"
        entry["error_code"] = exc.code
        raise ScanFailed(f"Scan failed ({exc.code}). {exc.message}")   # raw ToolError has no prefix

    # Keep a finding only if its severity is at least min_severity (critical=0 ... info=4).
    # An unknown word on either side counts as info, so an unknown min_severity keeps everything
    # (fails open on purpose: more findings, never silently fewer).
    limit = SEVERITY_ORDER.get(rule.min_severity, 4)
    kept = [f for f in findings if SEVERITY_ORDER.get(f.get("severity"), 4) <= limit]
    saved = save_findings(scan, rule.tool, kept)
    entry.update(status="completed", saved=saved.saved, dropped_by_cap=saved.dropped,
                 filtered_by_min_severity=len(findings) - len(kept), parse_errors=parse_errors)
    # The reader stopped early or dropped a line, so the findings may be missing some. Never read as "clean".
    if any(isinstance(e, dict) and e.get("type") in INCOMPLETE_ERRORS for e in parse_errors):
        entry["incomplete"] = True
    return True


def _scan_project(scan, tool_runs):
    """Extract, run every enabled rule one after another, save. Always deletes the workspace."""
    rules = list(ScanRule.objects.filter(level=scan.level, enabled=True).order_by("tool"))
    if not rules:
        raise ScanFailed("No scan rule is enabled for this level.")
    zip_path = scan.project.zip_file.path
    if not os.path.isfile(zip_path):
        raise ScanFailed("The uploaded ZIP file is missing.")

    try:
        try:
            extracted = extract_project_zip(zip_path, scan.pk)
        except UnsafeArchiveError as exc:
            raise ScanFailed(str(exc))
        tool_runs["coverage"] = extracted.coverage
        tool_runs["notes"] = [SEMGREP_NOTE]

        # One after another, never in parallel. The Celery time budget (soft 600 / hard 660, tool
        # cap 570) is shared by all tools: see REMINDER in the notes, section 15.16.
        ran = [_run_rule(scan, rule, tool_runs["tools"]) for rule in rules]
        if not any(ran):
            raise ScanFailed("No scan tool is available for this level.")
    finally:
        try:
            cleanup_workspace(scan.pk)   # also deletes the raw tool output
        except Exception:
            logger.exception("run_scan: workspace cleanup failed for scan %s", scan.pk)


@shared_task(acks_late=True)
def run_scan(scan_id):
    with transaction.atomic():
        scan = Scan.objects.select_for_update().filter(pk=scan_id).first()
        if scan is None:
            logger.warning("run_scan: scan %s not found", scan_id)
            return

        if scan.status in FINAL_STATUSES:
            logger.info("run_scan: scan %s already %s", scan_id, scan.status)
            return

        scan.status = "running"
        scan.started_at = timezone.now()
        scan.error = ""
        scan.save(update_fields=["status", "started_at", "error"])
        logger.info("run_scan: scan %s running", scan_id)

    tool_runs = {"tools": {}}
    try:
        # Score (#28) goes here later. Use "partial" for partial results.
        _scan_project(scan, tool_runs)
        final_status = "completed"

        with transaction.atomic():
            scan = Scan.objects.select_for_update().get(pk=scan_id)
            if scan.status in FINAL_STATUSES:
                return

            scan.status = final_status
            scan.tool_runs = tool_runs
            scan.finished_at = timezone.now()
            scan.save(update_fields=["status", "tool_runs", "finished_at"])
    except ScanFailed as exc:
        error = str(exc)
        logger.warning("run_scan: scan %s failed: %s", scan_id, error)
    except SoftTimeLimitExceeded:
        error = "Scan timed out."
        logger.warning("run_scan: scan %s timed out", scan_id)
    except Exception:
        error = GENERIC_ERROR
        logger.exception("run_scan: scan %s failed", scan_id)
    else:
        logger.info("run_scan: scan %s %s", scan_id, final_status)
        try:
            with transaction.atomic():
                scan = Scan.objects.select_for_update().get(pk=scan_id)
                get_or_create_scan_report(scan)
        except Exception:
            logger.exception("run_scan: PDF generation failed for scan %s", scan_id)
        transaction.on_commit(lambda: queue_scan_summary(scan_id))
        return

    Scan.objects.filter(pk=scan_id).exclude(status__in=FINAL_STATUSES).update(
        status="failed",
        error=error,
        tool_runs=tool_runs,
        finished_at=timezone.now(),
    )
