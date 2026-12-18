import logging
import os

from celery import shared_task
from celery.exceptions import SoftTimeLimitExceeded
from celery.signals import worker_ready
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from .finding_store import SEVERITY_ORDER, save_findings
from .models import Finding, Scan, ScanRule
from .reports import get_or_create_scan_report
from .scan_ai import summarize_scan
from .scoring import compute_score, count_by_severity
from .parsers import parse_clamav, parse_semgrep, parse_trivy, parse_trufflehog
from .tool_runner import ToolError, remove_tool_containers, run_tool
from .workspace import UnsafeArchiveError, cleanup_workspace, extract_project_zip, workspace_path

logger = logging.getLogger(__name__)
FINAL_STATUSES = ("completed", "partial", "failed")

# tool name -> parser. A tool with no entry has no runner yet (it is recorded as skipped).
PARSERS = {"semgrep": parse_semgrep, "trivy": parse_trivy, "trufflehog": parse_trufflehog, "clamav": parse_clamav}
INCOMPLETE_ERRORS = ("TooManyLines", "LineTooLong")   # reader errors that mean part of the output was not read
GENERIC_ERROR = "The scan failed unexpectedly (internal error)."
SEMGREP_NOTE = "Semgrep skips its default folders (for example node_modules and .git)."
TIME_LIMIT_MESSAGE = "The scan reached its total time limit and this tool was stopped."


@worker_ready.connect
def remove_stale_tool_containers(**kwargs):
    """Worker start: remove tool containers left by a killed worker (only one worker runs at a time)."""
    if settings.SCAN_RUNNER != "docker":
        return
    try:
        removed = remove_tool_containers()
    except Exception:
        logger.warning("worker start: could not remove old tool containers (Docker unavailable)")
        return
    logger.info("worker start: removed %s old tool containers", removed)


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


def _new_entry(rule, tools):
    return tools.setdefault(rule.tool, {"level": rule.level, "min_severity": rule.min_severity,
                                        "timeout": rule.timeout_seconds})


def _tool_failed(entry, code, message):
    # message is fixed text from the runner or the reader, never tool output or paths
    entry.update(status="timed_out" if code == "SD-TOOL-TIMEOUT" else "failed",
                 error_code=code, message=message)


def _run_rule(scan, rule, tools):
    """Run one tool and record how it ended in tools[rule.tool]. A tool failure never raises."""
    entry = _new_entry(rule, tools)
    parser = PARSERS.get(rule.tool)
    if parser is None:
        entry.update(status="skipped", reason="no parser yet")
        return

    result = run_tool(rule, workspace_path(scan.pk))
    if not result.ok:
        _tool_failed(entry, result.error_code,
                     result.error_message.removeprefix(f"Scan failed ({result.error_code}). "))
        return
    try:
        findings, parse_errors = parser(result.output_path)
    except ToolError as exc:
        _tool_failed(entry, exc.code, exc.message)
        return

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


def _label(tool, entry):
    if entry["status"] == "completed":
        return f"{tool} incomplete"
    return f"{tool} {entry['status'].replace('_', ' ')} ({entry['error_code']})"


def _final_status(tools):
    """Returns (status, error) from the tool entries, or raises ScanFailed when no tool finished."""
    attempted = {tool: e for tool, e in tools.items() if e["status"] != "skipped"}
    if not attempted:
        raise ScanFailed("No scan tool is available for this level.")
    broken = [tool for tool, e in attempted.items() if e["status"] != "completed"]
    if len(broken) == len(attempted):
        first = attempted[broken[0]]
        error = f"Scan failed ({first['error_code']}). {first['message']}"
        if len(broken) > 1:
            error += " Also: " + ", ".join(_label(t, attempted[t]) for t in broken[1:]) + "."
        raise ScanFailed(error)

    problems = [tool for tool, e in attempted.items() if e["status"] != "completed" or e.get("incomplete")]
    if not problems:
        return "completed", ""
    return "partial", "Partial scan: " + "; ".join(_label(t, attempted[t]) for t in problems) + "."


def _scan_project(scan, tool_runs):
    """Extract, run every enabled rule one after another, save. Always deletes the workspace.

    Returns (status, error): "completed" or "partial". Raises ScanFailed when the scan failed."""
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
        tools = tool_runs["tools"]
        for i, rule in enumerate(rules):
            try:
                _run_rule(scan, rule, tools)
            except SoftTimeLimitExceeded:
                _tool_failed(_new_entry(rule, tools), "SD-TOOL-TIMEOUT", TIME_LIMIT_MESSAGE)
                for later in rules[i + 1:]:
                    _new_entry(later, tools).update(status="skipped", reason="scan time limit")
                if not any(e["status"] == "completed" for e in tools.values()):
                    raise
                break
        return _final_status(tools)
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

        # Still "running": the worker died and the task was delivered again. Start clean, so a
        # tool that fails this time does not keep findings from the earlier try.
        rerun = scan.status == "running"
        if rerun:
            Finding.objects.filter(scan=scan).delete()

        scan.status = "running"
        scan.started_at = timezone.now()
        scan.error = ""
        scan.save(update_fields=["status", "started_at", "error"])
        logger.info("run_scan: scan %s running", scan_id)

    if rerun:
        logger.warning("run_scan: scan %s was already running, starting again", scan_id)
        cleanup_workspace(scan.pk)

    tool_runs = {"tools": {}}
    try:
        final_status, summary = _scan_project(scan, tool_runs)

        with transaction.atomic():
            scan = Scan.objects.select_for_update().get(pk=scan_id)
            if scan.status in FINAL_STATUSES:
                return

            scan.status = final_status
            scan.error = summary
            scan.score = compute_score(count_by_severity(scan))
            scan.tool_runs = tool_runs
            scan.finished_at = timezone.now()
            scan.save(update_fields=["status", "error", "score", "tool_runs", "finished_at"])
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
