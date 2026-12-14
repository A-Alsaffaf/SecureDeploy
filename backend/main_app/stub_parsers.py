"""Stub Semgrep parser (issue #31, step 4). Replaced by the real parser later."""
import re

from .tool_runner import read_json_output

TARGET_PREFIX = "/src/target/"
SEVERITY_MAP = {"CRITICAL": "critical", "ERROR": "high", "HIGH": "high",
                "WARNING": "medium", "MEDIUM": "medium", "LOW": "low"}   # anything else becomes "info"
MAX_LINE = 2147483647   # PositiveIntegerField limit
CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
# Semgrep puts matched code into rule messages (metavariables), so a message can contain a piece
# of the user's code. We keep the message (useful in the report) but cap it.
MAX_DESCRIPTION = 1000
MAX_PARSE_ERRORS = 200


def _text(value, limit):
    """A string cut to the column size. NUL is removed because Postgres cannot store it."""
    return str(value if value is not None else "").replace("\x00", "")[:limit]


def _relative(path):
    """Strip the container prefix. None if the path is missing, absolute or goes up."""
    if not isinstance(path, str):
        return None
    if path.startswith(TARGET_PREFIX):
        path = path[len(TARGET_PREFIX):]
    if not path or path.startswith("/") or ".." in path.split("/"):
        return None
    return path


def _cwes(metadata):
    raw = metadata.get("cwe") if isinstance(metadata, dict) else None
    if isinstance(raw, str):
        raw = [raw]
    found = []
    for item in raw if isinstance(raw, list) else []:
        match = CWE_RE.search(str(item))
        if match and f"CWE-{match.group(1)}" not in found:
            found.append(f"CWE-{match.group(1)}")
    return found[:20]


def _one_finding(result):
    """Raises ValueError (with a fixed message, never file content) for an unusable result."""
    if not isinstance(result, dict):
        raise ValueError("the result is not an object")
    check_id, extra = result.get("check_id"), result.get("extra")
    if not isinstance(check_id, str) or not check_id or not isinstance(extra, dict):
        raise ValueError("check_id or extra is missing")
    file = _relative(result.get("path"))
    if file is None:
        raise ValueError("the path is missing or outside the project")
    start = result.get("start")
    line = start.get("line") if isinstance(start, dict) else None
    if not isinstance(line, int) or isinstance(line, bool) or not 1 <= line <= MAX_LINE:
        line = None
    cwes = _cwes(extra.get("metadata"))
    return {
        "tool": "semgrep",
        "rule_id": _text(check_id, 255),
        "title": _text(check_id.rsplit(".", 1)[-1], 255),   # the short rule name
        "severity": SEVERITY_MAP.get(str(extra.get("severity")).upper(), "info"),
        "cwe": cwes[0] if cwes else "",
        "cwes": cwes,
        "cve": "",
        "file": _text(file, 500),
        "line": line,
        "description": _text(extra.get("message"), MAX_DESCRIPTION),
    }


def _semgrep_error(item):
    """Semgrep's own error: keep only its type and a relative path. Its message holds user code."""
    if not isinstance(item, dict):
        return {"type": "SemgrepError", "path": ""}
    kind = item.get("type")
    if isinstance(kind, list):
        kind = kind[0] if kind else None
    return {"type": _text(kind or "SemgrepError", 60),
            "path": _text(_relative(item.get("path")) or "", 500)}


def parse_semgrep_stub(path):
    """Return (findings, errors). Raises ToolError if the file itself is unsafe or not JSON."""
    data = read_json_output(path)
    findings, errors = [], []

    results = data.get("results")
    for index, result in enumerate(results if isinstance(results, list) else []):
        try:
            findings.append(_one_finding(result))
        except ValueError as exc:
            errors.append({"type": "MalformedResult", "index": index, "message": str(exc)})
        except (TypeError, AttributeError):
            errors.append({"type": "MalformedResult", "index": index, "message": "unexpected shape"})

    raw_errors = data.get("errors")
    errors += [_semgrep_error(item) for item in (raw_errors if isinstance(raw_errors, list) else [])]
    if len(errors) > MAX_PARSE_ERRORS:
        errors = errors[:MAX_PARSE_ERRORS] + [
            {"type": "TooManyErrors", "count": len(errors) - MAX_PARSE_ERRORS}]
    return findings, errors
