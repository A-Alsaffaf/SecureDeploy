"""Normalize scanner output into the Finding contract."""
import re

from .tool_runner import read_json_output

TARGET_PREFIX = "/src/target/"
SEVERITY_MAP = {
    "CRITICAL": "critical",
    "ERROR": "high",
    "HIGH": "high",
    "WARNING": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "info",
}
MAX_LINE = 2147483647
MAX_DESCRIPTION = 1000
MAX_PARSE_ERRORS = 200
CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def _text(value, limit):
    """Return bounded text without NULs; non-text tool values are not persisted."""
    if not isinstance(value, str):
        return ""
    return value.replace("\x00", "")[:limit]


def _relative(path):
    """Strip the container prefix and reject absolute or parent-traversal paths."""
    if not isinstance(path, str):
        return None
    path = path.replace("\x00", "").replace("\\", "/")
    if path.startswith(TARGET_PREFIX):
        path = path[len(TARGET_PREFIX):]
    if (not path or path.startswith("/") or re.match(r"^[A-Za-z]:", path)
            or ".." in path.split("/")):
        return None
    return path


def _cwes(metadata):
    raw = metadata.get("cwe") if isinstance(metadata, dict) else None
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return []

    found = []
    for item in raw:
        if not isinstance(item, str):
            continue
        for match in CWE_RE.finditer(item):
            cwe = f"CWE-{match.group(1)}"
            if cwe not in found:
                found.append(cwe)
                if len(found) == 20:
                    return found
    return found


def _error(error_type, path=None, message="The Semgrep result could not be parsed."):
    return {
        "type": error_type,
        "path": _text(_relative(path) or "", 500),
        "message": message,
    }


def _one_finding(result):
    """Build one finding, raising a fixed error for malformed result shapes."""
    if not isinstance(result, dict):
        raise ValueError("the result is not an object")

    check_id = result.get("check_id")
    extra = result.get("extra")
    if not isinstance(check_id, str) or not check_id or not isinstance(extra, dict):
        raise ValueError("check_id or extra is missing")

    file = _relative(result.get("path"))
    if file is None:
        raise ValueError("the path is missing or outside the project")

    message = extra.get("message", "")
    if message is None:
        message = ""
    if not isinstance(message, str):
        raise ValueError("the result message is invalid")

    start = result.get("start")
    line = start.get("line") if isinstance(start, dict) else None
    if not isinstance(line, int) or isinstance(line, bool) or not 1 <= line <= MAX_LINE:
        line = None

    metadata = extra.get("metadata")
    cwes = _cwes(metadata)
    vulnerability_class = metadata.get("vulnerability_class") if isinstance(metadata, dict) else None
    title = (vulnerability_class[0] if isinstance(vulnerability_class, list)
             and vulnerability_class and isinstance(vulnerability_class[0], str)
             else check_id.rsplit(".", 1)[-1])
    title = _text(title, 255) or _text(check_id.rsplit(".", 1)[-1], 255)

    return {
        "tool": "semgrep",
        "rule_id": _text(check_id, 255),
        "title": title,
        "severity": SEVERITY_MAP.get(str(extra.get("severity")).upper(), "info"),
        "cwe": cwes[0] if cwes else "",
        "cwes": cwes,
        "cve": "",
        "file": _text(file, 500),
        "line": line,
        "description": _text(message, MAX_DESCRIPTION),
    }


def parse_semgrep(path):
    """Return normalized findings and safe parse errors from one Semgrep JSON file."""
    data = read_json_output(path)
    findings, errors = [], []

    results = data.get("results")
    for result in results if isinstance(results, list) else []:
        try:
            findings.append(_one_finding(result))
        except ValueError:
            errors.append(_error("MalformedResult", result.get("path") if isinstance(result, dict) else None))

    raw_errors = data.get("errors")
    for item in raw_errors if isinstance(raw_errors, list) else []:
        errors.append(_error("SemgrepError", item.get("path") if isinstance(item, dict) else None,
                             "Semgrep reported a tool error."))

    if len(errors) > MAX_PARSE_ERRORS:
        errors = errors[:MAX_PARSE_ERRORS] + [_error("TooManyErrors", message="Additional errors were omitted.")]
    return findings, errors
