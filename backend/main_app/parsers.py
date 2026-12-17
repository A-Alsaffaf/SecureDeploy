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

    message = extra.get("message")
    if not isinstance(message, str):
        message = ""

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


# ------------------------------------------------------------------ Trivy
TRIVY_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
                  "LOW": "low", "UNKNOWN": "info"}
CVE_PREFIXES = ("CVE-", "GHSA-")
TRIVY_ERROR = "The Trivy result could not be parsed."


def _line(value):
    """A real line number, or None."""
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= MAX_LINE:
        return None
    return value


def _trivy_severity(value, default="info"):
    return TRIVY_SEVERITY.get(value.upper(), default) if isinstance(value, str) else default


def _trivy_row(rule_id, title, severity, cwes, cve, file, line, description):
    return {
        "tool": "trivy",
        "rule_id": _text(rule_id, 255),
        "title": _text(title, 255),
        "severity": severity,
        "cwe": cwes[0] if cwes else "",
        "cwes": cwes,
        "cve": cve,
        "file": _text(file, 500),
        "line": line,
        "description": _text(description, MAX_DESCRIPTION),
    }


def _trivy_vuln(v, file):
    """A known vulnerability in a dependency (CVE, GHSA or another advisory id)."""
    if not isinstance(v, dict):
        raise ValueError("the vulnerability is not an object")
    vuln_id = v.get("VulnerabilityID")
    if not isinstance(vuln_id, str) or not vuln_id:
        raise ValueError("VulnerabilityID is missing")

    package = f'{_text(v.get("PkgName"), 200)}@{_text(v.get("InstalledVersion"), 100)}'
    fix = _text(v.get("FixedVersion"), 200)
    description = (f"{package} is affected. "
                   + (f"Fixed in {fix}. " if fix else "No fix available. ")
                   + _text(v.get("Description"), MAX_DESCRIPTION))
    title = _text(v.get("Title"), 255) or f'{_text(v.get("PkgName"), 200)} {vuln_id}'.strip()
    # Only CVE and GHSA ids go into cve; rule_id always keeps the original id.
    cve = _text(vuln_id, 30) if vuln_id.startswith(CVE_PREFIXES) else ""

    key = ("vuln", vuln_id, file, package)
    return key, _trivy_row(vuln_id, title, _trivy_severity(v.get("Severity")),
                           _cwes({"cwe": v.get("CweIDs")}), cve, file, None, description)


def _trivy_misconfig(m, file):
    """A Dockerfile or Terraform check. Only Status FAIL is a finding."""
    if not isinstance(m, dict):
        raise ValueError("the misconfiguration is not an object")
    if m.get("Status") != "FAIL":
        return None, None
    rule_id = m.get("ID")
    if not isinstance(rule_id, str) or not rule_id:
        raise ValueError("ID is missing")

    cause = m.get("CauseMetadata")
    line = _line(cause.get("StartLine")) if isinstance(cause, dict) else None
    message = _text(m.get("Message"), MAX_DESCRIPTION)
    resolution = _text(m.get("Resolution"), MAX_DESCRIPTION)
    description = f"{message} Fix: {resolution}" if resolution else message

    key = ("misconfig", rule_id, file, line)
    return key, _trivy_row(rule_id, _text(m.get("Title"), 255) or rule_id,
                           _trivy_severity(m.get("Severity")), [], "", file, line, description)


def _trivy_secret(s, file):
    """A leaked secret. Never read s["Match"] or s["Code"]: they hold the secret itself."""
    if not isinstance(s, dict):
        raise ValueError("the secret is not an object")
    rule = s.get("RuleID")
    if not isinstance(rule, str) or not rule:
        raise ValueError("RuleID is missing")

    title = _text(s.get("Title"), 200) or rule
    line = _line(s.get("StartLine"))

    key = ("secret", rule, file, line)
    return key, _trivy_row(f"secret.{rule}", f"Exposed secret: {title}",
                           _trivy_severity(s.get("Severity"), "high"), ["CWE-798"], "",
                           file, line, f"{title} found in {file}. (value not stored)")


TRIVY_SECTIONS = (("Vulnerabilities", _trivy_vuln),
                  ("Misconfigurations", _trivy_misconfig),
                  ("Secrets", _trivy_secret))


def parse_trivy(path):
    """Return normalized findings and safe parse errors from one Trivy JSON file."""
    data = read_json_output(path)
    findings, errors, seen = [], [], set()

    results = data.get("Results")
    for block in results if isinstance(results, list) else []:
        if not isinstance(block, dict):
            errors.append(_error("MalformedResult", message=TRIVY_ERROR))
            continue
        sections = [(block.get(name), build) for name, build in TRIVY_SECTIONS]
        if not any(isinstance(items, list) and items for items, _ in sections):
            continue          # a block with nothing found (for example an empty folder)

        file = _relative(block.get("Target"))
        if file is None:
            errors.append(_error("MalformedResult", message=TRIVY_ERROR))
            continue

        for items, build in sections:
            for item in items if isinstance(items, list) else []:
                try:
                    key, finding = build(item, file)
                except ValueError:
                    errors.append(_error("MalformedResult", file, TRIVY_ERROR))
                    continue
                if finding is not None and key not in seen:
                    seen.add(key)
                    findings.append(finding)

    if len(errors) > MAX_PARSE_ERRORS:
        errors = errors[:MAX_PARSE_ERRORS] + [_error("TooManyErrors", message="Additional errors were omitted.")]
    return findings, errors
