"""Normalize scanner output into the Finding contract."""
import hashlib
import re

from .tool_runner import read_json_output, read_jsonl_output, read_text_output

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


# ------------------------------------------------------------------ TruffleHog
TRUFFLEHOG_ERROR = "The TruffleHog result could not be parsed."
READER_ERRORS = {
    "TooManyLines": "The TruffleHog output was too long; the rest was not read.",
    "InvalidLine": "A line of the TruffleHog output is not valid JSON.",
}
HINT_CHARS = 4


def _secret_hint(redacted, raw):
    """A safe hint: a private key keeps only its header line, anything else its first 4 characters."""
    text = redacted if isinstance(redacted, str) and redacted else raw
    if not isinstance(text, str) or not text:
        return ""
    first_line = text.split("\n", 1)[0].strip()
    if first_line.startswith("-----BEGIN") and first_line.endswith("-----"):
        return _text(first_line, 100)
    return first_line[:HINT_CHARS].replace("\x00", "") + "..."


def _secret_id(result):
    """First 12 hex characters of the secret's SHA-256: an id for dedupe, never the secret."""
    secret = result.get("RawV2") or result.get("Raw")
    if not isinstance(secret, str) or not secret:
        return ""
    return hashlib.sha256(secret.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _trufflehog_location(result):
    """SourceMetadata.Data.Filesystem, or None."""
    source = result.get("SourceMetadata") if isinstance(result, dict) else None
    data = source.get("Data") if isinstance(source, dict) else None
    location = data.get("Filesystem") if isinstance(data, dict) else None
    return location if isinstance(location, dict) else None


def _trufflehog_finding(result):
    """Build one finding. Never reads Raw, RawV2 or SecretParts except to hash them."""
    location = _trufflehog_location(result)
    if location is None:
        raise ValueError("the file location is missing")
    file = _relative(location.get("file"))
    if file is None:
        raise ValueError("the path is missing or outside the project")
    detector = result.get("DetectorName")
    if not isinstance(detector, str) or not detector:
        raise ValueError("DetectorName is missing")

    line = location.get("line")
    if not isinstance(line, int) or isinstance(line, bool) or not 1 <= line <= MAX_LINE:
        line = None

    secret_id = _secret_id(result)
    hint = _secret_hint(result.get("Redacted"), result.get("Raw"))
    description = (f'{_text(result.get("DetectorDescription"), 800)} '
                   f'(match: {hint or "hidden"}, id: {secret_id or "unknown"})')

    key = (file, line, secret_id)
    return key, {
        "tool": "trufflehog",
        "rule_id": _text(f"trufflehog.{detector.lower()}", 255),
        "title": _text(f"Exposed secret: {detector}", 255),
        "severity": "critical" if result.get("Verified") is True else "high",
        "cwe": "CWE-798",
        "cwes": ["CWE-798"],
        "cve": "",
        "file": _text(file, 500),
        "line": line,
        "description": _text(description.strip(), MAX_DESCRIPTION),
    }


def parse_trufflehog(path):
    """Return normalized findings and safe parse errors from one TruffleHog JSON-lines file."""
    objects, reader_errors = read_jsonl_output(path)

    # Reader errors keep their type (tasks.py marks the scan incomplete on TooManyLines).
    # TooManyLines goes first so the error cap can never drop it.
    errors = [_error(item["type"], message=READER_ERRORS[item["type"]])
              for item in reader_errors
              if isinstance(item, dict) and item.get("type") in READER_ERRORS]
    errors.sort(key=lambda e: e["type"] != "TooManyLines")

    findings, seen = [], set()
    for result in objects:
        try:
            key, finding = _trufflehog_finding(result)
        except ValueError:
            location = _trufflehog_location(result)
            errors.append(_error("MalformedResult", location.get("file") if location else None,
                                 TRUFFLEHOG_ERROR))
            continue
        if key not in seen:
            seen.add(key)
            findings.append(finding)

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


# ------------------------------------------------------------------ ClamAV
CLAMAV_FOUND_RE = re.compile(r"^(?P<path>.+): (?P<sig>\S+) FOUND$")
CLAMAV_SUMMARY = "----------- SCAN SUMMARY -----------"
CLAMAV_DESCRIPTION = "ClamAV detected a known malware signature in this file."
CLAMAV_READER_ERRORS = {
    "TooManyLines": "The ClamAV output was too long; the rest was not read.",
    "LineTooLong": "A line of the ClamAV output was too long and was skipped.",
}


def parse_clamav(path):
    """Return normalized findings and safe parse errors from one ClamAV log (clamscan -i)."""
    lines, reader_errors = read_text_output(path)

    # Reader errors keep their type (tasks.py marks the scan incomplete on them).
    # TooManyLines goes first so the error cap can never drop it.
    errors = [_error(item["type"], message=CLAMAV_READER_ERRORS[item["type"]])
              for item in reader_errors
              if isinstance(item, dict) and item.get("type") in CLAMAV_READER_ERRORS]
    errors.sort(key=lambda e: e["type"] != "TooManyLines")

    findings, seen = [], set()
    for line in lines:
        line = line.strip()
        if line == CLAMAV_SUMMARY:
            break                      # the summary block holds only counts
        match = CLAMAV_FOUND_RE.match(line)
        if match:
            file = _relative(match.group("path"))
            if file is None:
                errors.append(_error("MalformedLine", message="A ClamAV result has a path outside the project."))
                continue
            signature = match.group("sig")
            if (file, signature) in seen:
                continue
            seen.add((file, signature))
            findings.append({
                "tool": "clamav",
                "rule_id": _text(f"clamav.{signature}", 255),
                "title": _text(f"Malware detected: {signature}", 255),
                "severity": "critical",
                "cwe": "CWE-506",
                "cwes": ["CWE-506"],
                "cve": "",
                "file": _text(file, 500),
                "line": None,
                "description": CLAMAV_DESCRIPTION,
            })
        elif line.startswith("LibClamAV Warning") or set(line) == {"-"}:
            continue                   # the stale-database banner and separator lines
        elif "ERROR" in line or line.startswith("WARNING:") or "Can't open" in line:
            errors.append(_error("ClamAVError", message="ClamAV reported an error for a file."))
        else:
            errors.append(_error("MalformedLine", message="A line of the ClamAV output could not be parsed."))

    if len(errors) > MAX_PARSE_ERRORS:
        errors = errors[:MAX_PARSE_ERRORS] + [_error("TooManyErrors", message="Additional errors were omitted.")]
    return findings, errors
