"""Run one security tool in a locked-down Docker container (issue #31, step 3).

The worker never trusts a container: it checks how the container ended
before it looks at the output file, and it treats that file as untrusted data.
"""
import json
import logging
import os
import re
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path

import docker
import requests
from django.conf import settings
from docker.errors import DockerException, ImageNotFound

logger = logging.getLogger(__name__)

SCAN_ID_RE = re.compile(r"^[0-9]{1,18}$")
USER_RE = re.compile(r"^([0-9]+):([0-9]+)$")
OUTPUT_NAME = "semgrep.json"
# Sample Semgrep output for the fake runner. The folder is called "fixtures", but Django's loaddata does not use this file.
FAKE_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "semgrep_sample.json"


class ToolError(Exception):
    """A refusal or a bad output file. .code is the short SD-TOOL-* code."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ToolRunResult:
    ok: bool
    exit_code: int | None = None
    timed_out: bool = False
    oom_killed: bool = False
    output_path: Path | None = None
    error_code: str = ""
    error_message: str = ""


def _fail(code, message, **fields):
    """A failed result. The message is safe to show, so it never contains server paths."""
    logger.warning("tool run failed %s: %s", code, message)
    return ToolRunResult(ok=False, error_code=code,
                         error_message=f"Scan failed ({code}). {message}", **fields)


def _check_tool(rule):
    if getattr(rule, "tool", None) != "semgrep":
        raise ToolError("SD-TOOL-UNSUPPORTED", "This tool is not supported yet.")


def _check_config(rule):
    _check_tool(rule)
    match = USER_RE.match(settings.TOOL_RUN_USER)
    if not match or int(match.group(1)) == 0:
        raise ToolError("SD-TOOL-CONFIG",
                        "TOOL_RUN_USER must be a non-root 'uid:gid', for example 1000:1000.")
    rules_file = Path(settings.SEMGREP_RULES_PATH).resolve()
    if not rules_file.is_file():
        raise ToolError("SD-TOOL-CONFIG",
                        "The Semgrep rules file is missing. Ask an administrator to add infra/semgrep/p-default.yml.")
    return rules_file


def _check_workdir(workdir):
    """The only place a caller-supplied path is accepted."""
    root = Path(settings.SCAN_WORKSPACE).resolve()
    resolved = Path(workdir).resolve()
    if not resolved.is_relative_to(root) or resolved.parent != root:
        raise ToolError("SD-TOOL-PATH", "The scan folder is outside the scan workspace.")
    if not SCAN_ID_RE.match(resolved.name):
        raise ToolError("SD-TOOL-SCANID", "The scan id is not valid.")
    code_dir, out_dir = resolved / "code", resolved / "out"
    if code_dir.is_symlink() or out_dir.is_symlink() or not code_dir.is_dir():
        raise ToolError("SD-TOOL-PATH", "The scan folders are not set up correctly.")
    return code_dir, out_dir


def _prepare_out_dir(out_dir, share_with_tool_user=True):
    """Fresh out/ every run, so an old semgrep.json can never be mistaken for a new result."""
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(mode=0o770)
    if os.name != "posix":
        return
    out_dir.chmod(0o770)  # mkdir's mode is cut by the umask, so set it again
    if not share_with_tool_user:
        return
    uid, gid = (int(n) for n in settings.TOOL_RUN_USER.split(":"))
    if out_dir.stat().st_uid != uid:
        try:
            os.chown(out_dir, uid, gid)
        except PermissionError:
            raise ToolError(
                "SD-TOOL-CONFIG",
                "The worker cannot give the tool user access to the output folder. "
                "Run the worker as the tool user, or set TOOL_RUN_USER to the worker's uid:gid.")


def _semgrep_container_kwargs(code_dir, rules_file, out_dir, scan_id):
    """Every Docker option in one place. The command is constants only; three mounts, nothing else."""
    return dict(
        image=settings.SEMGREP_IMAGE,
        command=["semgrep", "scan", "--config", "/rules/p-default.yml",
                 "--metrics=off", "--disable-version-check",   # the version check is mandatory offline
                 "--json", "--output", f"/out/{OUTPUT_NAME}", "/src/target"],
        network_mode="none",
        read_only=True,
        tmpfs={"/tmp": ""},
        environment={"HOME": "/tmp"},
        cap_drop=["ALL"],
        security_opt=["no-new-privileges"],
        user=settings.TOOL_RUN_USER,
        mem_limit=settings.TOOL_MEMORY_LIMIT,
        memswap_limit=settings.TOOL_MEMORY_LIMIT,   # same as mem_limit: no swap
        nano_cpus=int(settings.TOOL_CPUS * 1_000_000_000),
        pids_limit=settings.TOOL_PIDS_LIMIT,
        volumes={
            str(code_dir): {"bind": "/src/target", "mode": "ro"},
            str(rules_file): {"bind": "/rules/p-default.yml", "mode": "ro"},
            str(out_dir): {"bind": "/out", "mode": "rw"},
        },
        labels={"securedeploy": "tool-run", "securedeploy.scan": scan_id},
    )


def _read_output_bytes(path):
    """Safely read a tool output file as untrusted bytes. Shared by the JSON and JSON-lines readers."""
    path = Path(path)
    limit = settings.MAX_TOOL_OUTPUT_BYTES
    try:
        info = path.lstat()   # lstat does not follow symlinks
    except FileNotFoundError:
        raise ToolError("SD-TOOL-OUTPUT-MISSING", "The tool finished but wrote no result file.")
    if not stat.S_ISREG(info.st_mode):
        raise ToolError("SD-TOOL-OUTPUT-UNSAFE", "The tool result is not a regular file.")
    if info.st_size > limit:
        raise ToolError("SD-TOOL-OUTPUT-SIZE", "The tool result is too large.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise ToolError("SD-TOOL-OUTPUT-UNSAFE", "The tool result cannot be opened safely.")
    with os.fdopen(fd, "rb") as f:
        try:
            data = f.read(limit + 1)
        except OSError:
            raise ToolError("SD-TOOL-OUTPUT-UNSAFE", "The tool result cannot be read safely.")
    if len(data) > limit:
        raise ToolError("SD-TOOL-OUTPUT-SIZE", "The tool result is too large.")
    return data


def read_json_output(path):
    """Read the tool's JSON as untrusted data. The parser step reuses this."""
    data = _read_output_bytes(path)
    try:
        parsed = json.loads(data)
    except (ValueError, RecursionError):
        raise ToolError("SD-TOOL-OUTPUT-JSON", "The tool result is not valid JSON.")
    if not isinstance(parsed, dict):
        raise ToolError("SD-TOOL-OUTPUT-JSON", "The tool result is not valid JSON.")
    return parsed


def read_jsonl_output(path):
    """Read a JSON-lines file (one object per line) as untrusted data.

    Returns (objects, errors). A bad line is reported by number only, never by content.
    Past MAX_TOOL_OUTPUT_LINES the read stops and reports TooManyLines.
    """
    data = _read_output_bytes(path)
    cap = settings.MAX_TOOL_OUTPUT_LINES
    lines = data.split(b"\n", cap)   # the cap is applied before splitting, so memory stays bounded
    too_many = len(lines) > cap and lines[cap].strip() != b""
    objects, errors = [], []
    for number, raw in enumerate(lines[:cap], start=1):
        if not raw.strip():
            continue
        try:
            value = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):   # UnicodeDecodeError is a ValueError
            errors.append({"type": "InvalidLine", "line": number})
            continue
        if isinstance(value, dict):
            objects.append(value)
        else:
            errors.append({"type": "InvalidLine", "line": number})
    if too_many:
        errors.append({"type": "TooManyLines", "line": cap})
    return objects, errors


def read_text_output(path):
    """Read a plain-text output file (for example ClamAV) as untrusted data.

    Returns (lines, errors). Blank lines are skipped. Errors hold a type and a line number, never content:
    TooManyLines (the read stopped at MAX_TOOL_OUTPUT_LINES) and LineTooLong (that line was dropped).
    The caller must treat any error as an incomplete result, never as "clean".
    """
    data = _read_output_bytes(path).replace(b"\x00", b"")
    cap = settings.MAX_TOOL_OUTPUT_LINES
    max_bytes = settings.MAX_TOOL_OUTPUT_LINE_BYTES
    pieces = data.split(b"\n", cap)   # the cap is applied before splitting, so memory stays bounded
    too_many = len(pieces) > cap and pieces[cap].strip() != b""
    lines, errors = [], []
    for number, raw in enumerate(pieces[:cap], start=1):
        raw = raw.removesuffix(b"\r")
        if len(raw) > max_bytes:   # bytes, checked before decoding
            errors.append({"type": "LineTooLong", "line": number})
            continue
        if not raw.strip():
            continue
        lines.append(raw.decode("utf-8", "replace"))
    if too_many:
        errors.append({"type": "TooManyLines", "line": cap})
    return lines, errors


def _effective_timeout(rule):
    wanted = getattr(rule, "timeout_seconds", None) or settings.TOOL_TIMEOUT_SECONDS
    # Celery stops the whole task at its soft limit, so stay below it and leave time to clean up
    ceiling = getattr(settings, "CELERY_TASK_SOFT_TIME_LIMIT", 600) - 30
    if wanted > ceiling:
        logger.warning("tool timeout %ss is above the Celery limit, using %ss", wanted, ceiling)
    return min(wanted, ceiling)


def _remove(container):
    try:
        container.remove(force=True)   # force also kills a container that is still running
    except (DockerException, requests.exceptions.RequestException):
        logger.warning("could not remove tool container")


def _remove_leftovers(client, scan_id):
    """Remove containers of an earlier try of this scan (worker killed, task re-queued)."""
    for old in client.containers.list(all=True, filters={"label": f"securedeploy.scan={scan_id}"}):
        _remove(old)


def _log_tail(container, lines=20):
    """Server log only. Container output is untrusted, so repr() escapes control characters."""
    try:
        text = container.logs(tail=lines, stdout=True, stderr=True).decode("utf-8", "replace")
    except (DockerException, requests.exceptions.RequestException):
        return
    logger.warning("tool container output (last %s lines): %r", lines, text[-4000:])


def _wait_and_check(container, timeout, out_dir):
    """Wait for the container, then check HOW it ended before the output file is looked at."""
    timed_out = False
    try:
        container.wait(timeout=timeout)
    except (requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError):
        # The SDK raises one of these when the wait times out. Not RequestException: Docker's
        # APIError is one too, and an API error is a Docker failure, not a timeout.
        container.reload()
        if container.status == "running":
            timed_out = True
            try:
                container.kill()
            except (DockerException, requests.exceptions.RequestException):
                logger.warning("could not kill timed-out container")
    container.reload()
    state = container.attrs["State"]

    exit_code, oom = state.get("ExitCode"), bool(state.get("OOMKilled"))
    seen = dict(exit_code=exit_code, timed_out=timed_out, oom_killed=oom)
    if oom or timed_out or exit_code != 0:
        _log_tail(container)
    if oom:
        return _fail("SD-TOOL-OOM", "The scan ran out of memory and was stopped.", **seen)
    if timed_out:
        return _fail("SD-TOOL-TIMEOUT", f"The scan took longer than {timeout} seconds and was stopped.", **seen)
    if exit_code == 137:
        return _fail("SD-TOOL-KILLED", "The scan was killed before it finished.", **seen)
    if exit_code != 0:
        return _fail("SD-TOOL-EXIT", f"The scan tool stopped with an error (exit code {exit_code}).", **seen)

    output = out_dir / OUTPUT_NAME
    try:
        read_json_output(output)   # only a check here; the parser step reads it again
    except ToolError as exc:
        _log_tail(container)
        return _fail(exc.code, exc.message, **seen)
    return ToolRunResult(ok=True, exit_code=0, output_path=output)


def run_tool_container(rule, workdir):
    """Run the tool for one scan folder. Returns a ToolRunResult; never raises for Docker problems."""
    try:
        rules_file = _check_config(rule)
        code_dir, out_dir = _check_workdir(workdir)
    except ToolError as exc:
        return _fail(exc.code, exc.message)

    scan_id = out_dir.parent.name          # digits only, checked in _check_workdir
    timeout = _effective_timeout(rule)
    container = None
    try:
        client = docker.from_env()
        _remove_leftovers(client, scan_id)  # first: an old container may still write into out/
        _prepare_out_dir(out_dir)
        # create(), not run(): a missing image must fail here, never be pulled at scan time
        container = client.containers.create(
            **_semgrep_container_kwargs(code_dir, rules_file, out_dir, scan_id))
        container.start()
        return _wait_and_check(container, timeout, out_dir)
    except ToolError as exc:
        return _fail(exc.code, exc.message)
    except ImageNotFound:
        return _fail("SD-TOOL-IMAGE", "The scanner image is not installed on this server.")
    except (DockerException, requests.exceptions.RequestException):
        logger.exception("docker error during the tool run")
        return _fail("SD-TOOL-DOCKER", "Docker is not available or stopped working during the scan.")
    except OSError:
        logger.exception("could not prepare the scan folders")
        return _fail("SD-TOOL-CONFIG", "The scan folders could not be prepared.")
    finally:
        if container is not None:
            _remove(container)


def run_tool(rule, workdir):
    """The one entry point for run_scan: real container or fake, chosen by SCAN_RUNNER."""
    runner = settings.SCAN_RUNNER
    if runner == "docker":
        return run_tool_container(rule, workdir)
    if runner != "fake":
        return _fail("SD-TOOL-CONFIG", "SCAN_RUNNER must be 'fake' or 'docker'.")
    if not settings.DEBUG and not settings.ALLOW_FAKE_RUNNER:
        return _fail("SD-TOOL-CONFIG",
                     "The fake scan runner is disabled on this server. Set SCAN_RUNNER=docker.")
    return _run_fake(rule, workdir)


def _run_fake(rule, workdir):
    """Copy the sample output into out/ and check it like a real result. Never touches Docker."""
    try:
        _check_tool(rule)
        _, out_dir = _check_workdir(workdir)
        _prepare_out_dir(out_dir, share_with_tool_user=False)
        output = out_dir / OUTPUT_NAME
        try:
            shutil.copyfile(FAKE_FIXTURE, output)
        except FileNotFoundError:
            raise ToolError("SD-TOOL-CONFIG", "The sample scan file is missing.")
        read_json_output(output)
    except ToolError as exc:
        return _fail(exc.code, exc.message)
    except OSError:
        logger.exception("fake runner could not prepare the scan folders")
        return _fail("SD-TOOL-CONFIG", "The scan folders could not be prepared.")
    logger.warning("FAKE runner used: sample findings, no scanner was run")
    return ToolRunResult(ok=True, exit_code=0, output_path=output)
