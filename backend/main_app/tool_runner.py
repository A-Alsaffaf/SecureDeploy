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


@dataclass(frozen=True)
class Mount:
    """A read-only host path that a tool needs. The host path comes from a setting."""
    setting: str
    bind: str
    kind: str            # "file" or "dir"
    missing_message: str
    code: str = "SD-TOOL-CONFIG"
    marker: str = ""     # a glob that must match inside a dir, so an empty folder counts as missing


@dataclass(frozen=True)
class ToolSpec:
    """Everything that differs between tools. The sandbox options are shared (_sandbox_kwargs)."""
    image_setting: str
    command: tuple
    output_name: str
    memory_setting: str
    reader: str = "json"            # "json", "jsonl" or "text": how the output file is checked
    entrypoint: tuple | None = None
    mounts: tuple = ()
    ok_exit_codes: tuple = (0,)
    fake_fixture: str = ""          # file in fixtures/ for the fake runner; Semgrep uses FAKE_FIXTURE


# TruffleHog and ClamAV print to stdout, so each one writes its own file in /out:
# TruffleHog through a shell redirect, ClamAV through its --log option. Never read container logs.
# ulimit -f caps the redirect (512-byte blocks in some shells, 1024 in others: 50 to 100 MiB), and
# the shell exits non-zero if the cap cannot be set, so a tool never runs without it.
# clamscan is the entrypoint because the image's start script is not meant for a read-only, non-root run.
TOOLS = {
    "semgrep": ToolSpec(
        image_setting="SEMGREP_IMAGE",
        command=("semgrep", "scan", "--config", "/rules/p-default.yml",
                 "--metrics=off", "--disable-version-check",   # the version check is mandatory offline
                 "--json", "--output", f"/out/{OUTPUT_NAME}", "/src/target"),
        output_name=OUTPUT_NAME,
        memory_setting="TOOL_MEMORY_LIMIT",
        mounts=(Mount("SEMGREP_RULES_PATH", "/rules/p-default.yml", "file",
                      "The Semgrep rules file is missing. Ask an administrator to add infra/semgrep/p-default.yml."),),
    ),
    "trufflehog": ToolSpec(
        image_setting="TRUFFLEHOG_IMAGE",
        entrypoint=("sh", "-c"),
        command=("ulimit -f 102400 && exec /usr/bin/trufflehog filesystem /src/target "
                 "--json --no-verification --no-update > /out/trufflehog.jsonl",),
        output_name="trufflehog.jsonl",
        memory_setting="TRUFFLEHOG_MEMORY_LIMIT",
        reader="jsonl",
        fake_fixture="trufflehog_sample.jsonl",
    ),
    "trivy": ToolSpec(
        image_setting="TRIVY_IMAGE",
        command=("fs", "--scanners", "vuln,misconfig,secret", "--format", "json",
                 "--output", "/out/trivy.json", "--cache-dir", "/trivy-cache",
                 "--cache-backend", "memory",   # the mounted cache is read-only
                 "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--offline-scan",
                 "/src/target"),
        output_name="trivy.json",
        memory_setting="TRIVY_MEMORY_LIMIT",
        mounts=(Mount("TRIVY_CACHE_PATH", "/trivy-cache", "dir",
                      "The Trivy database is not installed on this server. Ask an administrator to run the tool data setup.",
                      code="SD-TOOL-DATA", marker="db/trivy.db"),),
        fake_fixture="trivy_sample.json",
    ),
    "clamav": ToolSpec(
        image_setting="CLAMAV_IMAGE",
        entrypoint=("clamscan",),
        command=("-r", "-i", "--database=/clamav-db", "--log=/out/clamav.log", "/src/target"),
        output_name="clamav.log",
        memory_setting="CLAMAV_MEMORY_LIMIT",
        reader="text",
        mounts=(Mount("CLAMAV_DB_PATH", "/clamav-db", "dir",
                      "The ClamAV signatures are not installed on this server. Ask an administrator to run the tool data setup.",
                      code="SD-TOOL-DATA", marker="main.c[vl]d"),),
        ok_exit_codes=(0, 1),   # 1 = a virus was found, which is a finished scan
        fake_fixture="clamav_sample.txt",
    ),
}


def _check_tool(rule):
    """Return the settings of the rule's tool, or refuse a tool we do not run."""
    spec = TOOLS.get(getattr(rule, "tool", None))
    if spec is None:
        raise ToolError("SD-TOOL-UNSUPPORTED", "This tool is not supported yet.")
    return spec


def _check_config(rule):
    """Returns (spec, {host path: bind path}) for the tool's extra read-only mounts."""
    spec = _check_tool(rule)
    match = USER_RE.match(settings.TOOL_RUN_USER)
    if not match or int(match.group(1)) == 0:
        raise ToolError("SD-TOOL-CONFIG",
                        "TOOL_RUN_USER must be a non-root 'uid:gid', for example 1000:1000.")
    extra = {}
    for mount in spec.mounts:
        host = Path(getattr(settings, mount.setting)).resolve()
        found = host.is_file() if mount.kind == "file" else host.is_dir()
        if found and mount.marker:
            found = any(host.glob(mount.marker))
        if not found:
            raise ToolError(mount.code, mount.missing_message)
        extra[str(host)] = mount.bind
    return spec, extra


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


def _sandbox_kwargs(spec, extra_mounts, code_dir, out_dir, scan_id):
    """Every Docker option in one place, for every tool. The command is constants only."""
    volumes = {str(code_dir): {"bind": "/src/target", "mode": "ro"}}
    volumes.update({host: {"bind": bind, "mode": "ro"} for host, bind in extra_mounts.items()})
    volumes[str(out_dir)] = {"bind": "/out", "mode": "rw"}
    memory = getattr(settings, spec.memory_setting)
    return dict(
        image=getattr(settings, spec.image_setting),
        command=list(spec.command),
        entrypoint=list(spec.entrypoint) if spec.entrypoint else None,
        network_mode="none",
        read_only=True,
        tmpfs={"/tmp": ""},
        environment={"HOME": "/tmp"},
        cap_drop=["ALL"],
        security_opt=["no-new-privileges"],
        user=settings.TOOL_RUN_USER,
        mem_limit=memory,
        memswap_limit=memory,   # same as mem_limit: no swap
        nano_cpus=int(settings.TOOL_CPUS * 1_000_000_000),
        pids_limit=settings.TOOL_PIDS_LIMIT,
        volumes=volumes,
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


def _check_output(spec, path):
    """Same safety checks for every tool (regular file, no symlink, size cap). Parsers read it again."""
    if spec.reader == "json":
        read_json_output(path)
    else:
        _read_output_bytes(path)   # jsonl and text: bad lines are the parser's business, not a failed run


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


def remove_tool_containers():
    """Remove every tool container, of any scan. Returns how many were found."""
    client = docker.from_env()
    old = client.containers.list(all=True, filters={"label": "securedeploy=tool-run"})
    for container in old:
        _remove(container)
    return len(old)


def _log_tail(container, lines=20):
    """Server log only. Container output is untrusted, so repr() escapes control characters."""
    try:
        text = container.logs(tail=lines, stdout=True, stderr=True).decode("utf-8", "replace")
    except (DockerException, requests.exceptions.RequestException):
        return
    logger.warning("tool container output (last %s lines): %r", lines, text[-4000:])


def _wait_and_check(container, timeout, out_dir, spec):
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
    if oom or timed_out or exit_code not in spec.ok_exit_codes:
        _log_tail(container)
    if oom:
        return _fail("SD-TOOL-OOM", "The scan ran out of memory and was stopped.", **seen)
    if timed_out:
        return _fail("SD-TOOL-TIMEOUT", f"The scan took longer than {timeout} seconds and was stopped.", **seen)
    if exit_code == 137:
        return _fail("SD-TOOL-KILLED", "The scan was killed before it finished.", **seen)
    if exit_code not in spec.ok_exit_codes:
        return _fail("SD-TOOL-EXIT", f"The scan tool stopped with an error (exit code {exit_code}).", **seen)

    output = out_dir / spec.output_name
    try:
        _check_output(spec, output)   # only a check here; the parser step reads it again
    except ToolError as exc:
        _log_tail(container)
        return _fail(exc.code, exc.message, **seen)
    return ToolRunResult(ok=True, exit_code=exit_code, output_path=output)


def run_tool_container(rule, workdir):
    """Run the tool for one scan folder. Returns a ToolRunResult; never raises for Docker problems."""
    try:
        spec, extra_mounts = _check_config(rule)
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
            **_sandbox_kwargs(spec, extra_mounts, code_dir, out_dir, scan_id))
        container.start()
        return _wait_and_check(container, timeout, out_dir, spec)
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
        spec = _check_tool(rule)
        _, out_dir = _check_workdir(workdir)
        _prepare_out_dir(out_dir, share_with_tool_user=False)
        output = out_dir / spec.output_name
        sample = FAKE_FIXTURE.parent / spec.fake_fixture if spec.fake_fixture else FAKE_FIXTURE
        try:
            shutil.copyfile(sample, output)
        except FileNotFoundError:
            raise ToolError("SD-TOOL-CONFIG", "The sample scan file is missing.")
        _check_output(spec, output)
    except ToolError as exc:
        return _fail(exc.code, exc.message)
    except OSError:
        logger.exception("fake runner could not prepare the scan folders")
        return _fail("SD-TOOL-CONFIG", "The scan folders could not be prepared.")
    logger.warning("FAKE runner used: sample findings, no scanner was run")
    return ToolRunResult(ok=True, exit_code=0, output_path=output)
