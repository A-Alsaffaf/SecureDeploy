"""Check that every tool image really runs inside the sandbox (issue #35).

For each tool, a probe container gets exactly the runner's Docker options; only the
entrypoint and command are replaced by a constant shell script that reports what it sees.
"""
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace

import docker
import requests
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from docker.errors import DockerException, ImageNotFound

from main_app.tool_runner import (TOOLS, ToolError, _check_config, _prepare_out_dir,
                                  _read_output_bytes, _remove, _sandbox_kwargs)

PROBE_FILE = "probe.txt"
# Shell builtins only (plus sh itself), so it works in every image. Writes its report to /out.
PROBE_SCRIPT = (
    "w() { if (: > \"$1/.sd-probe\") 2>/dev/null; then echo \"write $1 ok\"; "
    "else echo \"write $1 denied\"; fi; }; "
    "{ while IFS= read -r line; do case \"$line\" in Uid:*|CapEff:*|NoNewPrivs:*) echo \"$line\";; esac; "
    "done < /proc/self/status; "
    "while IFS= read -r line; do case \"$line\" in *:*) echo \"if ${line%%:*}\";; esac; done < /proc/net/dev; "
    "w /src/target; w /; w /tmp; w /out; } > /out/" + PROBE_FILE
)
CHECKS = ("non-root", "no network", "no caps", "no-new-privs", "code ro", "root ro", "tmp/out rw")
WAIT_SECONDS = 60


def parse_probe(text):
    """Probe report -> {check: True/False}. The text comes from the container: untrusted, never printed."""
    fields, interfaces, writes = {}, set(), {}
    for line in text.splitlines():
        if line.startswith("if "):
            interfaces.add(line[3:].strip())
        elif line.startswith("write "):
            parts = line.split()
            if len(parts) == 3:
                writes[parts[1]] = parts[2]
        elif ":" in line:
            key, _, value = line.partition(":")
            fields[key] = value.split()
    uids = fields.get("Uid", [])
    return {
        "non-root": bool(uids) and all(u != "0" for u in uids),
        "no network": interfaces == {"lo"},
        "no caps": fields.get("CapEff") == ["0000000000000000"],
        "no-new-privs": fields.get("NoNewPrivs") == ["1"],
        "code ro": writes.get("/src/target") == "denied",
        "root ro": writes.get("/") == "denied",
        "tmp/out rw": writes.get("/tmp") == "ok" and writes.get("/out") == "ok",
    }


def probe_tool(client, name):
    """Returns ({check: bool}, problem). problem is a short fixed text, or "" when the probe ran."""
    try:
        spec, extra_mounts = _check_config(SimpleNamespace(tool=name))
    except ToolError as exc:
        return {}, exc.code

    workspace = Path(settings.SCAN_WORKSPACE)
    workspace.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="sandbox-check-", dir=workspace))
    container = None
    try:
        code_dir, out_dir = tmp / "code", tmp / "out"
        code_dir.mkdir()
        (code_dir / "app.py").write_text("x = 1\n")
        code_dir.chmod(0o777)   # so a denied write proves the read-only mount, not file permissions
        _prepare_out_dir(out_dir)
        kwargs = _sandbox_kwargs(spec, extra_mounts, code_dir, out_dir, "sandbox-check")
        kwargs.update(entrypoint=["sh", "-c"], command=[PROBE_SCRIPT])
        container = client.containers.create(**kwargs)   # create(), never run(): nothing is pulled
        container.start()
        container.wait(timeout=WAIT_SECONDS)
        text = _read_output_bytes(out_dir / PROBE_FILE).decode("utf-8", "replace")
        return parse_probe(text), ""
    except ImageNotFound:
        return {}, "image not installed"
    except ToolError as exc:   # no probe report (SD-TOOL-OUTPUT-*) or out/ not shareable (SD-TOOL-CONFIG)
        return {}, exc.code
    except (DockerException, requests.exceptions.RequestException):
        return {}, "docker error or timeout"
    finally:
        if container is not None:
            _remove(container)
        shutil.rmtree(tmp, ignore_errors=True)


class Command(BaseCommand):
    help = "Run a probe in every tool image with the runner's sandbox options and report the result."

    def handle(self, *args, **options):
        if settings.SCAN_RUNNER != "docker":
            self.stdout.write("Skipped: SCAN_RUNNER is not 'docker', so no tool container is used.")
            return
        try:
            client = docker.from_env()
        except (DockerException, requests.exceptions.RequestException):
            raise CommandError("Docker is not available.")

        widths = [12] + [len(c) + 2 for c in CHECKS]
        self.stdout.write("".join(h.ljust(w) for h, w in zip(("tool",) + CHECKS, widths)) + "result")
        failed = False
        for name in TOOLS:
            checks, problem = probe_tool(client, name)
            ok = not problem and all(checks.values())
            failed |= not ok
            cells = [name] + [("-" if problem else "yes" if checks[c] else "NO") for c in CHECKS]
            result = "PASS" if ok else f"FAIL ({problem})" if problem else "FAIL"
            self.stdout.write("".join(c.ljust(w) for c, w in zip(cells, widths)) + result)
        if failed:
            raise CommandError("At least one tool failed the sandbox check.")
