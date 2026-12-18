# Scan sandbox

Every scanner (Semgrep, TruffleHog, Trivy, ClamAV) runs in its own Docker container, started by the Celery worker through `main_app/tool_runner.py`. The uploaded code is untrusted, and so is every tool, so all four get the same locked-down options from one function, `_sandbox_kwargs`.

## Sandbox options

| Option | Value | Why |
| --- | --- | --- |
| No network | `network_mode="none"` | Uploaded code or a compromised tool cannot send data out or download anything. Only the loopback interface exists. |
| Read-only root | `read_only=True` | The tool cannot change its own image files or leave anything behind. |
| Read-only code | `/src/target` mounted `ro` | The tool reads the project but cannot change it. |
| Writable `/tmp` | `tmpfs={"/tmp": ""}`, `HOME=/tmp` | Tools that need scratch space get it in memory. It disappears with the container. |
| Writable `/out` only | `out/` mounted `rw` | The one place a tool writes its result file. The worker deletes it before each run and checks the file before reading it (regular file, no symlink, size cap). |
| No capabilities | `cap_drop=["ALL"]` | Even root-level kernel privileges such as changing file owners or binding raw sockets are removed. |
| No privilege gain | `security_opt=["no-new-privileges"]` | A setuid binary in the image cannot raise the process's privileges. |
| Non-root user | `user=TOOL_RUN_USER` (default `1000:1000`) | The tool never runs as root. The worker refuses uid `0`. |
| Memory | `mem_limit` = `memswap_limit` (per tool, see below) | A huge project or a memory bomb is killed (`SD-TOOL-OOM`) instead of hurting the server. No swap. |
| CPU | `nano_cpus` from `TOOL_CPUS` (default `2`) | One scan cannot take every core. |
| Processes | `pids_limit=TOOL_PIDS_LIMIT` (default `128`) | Stops fork bombs. |
| Labels | `securedeploy=tool-run`, `securedeploy.scan=<id>` | Leftover containers are found and removed: per scan before each tool run, and all of them when the worker starts. |
| No pulls | `containers.create()`, never `run()` | A missing image fails with `SD-TOOL-IMAGE` instead of being downloaded at scan time. |
| Preloaded tool data | Trivy database and ClamAV signatures mounted `ro` | Downloaded once by an administrator (README, "Tool data setup"). Missing data fails with `SD-TOOL-DATA` before any container starts. |
| Fixed commands | constants in `TOOLS` | No user input or `ScanRule.config` value ever reaches a container command line. |

Each tool's time limit is the rule's `timeout_seconds` (or `TOOL_TIMEOUT_SECONDS`, default 300), capped at the Celery soft limit minus 30 seconds (600 − 30). A tool that runs longer is killed (`SD-TOOL-TIMEOUT`). All tools of one scan share the Celery budget (soft 600 s, hard 660 s).

## Per tool

| Tool | Image setting (default) | Memory setting (default) | Accepted exit codes | Output file | Data mount | Scan time (Juice Shop) | Peak memory |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Semgrep | `SEMGREP_IMAGE` (pinned digest) | `TOOL_MEMORY_LIMIT` (`4g`) | 0 | `semgrep.json` | `SEMGREP_RULES_PATH` → `/rules/p-default.yml` | ~40 s | ~0.9 GB |
| TruffleHog | `TRUFFLEHOG_IMAGE` (`trufflesecurity/trufflehog:3.94.1`) | `TRUFFLEHOG_MEMORY_LIMIT` (`1g`) | 0 | `trufflehog.jsonl` (shell redirect, capped by `ulimit -f`) | none | ~9 s | ~0.3 GB |
| Trivy | `TRIVY_IMAGE` (`aquasec/trivy:0.77.0`) | `TRIVY_MEMORY_LIMIT` (`2g`) | 0 | `trivy.json` | `TRIVY_CACHE_PATH` → `/trivy-cache` | ~8 s | ~0.15 GB |
| ClamAV | `CLAMAV_IMAGE` (`clamav/clamav:1.5.5`) | `CLAMAV_MEMORY_LIMIT` (`2g`) | 0, 1 (1 = virus found) | `clamav.log` (`--log`) | `CLAMAV_DB_PATH` → `/clamav-db` | ~31 s | ~1.0 GB |

Measured Dec 18 in WSL on the OWASP Juice Shop source (1501 files after skipping), one tool at a time with `run_tool_container`. Times include ~2 s of Django shell start-up; memory was sampled once a second with `docker stats`, so short runs may peak a little higher. All four tools together take about 90 s, well inside the 600 s Celery soft limit.

Note: on this machine Docker's VM has 3.8 GiB, so Semgrep's 4g limit is effectively the VM size.

## Time budget

The tools of one scan run one after another inside one Celery task (soft limit 600 s), so their timeouts share that budget. The seeded timeouts (`seed_scan_rules`):

| Tool | Levels | Timeout | Measured (Juice Shop) |
| --- | --- | --- | --- |
| Semgrep | Basic, Advanced | 200 s | ~40 s |
| TruffleHog | Basic, Advanced | 60 s | ~9 s |
| Trivy | Advanced | 90 s | ~8 s |
| ClamAV | Advanced | 120 s | ~31 s |

Advanced adds up to 470 s (Basic 260 s). That leaves ~130 s of the 600 s for extraction, saving findings and the PDF. Each timeout is still several times the measured time, so a bigger project has room. A test checks that the enabled Advanced timeouts stay below the soft limit.

## Checking the sandbox

`sandbox_check` starts one probe container per tool, with exactly the runner's options. Only the command is replaced, by a small shell script that reports what the container sees. Run it after setting up a server, after changing an image tag, and after upgrading Docker.

```bash
cd backend
SCAN_RUNNER=docker python manage.py sandbox_check
```

```
tool        non-root  no network  no caps  no-new-privs  code ro  root ro  tmp/out rw  result
semgrep     yes       yes         yes      yes           yes      yes      yes         PASS
trufflehog  yes       yes         yes      yes           yes      yes      yes         PASS
trivy       yes       yes         yes      yes           yes      yes      yes         PASS
clamav      yes       yes         yes      yes           yes      yes      yes         PASS
```

| Column | Passes when |
| --- | --- |
| non-root | the user id is not `0` |
| no network | `/proc/net/dev` lists only `lo` |
| no caps | `CapEff` is `0000000000000000` |
| no-new-privs | `NoNewPrivs` is `1` |
| code ro | writing to `/src/target` fails |
| root ro | writing to `/` fails |
| tmp/out rw | writing to `/tmp` and `/out` works |

The command exits with code 1 if any tool fails. `FAIL (image not installed)` means the image is missing; it is never pulled. `FAIL (SD-TOOL-DATA)` means the tool data is not set up. With `SCAN_RUNNER=fake` the command is skipped.
