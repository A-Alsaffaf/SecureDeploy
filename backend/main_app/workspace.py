"""Safe ZIP extraction into the scan workspace (issue #31, piece 1).

An uploaded ZIP is untrusted. This module is the guard between the upload and
the scanners: it checks the archive, extracts only what is safe and small
enough, and removes the workspace again when the scan ends.

Layout on disk:  SCAN_WORKSPACE/<scan id>/code/   <- the extracted project
"""
import logging
import re
import shutil
import struct
import unicodedata
import zipfile
import zlib
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from django.conf import settings

logger = logging.getLogger(__name__)

CHUNK = 64 * 1024  # copy size: we read and write 64 KB at a time
MB = 1024 * 1024

# Defaults can be overridden in settings.py (SCAN_MAX_FILES, ...).
DEFAULT_LIMITS = {
    "SCAN_MAX_UPLOAD_BYTES": 150 * MB,   # the .zip file itself
    "SCAN_MAX_ENTRIES": 200_000,         # everything listed in the ZIP
    "SCAN_MAX_FILES": 25_000,            # files kept after the ignore rules
    "SCAN_MAX_TOTAL_BYTES": 500 * MB,    # kept files only
    "SCAN_MAX_FILE_BYTES": 100 * MB,     # a bigger single file is skipped, not rejected
    "SCAN_MAX_RATIO": 100,               # uncompressed : compressed
    "SCAN_RATIO_FLOOR_BYTES": 10 * MB,   # ratio only checked above this size
}

# Folders we never write to disk, whatever is next to them. __MACOSX is stored lowercase.
ALWAYS_IGNORED = {"node_modules", "__pycache__", "site-packages", ".tox", ".gradle", ".venv", "__macosx", ".git"}
PROJECT_FILE_EXTS = (".csproj", ".fsproj", ".vbproj")
COVERAGE_MAX_ROWS = 100  # more ignored folders than this are summed into one "other" row
ARCHIVE_SUFFIXES = (".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz")

_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_UNSUPPORTED_SIGNATURES = (b"Rar!", b"7z\xbc\xaf")


class UnsafeArchiveError(Exception):
    """The upload cannot be scanned. str(exc) is safe to show; .code is the short SD-ZIP-* code."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


@dataclass
class ExtractResult:
    code_dir: Path
    files: int
    bytes: int
    skipped: int      # files left out by the ignore rules
    coverage: dict    # plain JSON data, later saved in Scan.tool_runs


def _limit(name):
    return getattr(settings, name, DEFAULT_LIMITS[name])


def _clean(name, limit=80):
    # Cc/Cf = control, invisible and bidi-override characters; Zl/Zp = line and paragraph separators.
    text = "".join("?" if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c for c in name)
    if len(text) > limit:
        ext = PurePosixPath(text).suffix[:12]
        text = text[: limit - len(ext) - 3] + "..." + ext
    return text


def _display_name(name):
    return f"'{_clean(name)}'"


def _fail(code, problem, fix, names=()):
    """Build the error. Names are attacker-controlled: logged with repr(), shown cleaned."""
    names = list(names)[:3]
    logger.warning("extract rejected %s: %r", code, names)
    examples = ""
    if names:
        examples = " For example " + ", ".join(_display_name(n) for n in names) + "."
    return UnsafeArchiveError(
        code,
        f"Upload rejected ({code}). {problem}{examples} Nothing was extracted or scanned. Fix: {fix}",
    )


def workspace_path(scan_id):
    return Path(settings.SCAN_WORKSPACE) / str(int(scan_id))


def cleanup_workspace(scan_id):
    """Delete the whole scan workspace. Safe to call when it does not exist."""
    shutil.rmtree(workspace_path(scan_id), ignore_errors=True)


def _check_upload_size(zip_path):
    size = Path(zip_path).stat().st_size
    max_upload = _limit("SCAN_MAX_UPLOAD_BYTES")
    if size > max_upload:
        raise _fail("SD-ZIP-UPLOAD-SIZE",
                    f"The ZIP file is {size // MB} MB and the limit is {max_upload // MB} MB.",
                    "remove build output, dependencies and large media files, then upload again.")
    return size


def _check_signature(zip_path):
    with open(zip_path, "rb") as f:
        head = f.read(8)
    if head.startswith(_UNSUPPORTED_SIGNATURES):
        raise _fail("SD-ZIP-UNSUPPORTED", "Only ZIP files are supported for now.",
                    "create a .zip file from your project and upload that.")
    if not head.startswith(b"PK\x03\x04"):
        raise _fail("SD-ZIP-INVALID", "The upload is not a valid ZIP file.",
                    "create the ZIP again with your system's zip tool.")


def _check_entry_count(zip_path):
    """Read the entry count from the end of the file, before the whole list is parsed."""
    with open(zip_path, "rb") as f:
        f.seek(0, 2)
        end = f.tell()
        f.seek(max(0, end - (22 + 65535)))
        tail = f.read()
        pos = tail.rfind(b"PK\x05\x06")
        if pos == -1 or len(tail) - pos < 22:
            return  # zipfile will report it as corrupt
        total = struct.unpack("<H", tail[pos + 10:pos + 12])[0]
        if total == 0xFFFF:  # zip64 marker: the real count is in the zip64 end record
            locator = tail[pos - 20:pos] if pos >= 20 else b""
            if not locator.startswith(b"PK\x06\x07"):
                return  # cannot read it: the check inside _plan still enforces the limit
            f.seek(struct.unpack("<Q", locator[8:16])[0])
            record = f.read(56)
            if len(record) < 40 or not record.startswith(b"PK\x06\x06"):
                return
            total = struct.unpack("<Q", record[32:40])[0]
    if total > _limit("SCAN_MAX_ENTRIES"):
        raise _fail("SD-ZIP-ENTRIES", "The ZIP lists too many entries.",
                    "remove dependency and build folders, then create the ZIP again.")


def _safe_parts(name):
    """Split an entry name into folders and a file name, or reject it."""
    if "\x00" in name or "\\" in name or name.startswith("/") or _DRIVE_RE.match(name):
        raise _fail("SD-ZIP-PATH", "Your ZIP contains an unsafe file path.",
                    "create the ZIP again from inside your project folder.", [name])
    parts = PurePosixPath(name).parts
    if not parts or ".." in parts:
        raise _fail("SD-ZIP-PATH", "Your ZIP contains an unsafe file path.",
                    "create the ZIP again from inside your project folder.", [name])
    return parts


def _ignore_rule(parts, by_dir):
    """Return (rule, folder) for the outermost ignored folder above this file, or None.

    by_dir maps a lowercase folder tuple to the lowercase names of files directly inside it.
    A folder with a missing marker is kept: we scan more rather than skip silently.
    """
    low = tuple(p.lower() for p in parts)
    if low[-1] == ".ds_store":
        return ".DS_Store", "/".join(parts)
    for i in range(len(parts) - 1):
        name, parent, folder = low[i], low[:i], low[:i + 1]
        near = by_dir.get(parent, set())    # files next to this folder
        inside = by_dir.get(folder, set())  # files directly inside it
        rule = None
        if name in ALWAYS_IGNORED:
            rule = name
        elif "pyvenv.cfg" in inside:
            rule = "pyvenv.cfg"
        elif name == "target" and near & {"pom.xml", "cargo.toml", "build.sbt"}:
            rule = "target"
        elif name == "build" and near & {"build.gradle", "build.gradle.kts",
                                         "settings.gradle", "settings.gradle.kts"}:
            rule = "build"
        elif name in ("bin", "obj") and (any(f.endswith(PROJECT_FILE_EXTS) for f in near)
                                         or (name == "bin" and ".classpath" in near)):
            rule = name
        elif name == "vendor" and (("go.mod" in near and "modules.txt" in inside)
                                   or ("composer.json" in near and "autoload.php" in inside)):
            rule = "vendor"
        elif (name == "bundle" and i > 0 and low[i - 1] == "vendor"
              and "gemfile" in by_dir.get(low[:i - 1], set())):
            return "vendor/bundle", "/".join(parts[:i + 1])
        if rule:
            return rule, "/".join(parts[:i + 1])
    return None


def _plan(zf, zip_size):
    """Read the file list only (nothing is extracted) and reject bad archives.

    Returns the entries to extract and the coverage record.
    """
    max_files = _limit("SCAN_MAX_FILES")
    max_total = _limit("SCAN_MAX_TOTAL_BYTES")
    max_file = _limit("SCAN_MAX_FILE_BYTES")
    max_ratio = _limit("SCAN_MAX_RATIO")
    floor = _limit("SCAN_RATIO_FLOOR_BYTES")

    infos = zf.infolist()
    if len(infos) > _limit("SCAN_MAX_ENTRIES"):
        raise _fail("SD-ZIP-ENTRIES", "The ZIP lists too many entries.",
                    "remove dependency and build folders, then create the ZIP again.")

    # 1) every name is checked, ignored entries included
    named = [(info, _safe_parts(info.filename)) for info in infos]
    files = [(info, parts) for info, parts in named if not info.is_dir()]

    # 2) decide what is ignored, from the names alone
    by_dir = defaultdict(set)
    for _, parts in files:
        by_dir[tuple(p.lower() for p in parts[:-1])].add(parts[-1].lower())
    ignored, kept = {}, []  # ignored: {(rule, folder): [files, bytes]}
    for info, parts in files:
        hit = _ignore_rule(parts, by_dir)
        if hit:
            row = ignored.setdefault(hit, [0, 0])
            row[0] += 1
            row[1] += info.file_size  # for the report only, never used for a limit
        else:
            kept.append((info, parts))
    if len(kept) > max_files:
        raise _fail("SD-ZIP-FILES",
                    f"Your ZIP has {len(kept)} files after skipping dependency and build folders, and the limit is {max_files}.",
                    "remove generated files and upload again.")

    # 3) only kept entries can reject the ZIP
    links = ["/".join(p) for i, p in kept if (i.external_attr >> 16) & 0o170000 == 0o120000]
    if links:
        raise _fail("SD-ZIP-SYMLINK",
                    f"Your ZIP contains {len(links)} symbolic links. SecureDeploy does not accept links because they can point outside your project.",
                    "create the ZIP again so links are replaced by real files, or delete the links.", links)
    encrypted = ["/".join(p) for i, p in kept if i.flag_bits & 0x1]
    if encrypted:
        raise _fail("SD-ZIP-ENCRYPTED", f"Your ZIP contains {len(encrypted)} password-protected files.",
                    "create the ZIP again without a password.", encrypted)
    seen, dupes = set(), []
    for _, parts in kept:
        key = "/".join(parts).lower()
        if key in seen:
            dupes.append("/".join(parts))
        seen.add(key)
    if dupes:
        raise _fail("SD-ZIP-DUPLICATE",
                    f"Your ZIP contains {len(dupes)} repeated file names (upper and lower case are treated as the same).",
                    "rename or remove the duplicates and create the ZIP again.", dupes)

    keep, too_large, total = [], [], 0
    for info, parts in kept:
        size = info.file_size
        if size > max_file:  # skipped and recorded, the ZIP is still accepted
            too_large.append({"name": _clean("/".join(parts)), "bytes": size})
            continue
        if size >= floor and size / max(info.compress_size, 1) > max_ratio:
            raise _fail("SD-ZIP-RATIO", "A file in your ZIP is compressed far more than normal source code.",
                        "check the file and create the ZIP again without it.", ["/".join(parts)])
        total += size
        if total > max_total:
            raise _fail("SD-ZIP-SIZE",
                        f"The project is too large once extracted (limit {max_total // MB} MB).",
                        "remove large generated or media files and upload again.")
        keep.append((info, parts))

    if not keep:
        raise _fail("SD-ZIP-EMPTY", "The ZIP has no files to scan.",
                    "check that the ZIP contains your source code.")
    if total >= floor and total / max(zip_size, 1) > max_ratio:
        raise _fail("SD-ZIP-RATIO", "The ZIP is compressed far more than normal source code.",
                    "create the ZIP again without large generated files.")
    if all(parts[-1].lower().endswith(ARCHIVE_SUFFIXES) for _, parts in keep):
        raise _fail("SD-ZIP-ARCHIVES", "The ZIP only contains other archives.",
                    "unpack them and zip the source code itself.", ["/".join(p) for _, p in keep])

    rows = [{"rule": rule, "folder": _clean(folder), "files": n, "bytes": b}
            for (rule, folder), (n, b) in sorted(ignored.items())]
    if len(rows) > COVERAGE_MAX_ROWS:
        rest = rows[COVERAGE_MAX_ROWS:]
        rows = rows[:COVERAGE_MAX_ROWS] + [{
            "rule": "other", "folder": f"{len(rest)} more folders",
            "files": sum(r["files"] for r in rest), "bytes": sum(r["bytes"] for r in rest)}]
    coverage = {
        "ignored": rows,
        "too_large": too_large,
        "git_history_skipped": True,  # git history is never scanned in the MVP
        "git_folder_in_zip": any(rule == ".git" for rule, _ in ignored),  # False: the ZIP had none
    }
    return keep, coverage


def _extract(zf, keep, code_dir):
    """Copy each kept entry, counting the bytes really written."""
    max_total = _limit("SCAN_MAX_TOTAL_BYTES")
    max_file = _limit("SCAN_MAX_FILE_BYTES")
    root = code_dir.resolve()
    written_total = 0

    for info, parts in keep:
        target = root.joinpath(*parts)
        if not target.resolve().is_relative_to(root):
            raise _fail("SD-ZIP-PATH", "Your ZIP contains an unsafe file path.",
                        "create the ZIP again from inside your project folder.", ["/".join(parts)])
        target.parent.mkdir(parents=True, exist_ok=True)

        written = 0
        with zf.open(info) as src, open(target, "wb") as dst:
            while chunk := src.read(CHUNK):
                written += len(chunk)
                written_total += len(chunk)
                if written > max_file or written_total > max_total:
                    raise _fail("SD-ZIP-SIZE", "The project is too large once extracted.",
                                "remove large generated or media files and upload again.", ["/".join(parts)])
                dst.write(chunk)
        target.chmod(0o644)  # plain read/write file, never executable
    return written_total


def extract_project_zip(zip_path, scan_id):
    """Safely extract a project ZIP into SCAN_WORKSPACE/<scan id>/code/.

    Raises UnsafeArchiveError (message safe for the user) and leaves no
    workspace behind when the archive is rejected.
    """
    cleanup_workspace(scan_id)  # leftovers from an earlier try of the same scan
    code_dir = workspace_path(scan_id) / "code"
    code_dir.mkdir(parents=True)

    try:
        try:
            zip_size = _check_upload_size(zip_path)
            _check_signature(zip_path)
            _check_entry_count(zip_path)
            with zipfile.ZipFile(zip_path) as zf:
                keep, coverage = _plan(zf, zip_size)
                total = _extract(zf, keep, code_dir)
        except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError,
                FileExistsError, NotADirectoryError, IsADirectoryError) as exc:
            raise _fail("SD-ZIP-CORRUPT", "The ZIP is corrupt or not supported.",
                        "create the ZIP again with your system's zip tool.") from exc
    except BaseException:
        cleanup_workspace(scan_id)
        raise

    skipped = sum(row["files"] for row in coverage["ignored"])
    logger.info("extract: scan %s kept %s files (%s bytes), skipped %s",
                scan_id, len(keep), total, skipped)
    return ExtractResult(code_dir=code_dir, files=len(keep), bytes=total,
                         skipped=skipped, coverage=coverage)
