"""Save a tool's findings for a scan (issue #31, step 4)."""
import logging
from dataclasses import dataclass

from django.conf import settings
from django.db import transaction

from .models import Finding
from .owasp import owasp_category

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
FIELDS = ("rule_id", "title", "severity", "cwe", "cwes", "cve",
          "file", "line", "description")


@dataclass
class SaveResult:
    saved: int
    dropped: int   # cut by MAX_FINDINGS_PER_TOOL; the most severe are kept


def save_findings(scan, tool, findings):
    cap = settings.MAX_FINDINGS_PER_TOOL
    # sorted() is stable: inside one severity the tool's own order is kept
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity"), 4))
    kept, dropped = ordered[:cap], max(len(ordered) - cap, 0)
    rows = [
        Finding(scan=scan, tool=tool,
                owasp_category=owasp_category([f.get("cwe", ""), *(f.get("cwes") or [])]),
                **{k: f[k] for k in FIELDS if k in f})
        for f in kept
    ]

    with transaction.atomic():
        Finding.objects.filter(scan=scan, tool=tool).delete()   # idempotent re-run
        Finding.objects.bulk_create(rows, batch_size=500)

    if dropped:
        logger.warning("scan %s: %s %s findings dropped by the cap of %s", scan.pk, dropped, tool, cap)
    return SaveResult(saved=len(rows), dropped=dropped)
