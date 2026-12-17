"""Security score for a scan (issue #32). See "Security score" in the README."""
import math

from django.db.models import Count

# severity -> (cap, k): the penalty grows with the count and levels off at the cap.
# The caps add up to 80, so even the worst project keeps a score of 20.
PENALTIES = {
    "critical": (35, 3),
    "high": (25, 5),
    "medium": (15, 10),
    "low": (5, 20),
}


def compute_score(counts):
    """counts: {severity: number of findings}. Info and unknown severities cost nothing."""
    penalty = sum(cap * (1 - math.exp(-counts.get(severity, 0) / k))
                  for severity, (cap, k) in PENALTIES.items())
    # Rounded down, so 100 only means no counted findings
    return max(0, min(100, math.floor(100 - penalty)))


def count_by_severity(scan):
    rows = scan.findings.values("severity").annotate(n=Count("id"))
    return {row["severity"]: row["n"] for row in rows}
