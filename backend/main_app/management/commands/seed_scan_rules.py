from django.core.management.base import BaseCommand

from main_app.models import ScanRule

# (tool, level, enabled, timeout_seconds, min_severity)
# All four tools have a runner and a parser. Basic = semgrep + trufflehog,
# Advanced = semgrep + trufflehog + trivy + clamav.
# Time budget: the tools run one after another in one Celery task (soft limit 600 s), so the
# enabled Advanced timeouts must add up to less than that, with room left for extraction,
# saving and the PDF. Now 470 s. Measured times: docs/scan-sandbox.md.
RULES = [
    ("semgrep", "basic", True, 200, "medium"),
    ("semgrep", "advanced", True, 200, "info"),
    ("trufflehog", "basic", True, 60, "medium"),
    ("trufflehog", "advanced", True, 60, "info"),
    ("trivy", "advanced", True, 90, "info"),
    ("clamav", "advanced", True, 120, "info"),
]


class Command(BaseCommand):
    help = "Create or update the default scan rules (safe to run more than once)."

    def handle(self, *args, **options):
        for tool, level, enabled, timeout, min_severity in RULES:
            _, created = ScanRule.objects.update_or_create(
                tool=tool, level=level,
                defaults={"enabled": enabled, "timeout_seconds": timeout, "min_severity": min_severity})
            self.stdout.write(f"{'created' if created else 'updated'} {tool} / {level}")
