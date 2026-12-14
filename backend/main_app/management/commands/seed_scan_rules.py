from django.core.management.base import BaseCommand

from main_app.models import ScanRule

# (tool, level, enabled, timeout_seconds, min_severity)
# Only semgrep has a runner today. The others are seeded disabled and switched on when their
# runner exists. Basic = semgrep + trufflehog, Advanced = semgrep + trufflehog + trivy + clamav.
RULES = [
    ("semgrep", "basic", True, 300, "medium"),
    ("semgrep", "advanced", True, 300, "info"),
    ("trufflehog", "basic", False, 120, "medium"),
    ("trufflehog", "advanced", False, 120, "info"),
    ("trivy", "advanced", False, 180, "info"),
    ("clamav", "advanced", False, 120, "info"),
]


class Command(BaseCommand):
    help = "Create or update the default scan rules (safe to run more than once)."

    def handle(self, *args, **options):
        for tool, level, enabled, timeout, min_severity in RULES:
            _, created = ScanRule.objects.update_or_create(
                tool=tool, level=level,
                defaults={"enabled": enabled, "timeout_seconds": timeout, "min_severity": min_severity})
            self.stdout.write(f"{'created' if created else 'updated'} {tool} / {level}")
