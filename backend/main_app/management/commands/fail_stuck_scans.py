from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db.models import Q
from django.utils import timezone

from main_app.models import Scan


class Command(BaseCommand):
    help = "Mark scans failed when they have been queued or running for too long (STUCK_SCAN_HOURS)."

    def handle(self, *args, **options):
        hours = settings.STUCK_SCAN_HOURS
        cutoff = timezone.now() - timedelta(hours=hours)
        stuck = Scan.objects.filter(
            Q(status="queued", created_at__lt=cutoff) | Q(status="running", started_at__lt=cutoff)
        )
        count = stuck.update(
            status="failed",
            error=f"The scan was stopped because it did not finish within {hours:g} hours.",
            finished_at=timezone.now(),
        )
        self.stdout.write(f"marked {count} stuck scan(s) as failed")
