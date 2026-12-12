import logging

from celery import shared_task
from celery.exceptions import SoftTimeLimitExceeded
from django.db import transaction
from django.utils import timezone

from .models import Scan
from .reports import get_or_create_scan_report
from .ai import AIServiceError
from .scan_ai import summarize_scan

logger = logging.getLogger(__name__)
FINAL_STATUSES = ("completed", "partial", "failed")


@shared_task(acks_late=True)
def run_scan(scan_id):
    with transaction.atomic():
        scan = Scan.objects.select_for_update().filter(pk=scan_id).first()
        if scan is None:
            logger.warning("run_scan: scan %s not found", scan_id)
            return

        if scan.status in FINAL_STATUSES:
            logger.info("run_scan: scan %s already %s", scan_id, scan.status)
            return

        scan.status = "running"
        scan.started_at = timezone.now()
        scan.error = ""
        scan.save(update_fields=["status", "started_at", "error"])
        logger.info("run_scan: scan %s running", scan_id)

    try:
        # The tool runner goes here (#31, #28). Save its findings and score
        # before finalizing the scan. Use "partial" for partial results.
        final_status = "completed"

        with transaction.atomic():
            scan = Scan.objects.select_for_update().get(pk=scan_id)
            if scan.status in FINAL_STATUSES:
                return

            scan.status = final_status
            scan.finished_at = timezone.now()
            scan.save(update_fields=["status", "finished_at"])
    except SoftTimeLimitExceeded:
        error = "Scan timed out."
        logger.warning("run_scan: scan %s timed out", scan_id)
    except Exception as exc:
        error = str(exc)[:1000] or "Scan failed."
        logger.exception("run_scan: scan %s failed", scan_id)
    else:
        logger.info("run_scan: scan %s %s", scan_id, final_status)
        try:
            summarize_scan(scan)
        except AIServiceError:
            logger.warning("AI summary unavailable for scan %s", scan_id)
        try:
            with transaction.atomic():
                scan = Scan.objects.select_for_update().get(pk=scan_id)
                get_or_create_scan_report(scan)
        except Exception:
            logger.exception("run_scan: PDF generation failed for scan %s", scan_id)
        return

    Scan.objects.filter(pk=scan_id).exclude(status__in=FINAL_STATUSES).update(
        status="failed",
        error=error,
        finished_at=timezone.now(),
    )
