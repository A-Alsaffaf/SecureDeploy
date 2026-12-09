import logging

from celery import shared_task
from celery.exceptions import SoftTimeLimitExceeded
from django.utils import timezone

from .models import Scan

logger = logging.getLogger(__name__)


@shared_task(acks_late=True)
def run_scan(scan_id):
    scan = Scan.objects.filter(pk=scan_id).first()
    if scan is None:
        logger.warning('run_scan: scan %s not found', scan_id)
        return

    # Safe to retry: a redelivered task for a finished scan does nothing.
    if scan.status in ('completed', 'partial', 'failed'):
        logger.info('run_scan: scan %s already %s, skipping', scan_id, scan.status)
        return

    scan.status = 'running'
    scan.started_at = timezone.now()
    scan.error = ''
    scan.save(update_fields=['status', 'started_at', 'error'])
    logger.info('run_scan: scan %s running', scan_id)

    try:
        # The tool runner goes here (#31, #28). Nothing to run yet.
        scan.status = 'completed'
    except SoftTimeLimitExceeded:
        scan.status = 'failed'
        scan.error = 'Scan timed out.'
    except Exception as exc:
        logger.exception('run_scan: scan %s failed', scan_id)
        scan.status = 'failed'
        scan.error = str(exc)[:1000]
    finally:
        scan.finished_at = timezone.now()
        scan.save(update_fields=['status', 'finished_at', 'error'])
        logger.info('run_scan: scan %s %s', scan_id, scan.status)