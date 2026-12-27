from datetime import timedelta

from django.conf import settings
from django.core.files.storage import default_storage
from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from main_app.media_files import delete_media_file
from main_app.models import Project

ACTIVE_STATUSES = ("queued", "running")


class Command(BaseCommand):
    help = "Delete project ZIP files older than ZIP_RETENTION_DAYS. Scan results and PDF reports are kept."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true", help="Only list the files, delete nothing.")

    def handle(self, *args, **options):
        days = settings.ZIP_RETENTION_DAYS
        cutoff = timezone.now() - timedelta(days=days)
        old = Project.objects.exclude(zip_file="").filter(created_at__lt=cutoff).exclude(
            scans__status__in=ACTIVE_STATUSES)
        count = 0
        for project_id in old.values_list("pk", flat=True).distinct():
            with transaction.atomic():
                # Lock the project, then check again: a scan may have started since the query.
                project = Project.objects.select_for_update().get(pk=project_id)
                if not project.zip_file or project.scans.filter(status__in=ACTIVE_STATUSES).exists():
                    continue
                name = project.zip_file.name
                # Age of the file itself: a ZIP replaced from Edit project is new even if the project is old.
                try:
                    if default_storage.get_modified_time(name) >= cutoff:
                        continue
                except FileNotFoundError:
                    pass   # already missing: only clear the field
                count += 1
                if options["dry_run"]:
                    self.stdout.write(f"would delete {name}")
                    continue
                Project.objects.filter(pk=project_id).update(zip_file="")
                transaction.on_commit(lambda name=name: delete_media_file(name))
                self.stdout.write(f"deleted {name}")
        verb = "would delete" if options["dry_run"] else "deleted"
        self.stdout.write(f"{verb} {count} ZIP file(s) older than {days} days")
