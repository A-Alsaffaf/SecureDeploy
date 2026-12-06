from django.db import models

# Create your models here.
class Report(models.Model): # Report Model
    id = models.AutoField(primary_key=True)
    scan = models.OneToOneField(
        "Scan",
        on_delete=models.CASCADE,
        related_name="report",
    )
    pdf_file = models.FileField(upload_to="reports/", max_length=255)
    generated_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "reports"

class Scan(models.Model): # Scan Model
    project = models.ForeignKey('Project', on_delete=models.CASCADE, related_name='scans')
    level = models.CharField(max_length=10, choices=[('basic', 'Basic'), ('advanced', 'Advanced')], default='basic')
    status = models.CharField(
        max_length=20,
        choices=[
            ('queued', 'Queued'),
            ('running', 'Running'),
            ('completed', 'Completed'),
            ('partial', 'Partial'),
            ('failed', 'Failed'),
        ],
        default='queued',
    )
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    score = models.PositiveSmallIntegerField(null=True, blank=True)
    tool_runs = models.JSONField(default=dict)
    error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'scans'
        ordering = ['-created_at']
        constraints = [
            models.CheckConstraint(
                condition=models.Q(score__isnull=True) | models.Q(score__lte=100),
                name='scan_score_max_100',
            ),
        ]