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


class ScanRule(models.Model):
    id = models.AutoField(primary_key=True)
    tool = models.CharField(max_length=50)
    level = models.CharField(
        max_length=10,
        choices=[("basic", "Basic"), ("advanced", "Advanced")],
    )
    enabled = models.BooleanField(default=False)
    config = models.JSONField(default=dict, blank=True)
    timeout_seconds = models.PositiveSmallIntegerField()
    min_severity = models.CharField(
        max_length=10,
        choices=[
            ("critical", "Critical"),
            ("high", "High"),
            ("medium", "Medium"),
            ("low", "Low"),
            ("info", "Info"),
        ],
    )

    class Meta:
        db_table = "scan_rules"
        constraints = [
            models.UniqueConstraint(
                fields=["tool", "level"],
                name="scan_rule_unique_tool_level",
            ),
            models.CheckConstraint(
                condition=models.Q(timeout_seconds__range=(30, 900)),
                name="scan_rule_timeout_range",
            ),
        ]

    def __str__(self):
        return f"{self.tool} ({self.level})"
      
      
class Finding(models.Model):
    id = models.AutoField(primary_key=True)
    scan = models.ForeignKey(
        'Scan',
        on_delete=models.CASCADE,
        related_name='findings',
    )
    tool = models.CharField(max_length=50)
    rule_id = models.CharField(max_length=255, null=True, blank=True)
    title = models.CharField(max_length=255)
    severity = models.CharField(
        choices=[
            ('critical', 'Critical'),
            ('high', 'High'),
            ('medium', 'Medium'),
            ('low', 'Low'),
            ('info', 'Info')
            ], max_length=10)
    cwe = models.CharField(max_length=20, blank=True)
    cwes = models.JSONField(default=list)
    cve = models.CharField(max_length=30, blank=True)
    owasp_category = models.CharField(max_length=50, blank=True)
    file = models.CharField(max_length=500, blank=True)
    line = models.PositiveIntegerField(null=True, blank=True)
    description = models.TextField(blank=True)
    ai_explanation = models.TextField(blank=True)
    status = models.CharField(
        choices=[
            ('open', 'Open'),
            ('fixed', 'Fixed'),
            ('false_positive', 'False positive'),
            ('accepted_risk', 'Accepted risk'),
            ], max_length=20, default='open')
    class Meta:
        db_table = 'findings'
