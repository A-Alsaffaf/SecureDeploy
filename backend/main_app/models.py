from django.db import models
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager

# Create your models here.

class UserManager(BaseUserManager):

    def create_user(self, username, password=None, **extra_fields):
        if not username:
            raise ValueError('Username is required')

        user = self.model(username=username, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)

        return user

    def create_superuser(self, username, password=None, **extra_fields):
        extra_fields['is_staff'] = True

        return self.create_user(username, password, **extra_fields)


class User(AbstractBaseUser):

    last_login = None

    id = models.AutoField(primary_key=True)
    username = models.CharField(max_length=150, unique=True)
    email = models.EmailField(max_length=254, null=True, blank=True)
    google_sub = models.CharField(max_length=255, unique=True, null=True, blank=True)
    is_staff = models.BooleanField(default=False)
    date_joined = models.DateTimeField(auto_now_add=True)

    objects = UserManager()

    USERNAME_FIELD = 'username'
    REQUIRED_FIELDS = []

    class Meta:
        db_table = 'users'

    def __str__(self):
        return self.username

    def has_perm(self, perm, obj=None):
        return self.is_staff

    def has_module_perms(self, app_label):
        return self.is_staff

    
class Project(models.Model):

    id = models.AutoField(primary_key=True)
    owner = models.ForeignKey(User, on_delete=models.CASCADE, related_name='projects')
    name = models.CharField(max_length=120)
    description = models.TextField()
    zip_file = models.FileField(upload_to='projects/', max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'projects'

    def __str__(self):
        return self.name


class Feedback(models.Model):

    TYPE_CHOICES = [
        ('rating', 'Rating'),
        ('issue', 'Issue'),
        ('proposal', 'Proposal'),
    ]

    STATUS_CHOICES = [
        ('new', 'New'),
        ('reviewed', 'Reviewed'),
        ('resolved', 'Resolved'),
    ]

    id = models.AutoField(primary_key=True)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='feedback')
    scan = models.ForeignKey('Scan', on_delete=models.SET_NULL, null=True, blank=True, related_name='feedback')
    type = models.CharField(max_length=10, choices=TYPE_CHOICES)
    stars = models.IntegerField(null=True, blank=True)
    message = models.TextField(null=True, blank=True)
    admin_status = models.CharField(max_length=10, choices=STATUS_CHOICES, default='new')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'feedback'
        constraints = [
            models.CheckConstraint(
              condition=(
            models.Q(stars__isnull=True) |models.Q(stars__gte=1, stars__lte=5)),
              name='feedback_stars_range',
              ),
            models.CheckConstraint(
                condition=models.Q(type__in=['rating', 'issue', 'proposal']),
                name='feedback_type_valid',
            ),
            models.CheckConstraint(
                condition=models.Q(admin_status__in=['new', 'reviewed', 'resolved']),
                name='feedback_status_valid',
            ),
        ]

    def __str__(self):
        return f'{self.type} - {self.user.username}'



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
    ai_summary = models.TextField(blank=True)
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
