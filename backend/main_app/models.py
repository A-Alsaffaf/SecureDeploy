from django.db import models

# Create your models here.
class Report(models.Model):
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