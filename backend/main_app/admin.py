from django.contrib import admin
from .models import Report, Scan, Finding, ScanRule

# Register your models here.
admin.site.register(Report)
admin.site.register(Scan)
admin.site.register(ScanRule)
admin.site.register(Finding)
