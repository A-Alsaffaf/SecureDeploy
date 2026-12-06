from django.contrib import admin
from .models import Report
from .models import Scan

# Register your models here.
admin.site.register(Report)
admin.site.register(Scan)