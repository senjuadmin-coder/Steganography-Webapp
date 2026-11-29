from django.contrib import admin
from .models import StegoOperation


@admin.register(StegoOperation)
class StegoOperationAdmin(admin.ModelAdmin):
    list_display = ('id', 'operation_type', 'original_filename', 'user', 'created_at')
    list_filter = ('operation_type', 'created_at')
    search_fields = ('original_filename', 'user__username')
