"""Models for StegaVault operation history and audit vault."""

from django.conf import settings
from django.db import models


class StegoOperation(models.Model):
    """Stores a user's steganography, encryption, or analysis operation."""

    OP_HIDE_TEXT = 'hide_text'
    OP_REVEAL_TEXT = 'reveal_text'
    OP_HIDE_FILE = 'hide_file'
    OP_REVEAL_FILE = 'reveal_file'
    OP_HIDE_IMAGE = 'hide_image'
    OP_REVEAL_IMAGE = 'reveal_image'
    OP_ENCRYPT_IMAGE = 'encrypt_image'
    OP_DECRYPT_IMAGE = 'decrypt_image'
    OP_ANALYZE = 'analyze'

    OPERATION_CHOICES = [
        (OP_HIDE_TEXT, 'Hide Text'),
        (OP_REVEAL_TEXT, 'Reveal Text'),
        (OP_HIDE_FILE, 'Hide File'),
        (OP_REVEAL_FILE, 'Reveal File'),
        (OP_HIDE_IMAGE, 'Hide Image'),
        (OP_REVEAL_IMAGE, 'Reveal Image'),
        (OP_ENCRYPT_IMAGE, 'Encrypt Image (AES-GCM)'),
        (OP_DECRYPT_IMAGE, 'Decrypt Image (AES-GCM)'),
        (OP_ANALYZE, 'Steganalysis'),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='stego_operations',
        null=True,
        blank=True,
    )
    operation_type = models.CharField(max_length=32, choices=OPERATION_CHOICES)
    original_filename = models.CharField(max_length=255)
    output_file = models.FileField(upload_to='outputs/%Y/%m/', null=True, blank=True)
    details = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        owner = self.user.username if self.user else 'guest'
        return f'{self.get_operation_type_display()} ({self.original_filename}) - {owner}'
