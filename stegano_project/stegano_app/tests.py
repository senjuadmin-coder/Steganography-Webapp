"""Comprehensive tests for StegaVault engine, views, security, and auth."""

import io
import shutil
import tempfile

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse
import numpy as np
from PIL import Image, PngImagePlugin

from .models import StegoOperation
from .stego_engine import (
    StegoAuthError,
    StegoCapacityError,
    StegoFormatError,
    StegoNotFoundError,
    analyze_image,
    decrypt_image_aes,
    embed_payload_in_image,
    encrypt_image_aes,
    extract_payload_from_image,
    hide_image_in_image,
    reveal_image_from_image,
    strip_image_metadata,
)


def _make_png_bytes(width: int = 160, height: int = 120, mode: str = 'RGB', with_meta: bool = False) -> bytes:
    rng = np.random.default_rng(42)
    channels = 4 if mode == 'RGBA' else 3
    arr = rng.integers(0, 256, size=(height, width, channels), dtype=np.uint8)
    img = Image.fromarray(arr, mode=mode)
    buf = io.BytesIO()
    if with_meta:
        info = PngImagePlugin.PngInfo()
        info.add_text('Author', 'TestSuite')
        img.save(buf, format='PNG', pnginfo=info)
    else:
        img.save(buf, format='PNG')
    return buf.getvalue()


class StegoEngineTests(TestCase):
    def test_text_roundtrip_all_bpc_and_unicode(self):
        cover = _make_png_bytes(160, 120)
        secret = 'Top secret 🔐 message with UTF-8: αβγδ & newlines\nline 2!'
        for bpc in (1, 2, 4):
            res = embed_payload_in_image(cover, text=secret, bpc=bpc)
            self.assertEqual(res.bpc, bpc)
            self.assertGreater(res.psnr_db, 20.0)
            ext = extract_payload_from_image(res.png_bytes)
            self.assertEqual(ext.kind, 'text')
            self.assertEqual(ext.text, secret)
            self.assertEqual(ext.bpc, bpc)

    def test_encrypted_and_scattered_text_roundtrip(self):
        cover = _make_png_bytes(180, 140)
        secret = 'Encrypted and scattered payload 12345'
        res = embed_payload_in_image(
            cover,
            text=secret,
            password='correct-horse-battery',
            bpc=2,
            scatter=True,
        )
        self.assertTrue(res.encrypted)
        self.assertTrue(res.scattered)

        # Without password, scattered payload is hidden from sequential scan
        with self.assertRaises(StegoNotFoundError):
            extract_payload_from_image(res.png_bytes, password='')

        # Wrong password cannot locate scattered bits
        with self.assertRaises(StegoNotFoundError):
            extract_payload_from_image(res.png_bytes, password='wrong-password')

        ext = extract_payload_from_image(res.png_bytes, password='correct-horse-battery')
        self.assertEqual(ext.text, secret)
        self.assertTrue(ext.encrypted)
        self.assertTrue(ext.scattered)

    def test_encrypted_sequential_wrong_password_raises_auth_error(self):
        cover = _make_png_bytes(160, 120)
        res = embed_payload_in_image(cover, text='hello', password='secret', scatter=False)
        with self.assertRaises(StegoAuthError):
            extract_payload_from_image(res.png_bytes, password='bad')

    def test_file_roundtrip_and_rgba_alpha_preserved(self):
        cover_rgba = _make_png_bytes(200, 150, mode='RGBA')
        payload_bytes = b'\x00\x01\xffPDF-binary-blob-' * 50
        res = embed_payload_in_image(
            cover_rgba,
            secret_file_name='keys.bin',
            secret_file_bytes=payload_bytes,
            secret_mime_type='application/octet-stream',
            password='vault-password',
            bpc=2,
        )
        out_img = Image.open(io.BytesIO(res.png_bytes))
        self.assertEqual(out_img.mode, 'RGBA')

        ext = extract_payload_from_image(res.png_bytes, password='vault-password')
        self.assertEqual(ext.kind, 'file')
        self.assertEqual(ext.filename, 'keys.bin')
        self.assertEqual(ext.file_bytes, payload_bytes)

    def test_capacity_exceeded_raises(self):
        tiny = _make_png_bytes(20, 20)
        with self.assertRaises(StegoCapacityError):
            embed_payload_in_image(tiny, text='X' * 5000, bpc=1, compress=False)

    def test_image_in_image_hide_and_reveal(self):
        cover = _make_png_bytes(120, 90)
        secret = _make_png_bytes(80, 60)
        hidden = hide_image_in_image(cover, secret, bits=4)
        self.assertEqual((hidden.width, hidden.height), (120, 90))
        revealed = reveal_image_from_image(hidden.png_bytes, bits=4)
        self.assertEqual((revealed.width, revealed.height), (120, 90))

    def test_aes_image_encrypt_decrypt_roundtrip(self):
        orig_bytes = _make_png_bytes(100, 80)
        enc = encrypt_image_aes(orig_bytes, 'strong-pass-99')
        self.assertGreater(enc.width, 0)

        with self.assertRaises(StegoAuthError):
            decrypt_image_aes(enc.png_bytes, 'wrong-pass')

        with self.assertRaises(StegoFormatError):
            decrypt_image_aes(orig_bytes, 'strong-pass-99')

        dec = decrypt_image_aes(enc.png_bytes, 'strong-pass-99')
        self.assertEqual((dec.width, dec.height), (100, 80))
        orig_arr = np.array(Image.open(io.BytesIO(orig_bytes)).convert('RGB'))
        dec_arr = np.array(Image.open(io.BytesIO(dec.png_bytes)).convert('RGB'))
        self.assertTrue(np.array_equal(orig_arr, dec_arr))

    def test_analyze_and_strip_metadata(self):
        img_bytes = _make_png_bytes(140, 100, with_meta=True)
        report = analyze_image(img_bytes)
        self.assertEqual(report['width'], 140)
        self.assertEqual(len(report['channel_stats']), 3)
        self.assertTrue(any(m['key'] == 'Author' for m in report['metadata']))

        stego = embed_payload_in_image(img_bytes, text='detect me', bpc=1)
        stego_report = analyze_image(stego.png_bytes)
        self.assertIsNotNone(stego_report['detected_header'])
        self.assertEqual(stego_report['verdict_level'], 'detected')

        stripped = strip_image_metadata(img_bytes)
        stripped_img = Image.open(io.BytesIO(stripped))
        self.assertNotIn('Author', stripped_img.info)


class StegoViewsTests(TestCase):
    def setUp(self):
        self.temp_media = tempfile.mkdtemp()
        self.override = override_settings(MEDIA_ROOT=self.temp_media)
        self.override.enable()
        self.client = Client()

    def tearDown(self):
        self.override.disable()
        shutil.rmtree(self.temp_media, ignore_errors=True)

    def test_pages_render_ok(self):
        for name in ('index', 'encryption', 'decryption', 'image_stego', 'encrypt', 'decrypt', 'analyze', 'login', 'reg'):
            resp = self.client.get(reverse(name))
            self.assertEqual(resp.status_code, 200, f'Failed on {name}')

    def test_hide_reveal_and_download_flow(self):
        cover_file = SimpleUploadedFile('cover.png', _make_png_bytes(160, 120), content_type='image/png')
        resp = self.client.post(reverse('encryption'), {
            'payload_mode': 'text',
            'text': 'Web integration secret!',
            'bpc': '2',
            'password': 'pw123',
            'scatter': 'on',
            'compress': 'on',
            'image': cover_file,
        })
        self.assertEqual(resp.status_code, 200)
        self.assertIn('result', resp.context)
        dl_url = resp.context['result']['download_url']

        dl_resp = self.client.get(dl_url)
        self.assertEqual(dl_resp.status_code, 200)
        stego_bytes = b''.join(dl_resp.streaming_content)

        stego_upload = SimpleUploadedFile('stego.png', stego_bytes, content_type='image/png')
        dec_resp = self.client.post(reverse('decryption'), {
            'image': stego_upload,
            'password': 'pw123',
        })
        self.assertEqual(dec_resp.status_code, 200)
        self.assertEqual(dec_resp.context['result']['text'], 'Web integration secret!')

    def test_download_traversal_blocked(self):
        resp = self.client.get(reverse('download_artifact'), {'file': '../db.sqlite3', 'name': 'db.sqlite3'})
        self.assertEqual(resp.status_code, 404)

    def test_aes_encrypt_decrypt_views(self):
        orig = SimpleUploadedFile('photo.png', _make_png_bytes(90, 90), content_type='image/png')
        enc_resp = self.client.post(reverse('encrypt'), {'image': orig, 'text': 'secret-key'})
        self.assertEqual(enc_resp.status_code, 200)
        dl_resp = self.client.get(enc_resp.context['result']['download_url'])
        enc_bytes = b''.join(dl_resp.streaming_content)

        enc_upload = SimpleUploadedFile('enc.png', enc_bytes, content_type='image/png')
        dec_resp = self.client.post(reverse('decrypt'), {'image': enc_upload, 'text': 'secret-key'})
        self.assertEqual(dec_resp.status_code, 200)
        self.assertEqual(dec_resp.context['result']['width'], 90)

    def test_auth_and_history_vault(self):
        reg_resp = self.client.post(reverse('reg'), {
            'fname': 'Ada',
            'lname': 'Lovelace',
            'uname': 'ada_sec',
            'email': 'ada@example.com',
            'psw': 'StrongPass!2026',
            'psw1': 'StrongPass!2026',
        })
        self.assertEqual(reg_resp.status_code, 302)
        user = User.objects.get(username='ada_sec')
        self.assertTrue(user.is_authenticated)

        cover = SimpleUploadedFile('test.png', _make_png_bytes(120, 100), content_type='image/png')
        self.client.post(reverse('analyze'), {'image': cover})
        self.assertEqual(StegoOperation.objects.filter(user=user).count(), 1)

        hist_resp = self.client.get(reverse('history'))
        self.assertEqual(hist_resp.status_code, 200)
        op = StegoOperation.objects.get(user=user)
        del_resp = self.client.post(reverse('history_delete', args=[op.id]))
        self.assertEqual(del_resp.status_code, 302)
        self.assertEqual(StegoOperation.objects.filter(user=user).count(), 0)
