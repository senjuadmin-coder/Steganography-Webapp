"""Steganography, authenticated encryption, and forensics engine for StegaVault."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import io
import json
import math
import mimetypes
import os
import struct
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import numpy as np
from PIL import ExifTags, Image, ImageOps, UnidentifiedImageError

MAGIC_STEGO = b'STG2'
MAGIC_IMG_ENC = b'STGE'
VERSION = 1

KIND_TEXT = 1
KIND_FILE = 2

FLAG_COMPRESSED = 1 << 0
FLAG_ENCRYPTED = 1 << 1
FLAG_SCATTERED = 1 << 2

HEADER_FMT = '>4sBBBBIIH'
HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 18 bytes

PBKDF2_ITERATIONS = 310_000
SALT_SIZE = 16
NONCE_SIZE = 12
MAX_IMAGE_PIXELS = 25_000_000


class StegoError(Exception):
    """Base exception for steganography and encryption operations."""


class StegoCapacityError(StegoError):
    """Raised when the cover image does not have enough capacity for the payload."""


class StegoAuthError(StegoError):
    """Raised when password decryption or authentication fails."""


class StegoFormatError(StegoError):
    """Raised when an uploaded file is not a valid supported image or container."""


class StegoNotFoundError(StegoError):
    """Raised when no valid hidden payload can be detected in an image."""


@dataclass
class EmbedResult:
    """Result returned by text/file LSB embedding."""

    png_bytes: bytes
    width: int
    height: int
    channels_used: int
    capacity_bytes: int
    payload_bytes: int
    capacity_used_pct: float
    bpc: int
    encrypted: bool
    scattered: bool
    compressed: bool
    psnr_db: float | None
    mse: float


@dataclass
class ExtractResult:
    """Result returned by text/file LSB extraction."""

    kind: str  # 'text' or 'file'
    text: str | None = None
    filename: str | None = None
    mime_type: str | None = None
    file_bytes: bytes | None = None
    bpc: int = 1
    encrypted: bool = False
    scattered: bool = False
    compressed: bool = False


@dataclass
class ImageStegoResult:
    """Result returned by image-in-image hide/reveal."""

    png_bytes: bytes
    width: int
    height: int
    bits: int
    psnr_db: float | None = None


@dataclass
class ImageCryptoResult:
    """Result returned by AES-256-GCM full-image encrypt/decrypt."""

    png_bytes: bytes
    width: int
    height: int
    original_bytes: int
    encrypted_bytes: int


def _open_image(file_obj) -> Image.Image:
    """Safely open an uploaded image from path, bytes, or file-like object."""
    try:
        if isinstance(file_obj, (bytes, bytearray)):
            stream = io.BytesIO(file_obj)
            img = Image.open(stream)
        else:
            if hasattr(file_obj, 'seek'):
                file_obj.seek(0)
            img = Image.open(file_obj)
        img.load()
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise StegoFormatError('Please upload a valid image file (PNG, JPG, WebP, or BMP).') from exc

    if img.width * img.height > MAX_IMAGE_PIXELS:
        raise StegoFormatError('Image resolution exceeds the 25 megapixel safety limit.')
    return img


def _normalize_cover_image(img: Image.Image) -> tuple[np.ndarray, np.ndarray | None]:
    """Return (RGB uint8 array, optional alpha uint8 array) with EXIF orientation applied."""
    img = ImageOps.exif_transpose(img)
    has_alpha = img.mode in ('RGBA', 'LA') or (img.mode == 'P' and 'transparency' in img.info)
    if has_alpha:
        rgba = np.array(img.convert('RGBA'), dtype=np.uint8)
        return rgba[:, :, :3].copy(), rgba[:, :, 3].copy()
    rgb = np.array(img.convert('RGB'), dtype=np.uint8)
    return rgb, None


def _array_to_png_bytes(rgb: np.ndarray, alpha: np.ndarray | None = None) -> bytes:
    """Encode an RGB (or RGBA if alpha is given) uint8 array as lossless PNG bytes."""
    if alpha is not None:
        rgba = np.dstack([rgb, alpha])
        out_img = Image.fromarray(rgba, mode='RGBA')
    else:
        out_img = Image.fromarray(rgb, mode='RGB')
    buf = io.BytesIO()
    out_img.save(buf, format='PNG', optimize=False)
    return buf.getvalue()


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from a password using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode('utf-8'))


def encrypt_blob(plaintext: bytes, password: str) -> bytes:
    """Encrypt bytes with AES-256-GCM using a random salt and nonce."""
    if not password:
        raise StegoAuthError('A non-empty passphrase is required for encryption.')
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return salt + nonce + ciphertext


def decrypt_blob(blob: bytes, password: str) -> bytes:
    """Decrypt AES-256-GCM payload encrypted by encrypt_blob."""
    if not password:
        raise StegoAuthError('This payload is encrypted. Please enter the passphrase.')
    min_len = SALT_SIZE + NONCE_SIZE + 16
    if len(blob) < min_len:
        raise StegoFormatError('Encrypted payload is corrupted or truncated.')
    salt = blob[:SALT_SIZE]
    nonce = blob[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = blob[SALT_SIZE + NONCE_SIZE:]
    key = derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise StegoAuthError('Incorrect passphrase or tampered payload.') from exc


def _scatter_permutation(total_channels: int, password: str) -> np.ndarray:
    """Generate a deterministic pseudo-random channel permutation from a passphrase."""
    digest = hashlib.sha256(b'STG2_SCATTER_V1:' + password.encode('utf-8')).digest()
    seed = int.from_bytes(digest, 'big')
    rng = np.random.Generator(np.random.PCG64(seed))
    return rng.permutation(total_channels)


def _bytes_to_chunks(data: bytes, bpc: int) -> np.ndarray:
    """Split bytes into bpc-bit integers (bpc in {1, 2, 4})."""
    arr = np.frombuffer(data, dtype=np.uint8)
    if bpc == 1:
        shifts = np.arange(7, -1, -1, dtype=np.uint8)
        return ((arr[:, None] >> shifts) & 0x01).ravel()
    if bpc == 2:
        shifts = np.array([6, 4, 2, 0], dtype=np.uint8)
        return ((arr[:, None] >> shifts) & 0x03).ravel()
    if bpc == 4:
        shifts = np.array([4, 0], dtype=np.uint8)
        return ((arr[:, None] >> shifts) & 0x0F).ravel()
    raise ValueError(f'Unsupported bits-per-channel value: {bpc}')


def _chunks_to_bytes(chunks: np.ndarray, bpc: int) -> bytes:
    """Reassemble bpc-bit integers back into bytes."""
    per_byte = 8 // bpc
    usable = (len(chunks) // per_byte) * per_byte
    grouped = chunks[:usable].reshape(-1, per_byte).astype(np.uint8)
    if bpc == 1:
        shifts = np.arange(7, -1, -1, dtype=np.uint8)
    elif bpc == 2:
        shifts = np.array([6, 4, 2, 0], dtype=np.uint8)
    elif bpc == 4:
        shifts = np.array([4, 0], dtype=np.uint8)
    else:
        raise ValueError(f'Unsupported bits-per-channel value: {bpc}')
    packed = np.bitwise_or.reduce(grouped << shifts, axis=1)
    return packed.tobytes()


def calculate_capacity_bytes(width: int, height: int, bpc: int = 1) -> int:
    """Return usable payload capacity in bytes (excluding the 18-byte STG2 header)."""
    if bpc not in (1, 2, 4):
        raise ValueError('bpc must be 1, 2, or 4')
    total_bytes = (width * height * 3 * bpc) // 8
    return max(0, total_bytes - HEADER_SIZE)


def compute_psnr(original: np.ndarray, modified: np.ndarray) -> tuple[float, float | None]:
    """Compute Mean Squared Error and Peak Signal-to-Noise Ratio (dB) between two RGB arrays."""
    diff = original.astype(np.float64) - modified.astype(np.float64)
    mse = float(np.mean(diff * diff))
    if mse == 0.0:
        return 0.0, None
    psnr = 10.0 * math.log10((255.0 ** 2) / mse)
    return mse, round(psnr, 2)


def _pack_file_inner_payload(filename: str, mime_type: str, file_bytes: bytes) -> bytes:
    """Serialize file metadata + bytes for KIND_FILE embedding."""
    safe_name = os.path.basename(filename or 'secret.bin')[:255]
    meta = json.dumps({'filename': safe_name, 'mime': mime_type or 'application/octet-stream'}).encode('utf-8')
    if len(meta) > 65535:
        raise StegoFormatError('Filename metadata is too long.')
    return struct.pack('>H', len(meta)) + meta + file_bytes


def _unpack_file_inner_payload(inner: bytes) -> tuple[str, str, bytes]:
    """Deserialize KIND_FILE payload back into (filename, mime_type, file_bytes)."""
    if len(inner) < 2:
        raise StegoFormatError('Corrupted file metadata header.')
    meta_len = struct.unpack('>H', inner[:2])[0]
    if len(inner) < 2 + meta_len:
        raise StegoFormatError('Corrupted file payload.')
    meta = json.loads(inner[2:2 + meta_len].decode('utf-8'))
    return (
        os.path.basename(meta.get('filename') or 'extracted.bin'),
        meta.get('mime') or 'application/octet-stream',
        inner[2 + meta_len:],
    )


def embed_payload_in_image(
    cover_file,
    *,
    text: str | None = None,
    secret_file_name: str | None = None,
    secret_file_bytes: bytes | None = None,
    secret_mime_type: str | None = None,
    password: str = '',
    bpc: int = 1,
    scatter: bool = False,
    compress: bool = True,
) -> EmbedResult:
    """Embed UTF-8 text or arbitrary file bytes into a cover image via LSB steganography."""
    if bpc not in (1, 2, 4):
        raise StegoFormatError('Bits per channel must be 1, 2, or 4.')

    if text is not None:
        if not text:
            raise StegoFormatError('Please enter text to hide inside the image.')
        kind = KIND_TEXT
        inner = text.encode('utf-8')
    elif secret_file_bytes is not None:
        if len(secret_file_bytes) == 0:
            raise StegoFormatError('Uploaded secret file is empty.')
        kind = KIND_FILE
        mime = secret_mime_type or mimetypes.guess_type(secret_file_name or '')[0] or 'application/octet-stream'
        inner = _pack_file_inner_payload(secret_file_name or 'secret.bin', mime, secret_file_bytes)
    else:
        raise StegoFormatError('Provide either secret text or a secret file to hide.')

    img = _open_image(cover_file)
    orig_rgb, alpha = _normalize_cover_image(img)
    height, width, _ = orig_rgb.shape
    capacity = calculate_capacity_bytes(width, height, bpc)

    flags = 0
    body = inner
    compressed_used = False
    if compress:
        compressed = zlib.compress(inner, level=6)
        if len(compressed) < len(inner):
            body = compressed
            flags |= FLAG_COMPRESSED
            compressed_used = True

    encrypted_used = False
    if password:
        body = encrypt_blob(body, password)
        flags |= FLAG_ENCRYPTED
        encrypted_used = True

    scattered_used = False
    if scatter:
        if not password:
            raise StegoAuthError('Keyed pixel scatter requires a passphrase.')
        flags |= FLAG_SCATTERED
        scattered_used = True

    if len(body) > capacity:
        raise StegoCapacityError(
            f'Payload needs {len(body):,} bytes, but this image holds at most '
            f'{capacity:,} bytes at {bpc} bit(s)/channel. Use a larger cover image or increase bit depth.'
        )

    crc = zlib.crc32(body) & 0xFFFFFFFF
    header = struct.pack(HEADER_FMT, MAGIC_STEGO, VERSION, kind, flags, bpc, len(body), crc, 0)
    packet = header + body
    chunks = _bytes_to_chunks(packet, bpc)

    flat = orig_rgb.reshape(-1).copy()
    mask = np.uint8(0xFF ^ ((1 << bpc) - 1))

    if scattered_used:
        perm = _scatter_permutation(flat.size, password)
        target_indices = perm[:chunks.size]
    else:
        target_indices = np.arange(chunks.size, dtype=np.int64)

    flat[target_indices] = (flat[target_indices] & mask) | chunks
    stego_rgb = flat.reshape(orig_rgb.shape)

    mse, psnr_db = compute_psnr(orig_rgb, stego_rgb)
    png_bytes = _array_to_png_bytes(stego_rgb, alpha)

    return EmbedResult(
        png_bytes=png_bytes,
        width=width,
        height=height,
        channels_used=int(chunks.size),
        capacity_bytes=capacity,
        payload_bytes=len(body),
        capacity_used_pct=round((len(body) / capacity) * 100, 2) if capacity else 100.0,
        bpc=bpc,
        encrypted=encrypted_used,
        scattered=scattered_used,
        compressed=compressed_used,
        psnr_db=psnr_db,
        mse=round(mse, 6),
    )


def _try_extract_mode(flat: np.ndarray, bpc: int, perm: np.ndarray | None) -> tuple[int, int, bytes] | None:
    """Attempt to read and validate an STG2 header + payload at a specific bpc and channel order."""
    per_byte = 8 // bpc
    header_chunks_count = HEADER_SIZE * per_byte
    if flat.size < header_chunks_count:
        return None

    bit_mask = np.uint8((1 << bpc) - 1)
    if perm is not None:
        hdr_chunks = flat[perm[:header_chunks_count]] & bit_mask
    else:
        hdr_chunks = flat[:header_chunks_count] & bit_mask

    hdr_bytes = _chunks_to_bytes(hdr_chunks, bpc)
    if len(hdr_bytes) < HEADER_SIZE or hdr_bytes[:4] != MAGIC_STEGO:
        return None

    _, version, kind, flags, hdr_bpc, body_len, expected_crc, _ = struct.unpack(HEADER_FMT, hdr_bytes)
    if version != VERSION or hdr_bpc != bpc or kind not in (KIND_TEXT, KIND_FILE):
        return None

    total_chunks_needed = (HEADER_SIZE + body_len) * per_byte
    if total_chunks_needed > flat.size:
        return None

    if perm is not None:
        all_chunks = flat[perm[:total_chunks_needed]] & bit_mask
    else:
        all_chunks = flat[:total_chunks_needed] & bit_mask

    raw_bytes = _chunks_to_bytes(all_chunks, bpc)
    body = raw_bytes[HEADER_SIZE:HEADER_SIZE + body_len]
    if (zlib.crc32(body) & 0xFFFFFFFF) != expected_crc:
        return None

    return kind, flags, body


def extract_payload_from_image(stego_file, password: str = '') -> ExtractResult:
    """Auto-detect BPC/scatter and extract hidden text or file from a stego image."""
    img = _open_image(stego_file)
    rgb, _ = _normalize_cover_image(img)
    flat = rgb.reshape(-1)

    found = None
    # Try sequential order first across 1, 2, 4 bpc
    for bpc in (1, 2, 4):
        found = _try_extract_mode(flat, bpc, perm=None)
        if found is not None:
            used_bpc = bpc
            break

    # If not found sequentially and a password is supplied, try keyed scatter order
    if found is None and password:
        perm = _scatter_permutation(flat.size, password)
        for bpc in (1, 2, 4):
            found = _try_extract_mode(flat, bpc, perm=perm)
            if found is not None:
                used_bpc = bpc
                break

    if found is None:
        hint = (
            'No hidden StegaVault payload found. Note that JPEG compression destroys LSB data, '
            'and Keyed Scatter images require the exact passphrase to locate bits.'
        )
        raise StegoNotFoundError(hint)

    kind, flags, body = found
    encrypted = bool(flags & FLAG_ENCRYPTED)
    compressed = bool(flags & FLAG_COMPRESSED)
    scattered = bool(flags & FLAG_SCATTERED)

    if encrypted:
        body = decrypt_blob(body, password)

    if compressed:
        try:
            body = zlib.decompress(body)
        except zlib.error as exc:
            raise StegoFormatError('Failed to decompress extracted payload.') from exc

    if kind == KIND_TEXT:
        try:
            text = body.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise StegoFormatError('Extracted bytes are not valid UTF-8 text.') from exc
        return ExtractResult(
            kind='text',
            text=text,
            bpc=used_bpc,
            encrypted=encrypted,
            scattered=scattered,
            compressed=compressed,
        )

    filename, mime_type, file_bytes = _unpack_file_inner_payload(body)
    return ExtractResult(
        kind='file',
        filename=filename,
        mime_type=mime_type,
        file_bytes=file_bytes,
        bpc=used_bpc,
        encrypted=encrypted,
        scattered=scattered,
        compressed=compressed,
    )


def hide_image_in_image(cover_file, secret_file, bits: int = 4) -> ImageStegoResult:
    """Hide a secret image inside a cover image using MSB-to-LSB bit substitution."""
    if bits not in (2, 3, 4):
        raise StegoFormatError('Bit depth for image-in-image must be 2, 3, or 4.')

    cover_img = _open_image(cover_file)
    secret_img = _open_image(secret_file)

    cover_rgb, alpha = _normalize_cover_image(cover_img)
    height, width, _ = cover_rgb.shape

    secret_resized = ImageOps.exif_transpose(secret_img).convert('RGB').resize(
        (width, height),
        Image.Resampling.LANCZOS,
    )
    secret_rgb = np.array(secret_resized, dtype=np.uint8)

    clear_mask = np.uint8(0xFF ^ ((1 << bits) - 1))
    stego_rgb = (cover_rgb & clear_mask) | (secret_rgb >> (8 - bits))
    _, psnr_db = compute_psnr(cover_rgb, stego_rgb)

    return ImageStegoResult(
        png_bytes=_array_to_png_bytes(stego_rgb, alpha),
        width=width,
        height=height,
        bits=bits,
        psnr_db=psnr_db,
    )


def reveal_image_from_image(stego_file, bits: int = 4) -> ImageStegoResult:
    """Extract a hidden secret image embedded with MSB-to-LSB bit substitution."""
    if bits not in (2, 3, 4):
        raise StegoFormatError('Bit depth for image-in-image must be 2, 3, or 4.')

    img = _open_image(stego_file)
    stego_rgb, _ = _normalize_cover_image(img)
    height, width, _ = stego_rgb.shape

    low_mask = np.uint8((1 << bits) - 1)
    revealed = (stego_rgb & low_mask) << (8 - bits)

    return ImageStegoResult(
        png_bytes=_array_to_png_bytes(revealed, None),
        width=width,
        height=height,
        bits=bits,
    )


def encrypt_image_aes(image_file, password: str) -> ImageCryptoResult:
    """Encrypt an entire image with AES-256-GCM and pack it as a viewable noise PNG."""
    if not password:
        raise StegoAuthError('Please enter an encryption password.')

    img = _open_image(image_file)
    img = ImageOps.exif_transpose(img)
    orig_buf = io.BytesIO()
    img.save(orig_buf, format='PNG')
    orig_png_bytes = orig_buf.getvalue()

    enc_blob = encrypt_blob(orig_png_bytes, password)
    packet = struct.pack('>4sI', MAGIC_IMG_ENC, len(enc_blob)) + enc_blob

    pixels_needed = math.ceil(len(packet) / 3)
    width = max(64, math.isqrt(pixels_needed))
    height = math.ceil(pixels_needed / width)
    total_bytes = width * height * 3

    pad_len = total_bytes - len(packet)
    canvas = packet + (os.urandom(pad_len) if pad_len > 0 else b'')
    arr = np.frombuffer(canvas, dtype=np.uint8).reshape((height, width, 3))
    out_png = _array_to_png_bytes(arr, None)

    return ImageCryptoResult(
        png_bytes=out_png,
        width=width,
        height=height,
        original_bytes=len(orig_png_bytes),
        encrypted_bytes=len(enc_blob),
    )


def decrypt_image_aes(encrypted_file, password: str) -> ImageCryptoResult:
    """Decrypt an AES-256-GCM noise PNG created by encrypt_image_aes."""
    if not password:
        raise StegoAuthError('Please enter the decryption password.')

    img = _open_image(encrypted_file)
    arr = np.array(img.convert('RGB'), dtype=np.uint8)
    raw = arr.tobytes()

    if len(raw) < 8 or raw[:4] != MAGIC_IMG_ENC:
        raise StegoFormatError('This image is not a valid StegaVault AES-GCM encrypted container.')

    blob_len = struct.unpack('>I', raw[4:8])[0]
    if 8 + blob_len > len(raw):
        raise StegoFormatError('Encrypted image container is truncated or corrupted.')

    enc_blob = raw[8:8 + blob_len]
    plaintext_png = decrypt_blob(enc_blob, password)

    try:
        dec_img = Image.open(io.BytesIO(plaintext_png))
        dec_img.load()
    except (UnidentifiedImageError, OSError) as exc:
        raise StegoFormatError('Decrypted data is not a valid image.') from exc

    return ImageCryptoResult(
        png_bytes=plaintext_png,
        width=dec_img.width,
        height=dec_img.height,
        original_bytes=len(plaintext_png),
        encrypted_bytes=blob_len,
    )


def _to_data_uri(png_bytes: bytes) -> str:
    return 'data:image/png;base64,' + base64.b64encode(png_bytes).decode('ascii')


def _shannon_entropy(channel: np.ndarray) -> float:
    counts = np.bincount(channel.ravel(), minlength=256)
    probs = counts[counts > 0] / channel.size
    return float(-np.sum(probs * np.log2(probs)))


def _chi_square_lsb(channel: np.ndarray) -> float:
    """Pair-of-Values chi-square score on LSB pairs (2k, 2k+1). Lower values indicate uniformized LSBs."""
    hist = np.bincount(channel.ravel(), minlength=256).astype(np.float64)
    even = hist[0::2]
    odd = hist[1::2]
    expected = (even + odd) / 2.0
    valid = expected > 5.0
    if not np.any(valid):
        return 0.0
    chi2 = np.sum(((even[valid] - expected[valid]) ** 2) / expected[valid])
    return float(chi2 / np.sum(valid))


def analyze_image(image_file) -> dict:
    """Perform LSB plane extraction, statistical steganalysis, and metadata inspection."""
    img = _open_image(image_file)
    orig_format = img.format or 'UNKNOWN'
    orig_mode = img.mode

    # Collect metadata before transposing/converting
    metadata_items: list[dict[str, str]] = []
    for k, v in (img.info or {}).items():
        if k in ('icc_profile',):
            metadata_items.append({'key': str(k), 'value': f'<binary {len(v)} bytes>'})
        else:
            metadata_items.append({'key': str(k), 'value': str(v)[:500]})

    try:
        exif = img.getexif()
        for tag_id, value in exif.items():
            tag_name = ExifTags.TAGS.get(tag_id, f'Tag {tag_id}')
            metadata_items.append({'key': f'EXIF:{tag_name}', 'value': str(value)[:500]})
    except Exception:
        pass

    rgb, _ = _normalize_cover_image(img)
    height, width, _ = rgb.shape

    # LSB bit-plane visualizations (scaled 0/255)
    combined_lsb = (rgb & 1) * 255
    r_lsb = np.repeat(((rgb[:, :, 0:1] & 1) * 255), 3, axis=2)
    g_lsb = np.repeat(((rgb[:, :, 1:2] & 1) * 255), 3, axis=2)
    b_lsb = np.repeat(((rgb[:, :, 2:3] & 1) * 255), 3, axis=2)

    channel_stats = []
    chi_scores = []
    for idx, name in enumerate(('Red', 'Green', 'Blue')):
        ch = rgb[:, :, idx]
        ones_pct = float(np.mean(ch & 1) * 100.0)
        chi_norm = _chi_square_lsb(ch)
        chi_scores.append(chi_norm)
        channel_stats.append({
            'name': name,
            'entropy': round(_shannon_entropy(ch), 3),
            'lsb_one_pct': round(ones_pct, 2),
            'lsb_zero_pct': round(100.0 - ones_pct, 2),
            'chi_norm': round(chi_norm, 3),
        })

    avg_chi = sum(chi_scores) / len(chi_scores)
    avg_balance_delta = sum(abs(s['lsb_one_pct'] - 50.0) for s in channel_stats) / 3.0

    # Check if an STG2 header is present in sequential mode
    flat = rgb.reshape(-1)
    detected_header = None
    for bpc in (1, 2, 4):
        res = _try_extract_mode(flat, bpc, perm=None)
        if res is not None:
            kind, flags, body = res
            detected_header = {
                'bpc': bpc,
                'kind': 'Text' if kind == KIND_TEXT else 'File',
                'encrypted': bool(flags & FLAG_ENCRYPTED),
                'compressed': bool(flags & FLAG_COMPRESSED),
                'payload_bytes': len(body),
            }
            break

    is_aes_container = False
    raw_bytes = rgb.tobytes()
    if len(raw_bytes) >= 8 and raw_bytes[:4] == MAGIC_IMG_ENC:
        is_aes_container = True

    if detected_header:
        verdict = 'StegaVault STG2 Payload Detected'
        verdict_level = 'detected'
    elif is_aes_container:
        verdict = 'StegaVault AES-GCM Encrypted Image Container'
        verdict_level = 'detected'
    elif avg_chi < 1.2 and avg_balance_delta < 1.5:
        verdict = 'High LSB Uniformity (Consistent with Hidden Data or Synthetic Noise)'
        verdict_level = 'warning'
    else:
        verdict = 'Natural Bit-Plane Distribution (No Sequential Anomaly Detected)'
        verdict_level = 'clean'

    return {
        'width': width,
        'height': height,
        'format': orig_format,
        'mode': orig_mode,
        'cap_1bpc': calculate_capacity_bytes(width, height, 1),
        'cap_2bpc': calculate_capacity_bytes(width, height, 2),
        'cap_4bpc': calculate_capacity_bytes(width, height, 4),
        'channel_stats': channel_stats,
        'verdict': verdict,
        'verdict_level': verdict_level,
        'detected_header': detected_header,
        'is_aes_container': is_aes_container,
        'metadata': metadata_items,
        'planes': {
            'combined': _to_data_uri(_array_to_png_bytes(combined_lsb)),
            'red': _to_data_uri(_array_to_png_bytes(r_lsb)),
            'green': _to_data_uri(_array_to_png_bytes(g_lsb)),
            'blue': _to_data_uri(_array_to_png_bytes(b_lsb)),
        },
    }


def strip_image_metadata(image_file) -> bytes:
    """Return a clean PNG copy of the image with EXIF and text metadata stripped."""
    img = _open_image(image_file)
    rgb, alpha = _normalize_cover_image(img)
    return _array_to_png_bytes(rgb, alpha)
