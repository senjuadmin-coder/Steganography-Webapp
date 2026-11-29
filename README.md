# StegaVault — Upgraded Steganography & Cryptographic Web App

A modernized Django web application for image steganography, authenticated image encryption, and steganalysis forensics.

## Key Features & Upgrades

- **LSB Text & File Steganography (`/encryption/`, `/decryption/`)**:
  - Hide UTF-8 text or **any arbitrary file** (preserving filename & MIME type) inside lossless PNG output.
  - Configurable **1, 2, or 4 bits-per-channel (BPC)** with live client-side capacity metering and server-side PSNR quality metrics.
  - Optional **PBKDF2-HMAC-SHA256 (310,000 iterations) + AES-256-GCM** payload encryption.
  - Optional **Keyed PRNG Pixel Scatter** so hidden bits are distributed pseudo-randomly instead of clustered at the top-left corner.
  - Automatic `zlib` payload compression and CRC32 integrity verification.
  - Auto-detection on reveal (detects BPC, sequential vs. scatter, text vs. file).
- **Image-in-Image Steganography (`/image-stego/`)**:
  - Hide a secret image inside a cover image using 2, 3, or 4-bit MSB-to-LSB bit-plane substitution and reconstruct it back.
- **AES-256-GCM Full Image Encryption (`/encrypt/`, `/decrypt/`)**:
  - Replaces legacy ECB mode with authenticated AES-256-GCM packed into a valid, viewable cryptographic noise PNG container.
- **Steganalysis & Forensics Lab (`/analyze/`)**:
  - Visualizes Red, Green, Blue, and Combined LSB bit-planes.
  - Computes per-channel Shannon entropy, LSB 0/1 balance, Pair-of-Values Chi-square uniformity score, and STG2/STGE signature checks.
  - Displays EXIF / PNG metadata and provides a 1-click **Metadata-Stripped PNG** export.
- **Personal Vault (`/history/`)**:
  - Optional user registration/login with saved operation history and output downloads.

## Running Locally

```powershell
# From the repository root
.\.venv\Scripts\python.exe stegano_project\manage.py migrate
.\.venv\Scripts\python.exe stegano_project\manage.py runserver
```

## Running Tests

```powershell
.\.venv\Scripts\python.exe stegano_project\manage.py test stegano_app
```
