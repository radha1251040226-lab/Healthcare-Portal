import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# =============================================================
# MASTER KEY — stays on the Platform Server ONLY.
# In production: load from a secret manager / env variable.
# We derive a 32-byte (256-bit) key from the env var
# HEALTHCARE_MASTER_KEY (hex-encoded). If not set, a default
# dev key is used (never use the default in production).
# =============================================================

_ENV_KEY = os.environ.get("HEALTHCARE_MASTER_KEY", "")

if _ENV_KEY:
    MASTER_KEY = bytes.fromhex(_ENV_KEY)
else:
    # 32-byte dev key — replace with a real secret in production
    MASTER_KEY = bytes.fromhex(
        "4a8f3c2e1b7d6a5f9e0c4b3d2a1f8e7c"
        "6b5a4d3e2f1c0b9a8d7e6f5c4b3a2d1e"
    )


def encrypt_field(plaintext: str) -> str:
    """
    Encrypt a string field with AES-256-GCM.
    Returns a base64-encoded string: nonce(12B) + ciphertext + tag(16B).
    Returns empty string if plaintext is None or empty.
    """
    if not plaintext:
        return ""

    aesgcm = AESGCM(MASTER_KEY)
    nonce = os.urandom(12)                          # 96-bit random nonce
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    # ciphertext already includes the 16-byte GCM authentication tag
    blob = nonce + ciphertext
    return base64.b64encode(blob).decode("utf-8")


def decrypt_field(encrypted_b64: str) -> str:
    """
    Decrypt a base64-encoded AES-256-GCM blob.
    Returns the original plaintext string.
    Returns empty string if input is None or empty.
    """
    if not encrypted_b64:
        return ""

    blob = base64.b64decode(encrypted_b64.encode("utf-8"))
    nonce = blob[:12]
    ciphertext = blob[12:]
    aesgcm = AESGCM(MASTER_KEY)
    plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext_bytes.decode("utf-8")


def encrypt_record(record: dict) -> dict:
    """
    Encrypt the four sensitive medical fields in a record dict.
    Returns a new dict with encrypted values.
    """
    sensitive_fields = ["disease", "treatment", "medicine", "treatment_duration"]
    encrypted = dict(record)
    for field in sensitive_fields:
        encrypted[field] = encrypt_field(record.get(field) or "")
    return encrypted


def decrypt_record(record: dict) -> dict:
    """
    Decrypt the four sensitive medical fields in a record dict.
    Returns a new dict with plaintext values.
    """
    sensitive_fields = ["disease", "treatment", "medicine", "treatment_duration"]
    decrypted = dict(record)
    for field in sensitive_fields:
        try:
            decrypted[field] = decrypt_field(record.get(field) or "")
        except Exception:
            # If decryption fails (e.g. legacy plaintext row), keep as-is
            decrypted[field] = record.get(field) or ""
    return decrypted
