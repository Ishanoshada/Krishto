import hashlib
import hmac
import secrets
from typing import Literal

from .exceptions import DecryptionError, MissingDependencyError
from .kdf import derive_key

MAGIC = b"KRSH"
FORMAT_VERSION = 1
STDLIB = 1
AES_GCM = 2
CHACHA20_POLY1305 = 3
SALT_SIZE = 16

BackendName = Literal["auto", "stdlib", "aesgcm", "chacha20"]


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(hmac.new(
            key,
            nonce + counter.to_bytes(8, "big"),
            hashlib.sha256,
        ).digest())
        counter += 1
    return bytes(output[:length])


def _stdlib_encrypt(plaintext: bytes, password: str, aad: bytes) -> bytes:
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(16)
    master = derive_key(password, salt, 64)
    enc_key, mac_key = master[:32], master[32:]
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, _keystream(enc_key, nonce, len(plaintext))))
    header = MAGIC + bytes([FORMAT_VERSION, STDLIB]) + salt + nonce + len(aad).to_bytes(4, "big") + aad
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    return header + ciphertext + tag


def _stdlib_decrypt(blob: bytes, password: str, aad: bytes) -> bytes:
    minimum = 4 + 1 + 1 + 16 + 16 + 4 + 32
    if len(blob) < minimum:
        raise DecryptionError("Blob is truncated")
    pos = 4
    version = blob[pos]
    pos += 1
    algorithm = blob[pos]
    pos += 1
    if version != FORMAT_VERSION:
        raise DecryptionError(f"Unsupported Krishto format version: {version}")
    if algorithm != STDLIB:
        raise DecryptionError("This blob does not use the stdlib backend")
    salt = blob[pos:pos + 16]
    pos += 16
    nonce = blob[pos:pos + 16]
    pos += 16
    aad_size = int.from_bytes(blob[pos:pos + 4], "big")
    pos += 4
    if aad_size > len(blob) - pos - 32:
        raise DecryptionError("AAD length is invalid")
    embedded_aad = blob[pos:pos + aad_size]
    pos += aad_size
    if not hmac.compare_digest(embedded_aad, aad):
        raise DecryptionError("AAD mismatch")
    ciphertext = blob[pos:-32]
    tag = blob[-32:]
    master = derive_key(password, salt, 64)
    enc_key, mac_key = master[:32], master[32:]
    expected = hmac.new(mac_key, blob[:pos] + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise DecryptionError("Authentication failed: wrong password or tampered data")
    return bytes(a ^ b for a, b in zip(ciphertext, _keystream(enc_key, nonce, len(ciphertext))))


def _load_crypto_classes():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
        return AESGCM, ChaCha20Poly1305
    except ImportError as exc:
        raise MissingDependencyError(
            "Cryptography backend unavailable. Install 'krishto[fast]' or use backend='stdlib'."
        ) from exc


def _crypto_encrypt(plaintext: bytes, password: str, aad: bytes, algorithm: int) -> bytes:
    AESGCM, ChaCha20Poly1305 = _load_crypto_classes()
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(12)
    key = derive_key(password, salt, 32)
    header = MAGIC + bytes([FORMAT_VERSION, algorithm]) + salt + nonce + len(aad).to_bytes(4, "big") + aad
    cipher = AESGCM(key) if algorithm == AES_GCM else ChaCha20Poly1305(key)
    return header + cipher.encrypt(nonce, plaintext, header)


def _crypto_decrypt(blob: bytes, password: str, aad: bytes) -> bytes:
    AESGCM, ChaCha20Poly1305 = _load_crypto_classes()
    if len(blob) < 4 + 1 + 1 + 16 + 12 + 4:
        raise DecryptionError("Blob is truncated")
    pos = 4
    version = blob[pos]
    pos += 1
    algorithm = blob[pos]
    pos += 1
    if version != FORMAT_VERSION:
        raise DecryptionError(f"Unsupported Krishto format version: {version}")
    if algorithm not in (AES_GCM, CHACHA20_POLY1305):
        raise DecryptionError(f"Unsupported algorithm: {algorithm}")
    salt = blob[pos:pos + 16]
    pos += 16
    nonce = blob[pos:pos + 12]
    pos += 12
    aad_size = int.from_bytes(blob[pos:pos + 4], "big")
    pos += 4
    if aad_size > len(blob) - pos:
        raise DecryptionError("AAD length is invalid")
    embedded_aad = blob[pos:pos + aad_size]
    pos += aad_size
    if not hmac.compare_digest(embedded_aad, aad):
        raise DecryptionError("AAD mismatch")
    ciphertext = blob[pos:]
    key = derive_key(password, salt, 32)
    cipher = AESGCM(key) if algorithm == AES_GCM else ChaCha20Poly1305(key)
    try:
        return cipher.decrypt(nonce, ciphertext, blob[:pos])
    except Exception as exc:
        raise DecryptionError("Authentication failed: wrong password or tampered data") from exc


def crypto_available() -> bool:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
        return True
    except ImportError:
        return False


def encrypt_bytes(
    plaintext: bytes,
    password: str,
    aad: bytes = b"",
    backend: BackendName = "auto",
) -> bytes:
    if backend == "stdlib":
        return _stdlib_encrypt(plaintext, password, aad)
    if backend in ("aesgcm", "chacha20"):
        algorithm = AES_GCM if backend == "aesgcm" else CHACHA20_POLY1305
        return _crypto_encrypt(plaintext, password, aad, algorithm)
    if backend == "auto":
        if crypto_available():
            return _crypto_encrypt(plaintext, password, aad, AES_GCM)
        return _stdlib_encrypt(plaintext, password, aad)
    raise ValueError(f"Unknown backend: {backend!r}")


def decrypt_bytes(
    blob: bytes,
    password: str,
    aad: bytes = b"",
    backend: BackendName = "auto",
) -> bytes:
    if len(blob) < 6 or blob[:4] != MAGIC:
        raise DecryptionError("Not a Krishto envelope")
    algorithm = blob[5]
    if algorithm == STDLIB:
        return _stdlib_decrypt(blob, password, aad)
    if algorithm in (AES_GCM, CHACHA20_POLY1305):
        return _crypto_decrypt(blob, password, aad)
    raise DecryptionError(f"Unsupported Krishto algorithm: {algorithm}")
