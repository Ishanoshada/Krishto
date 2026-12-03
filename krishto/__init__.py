"""Krishto: modern, versioned, authenticated encryption for Python."""

from .core import Krishto
from .exceptions import (
    DecryptionError,
    InvalidKeyError,
    KrishtoError,
    MissingDependencyError,
)
from .vault import Vault
from .codec import compile_encrypted, load_encrypted

__version__ = "1.0.0"

# Compatibility names retained for the 0.2 API.
Encryption_methods = Krishto
crypto = Krishto
crypto_V2 = Krishto
crypto_V3 = Krishto

__all__ = [
    "Krishto",
    "Vault",
    "compile_encrypted",
    "load_encrypted",
    "DecryptionError",
    "InvalidKeyError",
    "KrishtoError",
    "MissingDependencyError",
    "Encryption_methods",
    "crypto",
    "crypto_V2",
    "crypto_V3",
    "__version__",
]
