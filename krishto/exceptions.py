class KrishtoError(Exception):
    """Base exception for Krishto errors."""


class DecryptionError(KrishtoError):
    """The blob is corrupt, unsupported, or has the wrong password/context."""


class InvalidKeyError(KrishtoError):
    """A password or key is missing or invalid."""


class MissingDependencyError(KrishtoError):
    """An optional cryptography backend is unavailable."""
