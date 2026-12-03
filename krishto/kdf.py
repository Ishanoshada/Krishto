import hashlib

SCRYPT_N = 1 << 14
SCRYPT_R = 8
SCRYPT_P = 1


def derive_key(password: str, salt: bytes, length: int = 32) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=length,
    )
