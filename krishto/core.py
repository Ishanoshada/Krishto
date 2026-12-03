import base64
from pathlib import Path
from typing import Optional, Union

from . import backends
from .exceptions import InvalidKeyError

PathLike = Union[str, Path]


class Krishto:
    def __init__(self, password: Optional[str] = None, backend: str = "auto"):
        if backend not in ("auto", "stdlib", "aesgcm", "chacha20", "cryptography"):
            raise ValueError(f"Unknown backend: {backend!r}")
        self._password = password
        self.backend = "aesgcm" if backend == "cryptography" else backend

    def _password_or(self, password: Optional[str]) -> str:
        value = password if password is not None else self._password
        if not value:
            raise InvalidKeyError("No password supplied")
        return value

    def encrypt(self, text: str, password: Optional[str] = None, aad: str = "") -> str:
        blob = self.encrypt_bytes(
            text.encode("utf-8"),
            password=password,
            aad=aad.encode("utf-8"),
        )
        return base64.urlsafe_b64encode(blob).decode("ascii")

    def decrypt(self, token: str, password: Optional[str] = None, aad: str = "") -> str:
        try:
            blob = base64.urlsafe_b64decode(token.encode("ascii"))
        except Exception as exc:
            raise InvalidKeyError("Token is not valid base64url") from exc
        return self.decrypt_bytes(
            blob,
            password=password,
            aad=aad.encode("utf-8"),
        ).decode("utf-8")

    def encrypt_bytes(self, data: bytes, password: Optional[str] = None, aad: bytes = b"") -> bytes:
        return backends.encrypt_bytes(data, self._password_or(password), aad, self.backend)

    def decrypt_bytes(self, data: bytes, password: Optional[str] = None, aad: bytes = b"") -> bytes:
        return backends.decrypt_bytes(data, self._password_or(password), aad, self.backend)

    def encrypt_file(self, src: PathLike, dst: Optional[PathLike] = None, password: Optional[str] = None) -> Path:
        src = Path(src)
        dst = Path(dst) if dst is not None else src.with_name(src.name + ".krs")
        dst.write_bytes(self.encrypt_bytes(src.read_bytes(), password=password))
        return dst

    def decrypt_file(self, src: PathLike, dst: Optional[PathLike] = None, password: Optional[str] = None) -> Path:
        src = Path(src)
        if dst is None:
            dst = src.with_suffix("") if src.suffix == ".krs" else src.with_name(src.name + ".dec")
        dst = Path(dst)
        dst.write_bytes(self.decrypt_bytes(src.read_bytes(), password=password))
        return dst

    # Original 0.2 names
    def E2D_1(self, text: str, password: Optional[str] = None) -> str:
        return self.encrypt(text, password=password)

    def D2E_2(self, token: str, password: Optional[str] = None) -> str:
        return self.decrypt(token, password=password)
