import marshal
from typing import Optional

from .core import Krishto


def compile_encrypted(source: str, password: str, filename: str = "<encrypted>", backend: str = "auto") -> bytes:
    code = compile(source, filename, "exec")
    return Krishto(password, backend=backend).encrypt_bytes(marshal.dumps(code))


def load_encrypted(
    blob: bytes,
    password: str,
    namespace: Optional[dict] = None,
    backend: str = "auto",
) -> dict:
    marshalled = Krishto(password, backend=backend).decrypt_bytes(blob)
    code = marshal.loads(marshalled)
    namespace = {} if namespace is None else namespace
    exec(code, namespace)
    return namespace
