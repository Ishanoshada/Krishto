import json
import os
from pathlib import Path
from typing import Any, Optional

from .core import Krishto


class Vault:
    def __init__(self, path: str, password: str, backend: str = "auto"):
        self.path = Path(path)
        self._k = Krishto(password, backend=backend)
        self._data: dict[str, Any] = {}
        if self.path.exists():
            self.load()

    def load(self) -> None:
        plaintext = self._k.decrypt_bytes(self.path.read_bytes())
        data = json.loads(plaintext.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Vault contents must be a JSON object")
        self._data = data

    def save(self) -> None:
        plaintext = json.dumps(self._data, ensure_ascii=False, sort_keys=True).encode("utf-8")
        blob = self._k.encrypt_bytes(plaintext)
        temporary = self.path.with_name(self.path.name + ".tmp")
        temporary.write_bytes(blob)
        os.replace(temporary, self.path)

    def set(self, key: str, value: Any) -> None:
        self._data[key] = value
        self.save()

    def get(self, key: str, default: Optional[Any] = None) -> Any:
        return self._data.get(key, default)

    def delete(self, key: str) -> bool:
        if key not in self._data:
            return False
        del self._data[key]
        self.save()
        return True

    def keys(self) -> list[str]:
        return sorted(self._data)
