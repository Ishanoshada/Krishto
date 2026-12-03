from pathlib import Path

import pytest

from krishto import DecryptionError, Encryption_methods, Krishto, Vault, codec


@pytest.mark.parametrize("backend", ["stdlib", "aesgcm", "chacha20"])
def test_text_roundtrip(backend):
    if backend != "stdlib":
        pytest.importorskip("cryptography")
    k = Krishto("correct horse battery staple", backend=backend)
    token = k.encrypt("Hello, 2026!", aad="user:42")
    assert k.decrypt(token, aad="user:42") == "Hello, 2026!"


def test_wrong_password_and_tamper_fail():
    k = Krishto("right-password", backend="stdlib")
    token = k.encrypt("secret")
    blob = bytearray(base64_decode(token))
    blob[-1] ^= 1

    with pytest.raises(DecryptionError):
        Krishto("wrong-password", backend="stdlib").decrypt(token)
    with pytest.raises(DecryptionError):
        k.decrypt_bytes(bytes(blob))


def test_aad_mismatch_fails():
    k = Krishto("password", backend="stdlib")
    token = k.encrypt("secret", aad="tenant-a")
    with pytest.raises(DecryptionError):
        k.decrypt(token, aad="tenant-b")


def test_file_roundtrip(tmp_path: Path):
    k = Krishto("password", backend="stdlib")
    source = tmp_path / "secret.txt"
    source.write_text("top secret")
    encrypted = k.encrypt_file(source)
    decrypted = k.decrypt_file(encrypted, tmp_path / "secret.out")
    assert decrypted.read_text() == "top secret"


def test_vault_roundtrip(tmp_path: Path):
    path = tmp_path / "vault.krs"
    vault = Vault(str(path), "password", backend="stdlib")
    vault.set("api_key", "abc123")
    vault.set("config", {"region": "eu"})

    reopened = Vault(str(path), "password", backend="stdlib")
    assert reopened.get("api_key") == "abc123"
    assert reopened.get("config")["region"] == "eu"
    assert reopened.delete("missing") is False
    assert reopened.delete("api_key") is True


def test_legacy_names():
    k = Encryption_methods("password", backend="stdlib")
    token = k.E2D_1("legacy")
    assert k.D2E_2(token) == "legacy"


def test_encrypted_python_codec():
    blob = codec.compile_encrypted("answer = 40 + 2", "password", backend="stdlib")
    namespace = codec.load_encrypted(blob, "password", backend="stdlib")
    assert namespace["answer"] == 42


def base64_decode(token: str) -> bytes:
    import base64
    return base64.urlsafe_b64decode(token.encode("ascii"))
