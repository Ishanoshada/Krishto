# krishto 1.0

Modern, versioned, authenticated encryption for Python.

Krishto 1.0 replaces the original 0.2 implementation with a clean cryptographic API,
backward-compatible names, secure defaults, an encrypted vault, file helpers, and a CLI.
It does not preserve or reproduce the 0.2 cipher format.

## Highlights

- AES-256-GCM and ChaCha20-Poly1305 through `cryptography`
- Zero-dependency HMAC-SHA256 Encrypt-then-MAC stdlib backend
- scrypt key derivation
- Versioned `KRSH` envelopes
- Authenticated associated data (AAD) for binding ciphertext to identity or context
- Atomic encrypted vault storage
- File encryption with `.krs` output
- Legacy 0.2 method names
- Type annotations and PEP 561 marker
- CLI for text, files, and vaults

## Install

```bash
pip install krishto
pip install "krishto[fast]"
```

The stdlib backend works without dependencies. `fast` enables AES-GCM and ChaCha20-Poly1305.

## Python API

```python
from krishto import Krishto

k = Krishto("use-a-strong-unique-password")
token = k.encrypt("hello", aad="user:42")
assert k.decrypt(token, aad="user:42") == "hello"

k.encrypt_file("secrets.env")
k.decrypt_file("secrets.env.krs")
```

Encryption creates a fresh random salt and nonce each time, so encrypting identical
text twice produces different tokens. Keep the password safe: Krishto cannot recover
data if you lose it.

Choose an explicit backend:

```python
Krishto("password", backend="stdlib")
Krishto("password", backend="aesgcm")
Krishto("password", backend="chacha20")
```

## Usage Examples

The [`examples/`](./examples/) folder contains five complete scripts covering text,
files, vault storage, encrypted Python code, and the legacy API. Install Krishto and
run an example from the project root:

```bash
python -m pip install -e ".[fast]"
python examples/encrypt_text.py
```

Each script prompts for a password instead of storing one in source code. You can
also set `KRISHTO_PASSWORD` in your environment for local automation; avoid putting
passwords directly in shell history or committed files.

| Script | Demonstrates |
|---|---|
| [`encrypt_text.py`](./examples/encrypt_text.py) | Text encryption, decryption, and AAD context binding |
| [`encrypt_file.py`](./examples/encrypt_file.py) | File encryption and decryption |
| [`vault_usage.py`](./examples/vault_usage.py) | Encrypted JSON-like key-value storage |
| [`encrypted_module.py`](./examples/encrypted_module.py) | Compile and load a trusted encrypted Python module |
| [`legacy_api.py`](./examples/legacy_api.py) | Compatibility with the 0.2 API names |

For example, encrypt a file with:

```bash
python examples/encrypt_file.py path/to/private.txt
```

## Encrypted Vault

```python
from krishto import Vault

vault = Vault("secrets.krs", "a strong password")
vault.set("api_key", "abc123")
vault.set("config", {"region": "eu"})

assert Vault("secrets.krs", "a strong password").get("api_key") == "abc123"
```

Vault writes are atomic: data is written to a temporary file and then replaced.

## CLI

```bash
krishto encrypt "hello"
krishto encrypt --file secrets.env --output secrets.env.krs
krishto decrypt --file secrets.env.krs --output secrets.env
krishto vault secrets.krs set api_key abc123
krishto vault secrets.krs get api_key
krishto vault secrets.krs list
```

Passwords can be supplied with `--password`, but interactive prompting is safer for shells and logs.

## Compatibility

```python
from krishto import Encryption_methods

k = Encryption_methods("password", backend="stdlib")
token = k.E2D_1("legacy text")
assert k.D2E_2(token) == "legacy text"
```

Also retained: `crypto`, `crypto_V2`, `crypto_V3`, and `E2D_1`/`D2E_2`.

## Encrypted Python Modules

```python
from krishto import codec

blob = codec.compile_encrypted("def greet(name): return f'Hello, {name}'", "password")
namespace = codec.load_encrypted(blob, "password")
print(namespace["greet"]("world"))
```

Encryption is not sandboxing. `load_encrypted` executes Python code and must only receive trusted,
authenticated blobs.

## Security Notes

- Use a strong, unique password or integrate Krishto with an application-specific key manager.
- Use AAD for values that identify the data, such as a user ID, tenant ID, or filename.
- Treat authentication failures as untrusted or corrupt input.
- The stdlib backend uses HMAC-SHA256 for both keystream generation and the final MAC; AES-GCM or
  ChaCha20-Poly1305 are preferred when `cryptography` is available.


  ![Views](https://dynamic-repo-badges.vercel.app/svg/count/7/Repository%20Views/krishto)

