import argparse
import getpass
import sys

from .core import Krishto
from .exceptions import KrishtoError
from .vault import Vault


def _password(args: argparse.Namespace) -> str:
    if args.password:
        return args.password
    return getpass.getpass("Password: ")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="krishto", description="Modern authenticated encryption")
    parser.add_argument("--password", help="Password (prompted when omitted)")
    parser.add_argument("--backend", choices=["auto", "stdlib", "aesgcm", "chacha20"], default="auto")
    sub = parser.add_subparsers(dest="command", required=True)

    encrypt = sub.add_parser("encrypt")
    encrypt.add_argument("input", nargs="?")
    encrypt.add_argument("--file")
    encrypt.add_argument("--output")
    encrypt.add_argument("--aad", default="")

    decrypt = sub.add_parser("decrypt")
    decrypt.add_argument("input", nargs="?")
    decrypt.add_argument("--file")
    decrypt.add_argument("--output")
    decrypt.add_argument("--aad", default="")

    vault = sub.add_parser("vault")
    vault.add_argument("path")
    vault.add_argument("action", choices=["set", "get", "list", "delete"])
    vault.add_argument("key", nargs="?")
    vault.add_argument("value", nargs="?")

    args = parser.parse_args(argv)
    password = _password(args)
    try:
        k = Krishto(password, backend=args.backend)
        if args.command == "encrypt":
            if args.file:
                print(k.encrypt_file(args.file, args.output))
            else:
                print(k.encrypt(args.input or "", aad=args.aad))
        elif args.command == "decrypt":
            if args.file:
                print(k.decrypt_file(args.file, args.output))
            else:
                print(k.decrypt(args.input or "", aad=args.aad))
        elif args.command == "vault":
            v = Vault(args.path, password, backend=args.backend)
            if args.action == "set" and args.key is not None:
                v.set(args.key, args.value)
                print(f"set {args.key}")
            elif args.action == "get" and args.key:
                print(v.get(args.key))
            elif args.action == "delete" and args.key:
                print("deleted" if v.delete(args.key) else "not found")
            else:
                print("\n".join(v.keys()))
        return 0
    except (KrishtoError, ValueError, OSError) as exc:
        print(f"krishto: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
