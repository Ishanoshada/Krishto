import argparse
import getpass
import os
from pathlib import Path

from krishto import Krishto


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypt or decrypt a file with Krishto.")
    parser.add_argument("path", type=Path, help="File to encrypt or decrypt")
    parser.add_argument("--decrypt", action="store_true", help="Decrypt the input file")
    parser.add_argument("--output", type=Path, help="Optional output file path")
    args = parser.parse_args()

    password = os.environ.get("KRISHTO_PASSWORD") or getpass.getpass("Encryption password: ")
    krishto = Krishto(password)
    if args.decrypt:
        result = krishto.decrypt_file(args.path, args.output)
    else:
        result = krishto.encrypt_file(args.path, args.output)
    print(f"Wrote {result}")


if __name__ == "__main__":
    main()
