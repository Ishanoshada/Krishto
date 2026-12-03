import getpass
import os

from krishto import Encryption_methods


def main() -> None:
    password = os.environ.get("KRISHTO_PASSWORD") or getpass.getpass("Encryption password: ")
    legacy = Encryption_methods(password)
    encrypted = legacy.E2D_1("Existing applications can migrate gradually.")
    print("Encrypted token:", encrypted)
    print("Decrypted text:", legacy.D2E_2(encrypted))


if __name__ == "__main__":
    main()
