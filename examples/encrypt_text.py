import getpass
import os

from krishto import Krishto


def main() -> None:
    password = os.environ.get("KRISHTO_PASSWORD") or getpass.getpass("Encryption password: ")
    krishto = Krishto(password)
    aad = "demo:message:v1"
    message = "A private message for 2026."

    token = krishto.encrypt(message, aad=aad)
    print("Encrypted token:", token)
    print("Decrypted message:", krishto.decrypt(token, aad=aad))


if __name__ == "__main__":
    main()
