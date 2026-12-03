import getpass
import os

from krishto.codec import compile_encrypted, load_encrypted


def main() -> None:
    password = os.environ.get("KRISHTO_PASSWORD") or getpass.getpass("Module password: ")
    trusted_source = """
def greet(name):
    return f"Hello, {name}!"
"""
    blob = compile_encrypted(trusted_source, password)
    namespace = load_encrypted(blob, password)
    print(namespace["greet"]("Krishto"))


if __name__ == "__main__":
    main()
