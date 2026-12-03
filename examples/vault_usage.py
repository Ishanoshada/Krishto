import getpass
import os
from pathlib import Path

from krishto import Vault


def main() -> None:
    password = os.environ.get("KRISHTO_PASSWORD") or getpass.getpass("Vault password: ")
    vault = Vault(str(Path("example-vault.krs")), password)

    vault.set("service", "demo")
    vault.set("settings", {"theme": "midnight", "notifications": True})

    print("Vault keys:", ", ".join(vault.keys()))
    print("Settings:", vault.get("settings"))


if __name__ == "__main__":
    main()
