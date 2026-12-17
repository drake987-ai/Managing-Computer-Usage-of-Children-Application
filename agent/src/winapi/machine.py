"""Machine identity for enrollment (P-1).

Only a salted SHA-256 of the Windows `MachineGuid` ever leaves the machine (NT2): the server can
recognise a re-install on the same computer without learning the raw identifier.
"""

from __future__ import annotations

import hashlib
import os

FINGERPRINT_SALT = b"OpenGuardKids/fingerprint/v1"
_KEY = r"SOFTWARE\Microsoft\Cryptography"


def machine_guid() -> str:
    if os.name != "nt":
        raise OSError("MachineGuid chỉ có trên Windows")
    import winreg

    flags = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _KEY, 0, flags) as key:
        value, _ = winreg.QueryValueEx(key, "MachineGuid")
    return str(value)


def fingerprint(guid: str) -> str:
    """sha256(MachineGuid || salt) as 64 lowercase hex chars (PROTOCOL P-1)."""
    return hashlib.sha256(guid.strip().lower().encode("utf-8") + FINGERPRINT_SALT).hexdigest()
