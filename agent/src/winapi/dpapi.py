"""Encrypt device secrets at rest with Windows DPAPI (CryptProtectData), via ctypes.

Machine scope (`CRYPTPROTECT_LOCAL_MACHINE`) is used because the enroll CLI runs as an
administrator while the service runs as SYSTEM: both must decrypt. Machine scope alone would let
any local account decrypt, so the credentials file is *also* restricted to SYSTEM/Administrators
(`winapi.acl.restrict_file_to_admins`). DPAPI adds: a copied file is useless on another machine.
"""

from __future__ import annotations

import ctypes
import os
from typing import Protocol

CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4
_ENTROPY = b"OpenGuardKids/agent-credentials/v1"


class DpapiError(RuntimeError):
    pass


class SecretProtector(Protocol):
    def protect(self, data: bytes) -> bytes: ...

    def unprotect(self, blob: bytes) -> bytes: ...


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> tuple[_Blob, ctypes.Array[ctypes.c_char]]:
    buf = ctypes.create_string_buffer(data, len(data))
    return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


class DpapiProtector:
    """Real DPAPI (Windows only, no admin needed)."""

    def __init__(self) -> None:
        if os.name != "nt":
            raise DpapiError("DPAPI chỉ có trên Windows")
        self._crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
        self._kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]

    def _call(self, fn: object, data: bytes, *, protect: bool) -> bytes:
        blob_in, _keep_in = _blob(data)
        entropy, _keep_e = _blob(_ENTROPY)
        blob_out = _Blob()
        flags = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE
        args = (
            (ctypes.byref(blob_in), "OpenGuard Kids", ctypes.byref(entropy))
            if protect
            else (ctypes.byref(blob_in), None, ctypes.byref(entropy))
        )
        ok = fn(*args, None, None, flags, ctypes.byref(blob_out))  # type: ignore[operator]
        if not ok:
            raise DpapiError(f"DPAPI thất bại (mã {ctypes.GetLastError()})")  # type: ignore[attr-defined]
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            self._kernel32.LocalFree(blob_out.pbData)

    def protect(self, data: bytes) -> bytes:
        return self._call(self._crypt32.CryptProtectData, data, protect=True)

    def unprotect(self, blob: bytes) -> bytes:
        return self._call(self._crypt32.CryptUnprotectData, blob, protect=False)
