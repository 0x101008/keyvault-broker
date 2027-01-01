"""Small optional Windows DPAPI wrapper for current-user password storage."""
from __future__ import annotations

import base64
import ctypes
import os
from pathlib import Path

from .core import VaultError, _chmod_private


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _api():
    if os.name != "nt":
        raise VaultError("DPAPI auto-unlock is available on Windows only")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [ctypes.POINTER(_Blob), ctypes.c_wchar_p, ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(_Blob)]
    crypt32.CryptProtectData.restype = ctypes.c_bool
    crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(_Blob), ctypes.POINTER(ctypes.c_wchar_p), ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(_Blob)]
    crypt32.CryptUnprotectData.restype = ctypes.c_bool
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    return crypt32, kernel32


def _protect(data: bytes) -> bytes:
    crypt32, kernel32 = _api()
    source = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    inp = _Blob(len(data), source); out = _Blob()
    if not crypt32.CryptProtectData(ctypes.byref(inp), "KeyVault master password", None, None, None, 0, ctypes.byref(out)):
        raise VaultError("Windows DPAPI protection failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def _unprotect(data: bytes) -> bytes:
    crypt32, kernel32 = _api()
    source = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    inp = _Blob(len(data), source); out = _Blob(); description = ctypes.c_wchar_p()
    if not crypt32.CryptUnprotectData(ctypes.byref(inp), ctypes.byref(description), None, None, None, 0, ctypes.byref(out)):
        raise VaultError("Windows DPAPI unlock failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def save(path: Path, password: str) -> None:
    if not password:
        raise VaultError("master password cannot be empty")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(base64.b64encode(_protect(password.encode("utf-8"))))
    _chmod_private(path)


def load(path: Path) -> str | None:
    if not path.exists():
        return None
    try:
        return _unprotect(base64.b64decode(path.read_bytes())).decode("utf-8")
    except VaultError:
        raise
    except Exception as exc:
        raise VaultError("invalid DPAPI credential file") from exc
