"""Restrict the agent data folder so only SYSTEM and Administrators can write it (F5-7).

The folder `%ProgramData%\\OpenGuardKids` holds the policy cache, the event queue and the
usage counters. A child's standard account must not be able to edit them (e.g. reset today's
usage), so the folder gets a protected DACL:

* SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544): full control;
* Users (S-1-5-32-545): read & execute only — the tray (running as the child) may read files
  meant for it, never write.

Inherited ACEs are removed (`/inheritance:r`) so the default "Users: create files" right of
ProgramData does not leak in. Well-known SIDs are used instead of group names so the command
works on any Windows display language.

`icacls` (built into Windows) is used rather than pywin32 security calls: the command is easy to
review and to reproduce by hand on the lab VM, and building the argument list is a pure function
that is unit-tested everywhere.
"""

from __future__ import annotations

import os
import subprocess  # noqa: S404 — fixed argv, no shell
from pathlib import Path
from typing import Protocol

SID_SYSTEM = "S-1-5-18"
SID_ADMINISTRATORS = "S-1-5-32-544"
SID_USERS = "S-1-5-32-545"


class AclError(RuntimeError):
    """Applying the ACL failed (usually: not running as SYSTEM/Administrator)."""


class FolderAcl(Protocol):
    """Interface used by `storage`; real implementation below, fake in `winapi.fakes`."""

    def restrict_to_admins(self, path: Path) -> None: ...

    def restrict_folder_private(self, path: Path) -> None: ...

    def restrict_file_to_admins(self, path: Path) -> None: ...


def icacls_file_args(path: Path) -> list[str]:
    """argv for a secret file (credentials): SYSTEM + Administrators only, Users get nothing."""
    return [
        "icacls",
        str(path),
        "/inheritance:r",
        "/grant:r",
        f"*{SID_SYSTEM}:F",
        "/grant:r",
        f"*{SID_ADMINISTRATORS}:F",
        "/Q",
    ]


def icacls_private_args(path: Path) -> list[str]:
    """argv for a folder children must not even read (agent.db + its -wal/-shm files, which
    hold the local unlock hash, D-002): SYSTEM + Administrators only, inherited by new files."""
    return [
        "icacls",
        str(path),
        "/inheritance:r",
        "/grant:r",
        f"*{SID_SYSTEM}:(OI)(CI)F",
        "/grant:r",
        f"*{SID_ADMINISTRATORS}:(OI)(CI)F",
        "/Q",
    ]


def icacls_args(path: Path) -> list[str]:
    """argv for `icacls`: protected DACL, admins full, users read (inherited by children)."""
    return [
        "icacls",
        str(path),
        "/inheritance:r",
        "/grant:r",
        f"*{SID_SYSTEM}:(OI)(CI)F",
        "/grant:r",
        f"*{SID_ADMINISTRATORS}:(OI)(CI)F",
        "/grant:r",
        f"*{SID_USERS}:(OI)(CI)RX",
        "/Q",
    ]


class IcaclsFolderAcl:
    """Real implementation — needs an elevated process (the agent service runs as SYSTEM)."""

    def restrict_to_admins(self, path: Path) -> None:
        self._run(icacls_args(path))

    def restrict_file_to_admins(self, path: Path) -> None:
        self._run(icacls_file_args(path))

    def restrict_folder_private(self, path: Path) -> None:
        self._run(icacls_private_args(path))

    @staticmethod
    def _run(args: list[str]) -> None:
        if os.name != "nt":
            raise AclError("ACL chỉ áp dụng trên Windows")
        result = subprocess.run(  # noqa: S603 — argv built from constants + our own path
            args, capture_output=True, text=True, check=False
        )
        if result.returncode != 0:
            detail = result.stderr.strip() or result.stdout.strip()
            raise AclError(f"icacls thất bại (mã {result.returncode}): {detail}")
