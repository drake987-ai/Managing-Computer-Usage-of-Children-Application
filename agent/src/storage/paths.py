"""Where the agent keeps its local database (F5-7).

Production: `%ProgramData%\\OpenGuardKids`, locked down so only SYSTEM/Administrators write;
the database itself sits in `private\\` that standard users cannot even read (it holds the local
unlock hash of D-002 — readable, it could be cracked offline).
Development/tests: set `OGK_AGENT_DATA_DIR` to any folder — no admin rights needed and the ACL
step is skipped (the override is meant for dev only and is reported by `DataDir.dev`).
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from winapi.acl import FolderAcl, IcaclsFolderAcl

ENV_DATA_DIR = "OGK_AGENT_DATA_DIR"
APP_FOLDER = "OpenGuardKids"
DB_FILENAME = "agent.db"
PRIVATE_FOLDER = "private"


@dataclass(frozen=True)
class DataDir:
    path: Path
    dev: bool  # True when chosen by OGK_AGENT_DATA_DIR (no ACL applied)

    @property
    def private_path(self) -> Path:
        return self.path / PRIVATE_FOLDER

    @property
    def db_path(self) -> Path:
        return self.private_path / DB_FILENAME


def resolve_data_dir(env: Mapping[str, str] | None = None) -> DataDir:
    env = os.environ if env is None else env
    override = env.get(ENV_DATA_DIR, "").strip()
    if override:
        return DataDir(Path(override), dev=True)
    program_data = env.get("ProgramData") or env.get("PROGRAMDATA") or r"C:\ProgramData"
    return DataDir(Path(program_data) / APP_FOLDER, dev=False)


def prepare_data_dir(data_dir: DataDir, acl: FolderAcl | None = None) -> DataDir:
    """Create the folder; outside dev mode restrict it to SYSTEM/Administrators (F5-7).

    An ACL failure is raised, not ignored: running the service with a writable data folder would
    let the child reset counters, so the caller must stop and report it.
    """
    data_dir.path.mkdir(parents=True, exist_ok=True)
    data_dir.private_path.mkdir(exist_ok=True)
    if not data_dir.dev:
        acl = acl or IcaclsFolderAcl()
        acl.restrict_to_admins(data_dir.path)
        acl.restrict_folder_private(data_dir.private_path)
    _move_legacy_db(data_dir)
    return data_dir


def _move_legacy_db(data_dir: DataDir) -> None:
    """P2-T1 builds kept agent.db next to credentials.json: move it (and -wal/-shm) inside."""
    old = data_dir.path / DB_FILENAME
    if old.exists() and not data_dir.db_path.exists():
        for suffix in ("", "-wal", "-shm"):
            src = data_dir.path / (DB_FILENAME + suffix)
            if src.exists():
                src.replace(data_dir.private_path / src.name)
