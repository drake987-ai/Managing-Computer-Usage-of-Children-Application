"""Where the agent keeps its local database (F5-7).

Production: `%ProgramData%\\OpenGuardKids`, locked down so only SYSTEM/Administrators write.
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


@dataclass(frozen=True)
class DataDir:
    path: Path
    dev: bool  # True when chosen by OGK_AGENT_DATA_DIR (no ACL applied)

    @property
    def db_path(self) -> Path:
        return self.path / DB_FILENAME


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
    if not data_dir.dev:
        (acl or IcaclsFolderAcl()).restrict_to_admins(data_dir.path)
    return data_dir
