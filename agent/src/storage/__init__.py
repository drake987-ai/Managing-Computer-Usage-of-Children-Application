"""Local SQLite storage of the agent (policy cache, event queue, counters, time anchor)."""

from storage.paths import DataDir, prepare_data_dir, resolve_data_dir
from storage.store import (
    AgentState,
    AgentStore,
    CachedPolicy,
    StalePolicyError,
    StoreError,
    TimeAnchor,
    new_event,
    validate_event,
)


def open_store(data_dir: DataDir | None = None) -> AgentStore:
    """Resolve + prepare the data folder (ACL outside dev mode) and open `agent.db`."""
    data_dir = prepare_data_dir(data_dir or resolve_data_dir())
    return AgentStore(data_dir.db_path)


__all__ = [
    "AgentState",
    "AgentStore",
    "CachedPolicy",
    "DataDir",
    "StalePolicyError",
    "StoreError",
    "TimeAnchor",
    "new_event",
    "open_store",
    "prepare_data_dir",
    "resolve_data_dir",
    "validate_event",
]
