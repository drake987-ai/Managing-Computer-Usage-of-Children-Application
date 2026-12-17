"""In-memory stand-ins for `winapi` classes, used by tests and dev runs without admin rights."""

from __future__ import annotations

from pathlib import Path


class FakeFolderAcl:
    """Records which folders would have been locked down instead of calling `icacls`."""

    def __init__(self, fail: bool = False) -> None:
        self.restricted: list[Path] = []
        self.fail = fail

    def restrict_to_admins(self, path: Path) -> None:
        from winapi.acl import AclError

        if self.fail:
            raise AclError("giả lập: không có quyền quản trị")
        self.restricted.append(path)
