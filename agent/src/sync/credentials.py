"""Device credentials obtained at enrollment (P-1), stored next to agent.db.

`credentials.json` holds the server URL, device/child ids, the pinned lab CA (certificate + pin),
the policy verification key, and the token pair. Tokens are encrypted with DPAPI (machine scope);
the file itself is restricted to SYSTEM/Administrators (F5-7) — the child's account cannot read
it, unlike the rest of the data folder. No secret is hard-coded anywhere (CLAUDE rule 7).
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from winapi.acl import FolderAcl
from winapi.dpapi import DpapiError, SecretProtector

CREDENTIALS_FILENAME = "credentials.json"
FORMAT_VERSION = 1


class CredentialsError(RuntimeError):
    pass


@dataclass(frozen=True)
class Credentials:
    server_url: str
    device_id: str
    child_id: int
    ca_pem: str
    ca_pin: str
    policy_verify_key: str | None
    access_token: str
    refresh_token: str

    def with_tokens(self, access_token: str, refresh_token: str) -> Credentials:
        return replace(self, access_token=access_token, refresh_token=refresh_token)

    def __repr__(self) -> str:  # never print tokens in logs/tracebacks
        return f"Credentials(server_url={self.server_url!r}, device_id={self.device_id!r})"


_SECRET_FIELDS = ("access_token", "refresh_token")


class CredentialStore:
    def __init__(
        self,
        data_dir: Path,
        protector: SecretProtector,
        acl: FolderAcl | None = None,
    ) -> None:
        """`acl=None` means dev mode (no ACL); production passes `IcaclsFolderAcl()`."""
        self.path = Path(data_dir) / CREDENTIALS_FILENAME
        self._protector = protector
        self._acl = acl

    def exists(self) -> bool:
        return self.path.exists()

    def save(self, creds: Credentials) -> None:
        doc: dict[str, object] = {"format": FORMAT_VERSION, **asdict(creds)}
        for name in _SECRET_FIELDS:
            raw = getattr(creds, name).encode("utf-8")
            doc[name] = base64.b64encode(self._protector.protect(raw)).decode("ascii")
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc, indent=1), encoding="utf-8")
        if self._acl is not None:
            self._acl.restrict_file_to_admins(tmp)  # before it holds the final name
        os.replace(tmp, self.path)

    def load(self) -> Credentials:
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise CredentialsError("máy chưa được ghép đôi (chạy lệnh enroll)") from exc
        except (OSError, ValueError) as exc:
            raise CredentialsError(f"không đọc được {self.path.name}: {exc}") from exc
        if doc.pop("format", None) != FORMAT_VERSION:
            raise CredentialsError("định dạng credentials không được hỗ trợ")
        try:
            for name in _SECRET_FIELDS:
                blob = base64.b64decode(doc[name], validate=True)
                doc[name] = self._protector.unprotect(blob).decode("utf-8")
            return Credentials(**doc)
        except (KeyError, TypeError, ValueError, DpapiError) as exc:
            raise CredentialsError(f"credentials hỏng: {exc}") from exc

    def delete(self) -> None:
        self.path.unlink(missing_ok=True)
