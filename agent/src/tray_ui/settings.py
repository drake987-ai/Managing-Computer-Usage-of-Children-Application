"""Local user preferences for OpenGuard Kids Tray UI (no Qt dependency)."""

from __future__ import annotations

import json
import os
import threading
from dataclasses import asdict, dataclass
from pathlib import Path

VALID_THEMES = ("light", "dark", "system")
VALID_EYE_REST_MIN = (20, 30, 45)
VALID_SOUND_KINDS = ("chime", "drop", "soft_beep")
VALID_FONT_SIZES = ("small", "medium", "large")

SOUND_LABELS: dict[str, str] = {
    "chime": "Chuông nhẹ",
    "drop": "Giọt nước",
    "soft_beep": "Bíp ngắn êm",
}

FONT_PX_MAP: dict[str, int] = {
    "small": 12,
    "medium": 13,
    "large": 15,
}


@dataclass(slots=True)
class TraySettings:
    theme: str = "light"  # "light" | "dark" | "system"
    eye_rest_min: int = 20  # 20 | 30 | 45
    sound_enabled: bool = True
    sound_kind: str = "chime"  # "chime" | "drop" | "soft_beep"
    font_size: str = "medium"  # "small" | "medium" | "large"
    terms_accepted: bool = False
    share_top_apps: bool = True
    share_top_domains: bool = True

    def normalized(self) -> TraySettings:
        return TraySettings(
            theme=self.theme if self.theme in VALID_THEMES else "light",
            eye_rest_min=self.eye_rest_min if self.eye_rest_min in VALID_EYE_REST_MIN else 20,
            sound_enabled=bool(self.sound_enabled),
            sound_kind=self.sound_kind if self.sound_kind in VALID_SOUND_KINDS else "chime",
            font_size=self.font_size if self.font_size in VALID_FONT_SIZES else "medium",
            terms_accepted=bool(self.terms_accepted),
            share_top_apps=bool(self.share_top_apps),
            share_top_domains=bool(self.share_top_domains),
        )


def default_settings_path() -> Path:
    appdata = os.environ.get("APPDATA")
    base = Path(appdata) if appdata else Path.home() / ".openguardkids"
    return base / "OpenGuardKids" / "tray_settings.json"


def load_tray_settings(path: Path | None = None) -> TraySettings:
    target = path or default_settings_path()
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return TraySettings()
        return TraySettings(
            theme=str(data.get("theme", "light")),
            eye_rest_min=int(data.get("eye_rest_min", 20)),
            sound_enabled=bool(data.get("sound_enabled", True)),
            sound_kind=str(data.get("sound_kind", "chime")),
            font_size=str(data.get("font_size", "medium")),
            terms_accepted=bool(data.get("terms_accepted", False)),
            share_top_apps=bool(data.get("share_top_apps", True)),
            share_top_domains=bool(data.get("share_top_domains", True)),
        ).normalized()
    except (OSError, ValueError, TypeError):
        return TraySettings()


def save_tray_settings(settings: TraySettings, path: Path | None = None) -> None:
    target = path or default_settings_path()
    clean = settings.normalized()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(asdict(clean), ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


def _beep_worker(kind: str) -> None:
    try:
        import winsound

        if kind == "drop":
            winsound.Beep(660, 110)
            winsound.Beep(440, 130)
        elif kind == "soft_beep":
            winsound.Beep(520, 120)
        else:
            winsound.Beep(587, 110)
            winsound.Beep(880, 150)
    except Exception:  # noqa: BLE001 — never crash UI on audio errors / headless hosts
        return


def play_alert_sound(enabled: bool, kind: str = "chime") -> None:
    """Play a gentle non-blocking notification tone on Windows (no-op when disabled)."""
    if not enabled:
        return
    clean_kind = kind if kind in VALID_SOUND_KINDS else "chime"
    threading.Thread(target=_beep_worker, args=(clean_kind,), daemon=True).start()
