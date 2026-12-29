"""Acceptance checks for F1/F2 (P5-T2). Usage: ``python -m tools.acceptance --help``."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_AGENT = str(ROOT / "agent" / "src")
if _AGENT not in sys.path:  # agent packages are top-level (`engine`, `dns_proxy`…)
    sys.path.insert(0, _AGENT)
