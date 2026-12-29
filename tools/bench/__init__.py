"""Performance measurements for M4 (P5-T3). Usage: ``python -m tools.bench --help``."""

from __future__ import annotations

import sys

from tools.acceptance import ROOT  # also puts agent/src on the path

_SERVER = str(ROOT / "server")
if _SERVER not in sys.path:  # the lab server is `app.…`
    sys.path.insert(0, _SERVER)
