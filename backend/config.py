"""Paths, network config, and runtime limits."""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).parent.parent.resolve()
# Point these at a case folder to keep client data out of the git checkout.
DATA_DIR = Path(os.environ.get("JEB_DATA_DIR") or BASE_DIR / "data").resolve()
DB_DIR = Path(os.environ.get("JEB_DB_DIR") or BASE_DIR / "db").resolve()
WEB_DIR = BASE_DIR / "web"
DB_PATH = DB_DIR / "exports.db"

# Network binding. Loopback by default for safety; override via env vars when
# exposing behind a TLS proxy or an Azure NSG-restricted NIC.
#   JEB_HOST=0.0.0.0 JEB_PORT=8000 python3 app.py
HOST = os.environ.get("JEB_HOST", "127.0.0.1")
try:
    PORT = int(os.environ.get("JEB_PORT", "8000"))
except ValueError:
    PORT = 8000

# Request body cap for /api/import.
MAX_IMPORT_BYTES = 10 * 1024 * 1024

# Whole-drive listings are streamed to disk, so they can be much larger.
MAX_LISTING_BYTES = int(os.environ.get("JEB_MAX_LISTING_MB", "4096")) * 1024 * 1024

# Access key. When set, every request needs it (see handlers._authorised).
# Loopback alone does not keep out other users logged on to the same machine.
TOKEN = os.environ.get("JEB_TOKEN", "")

# Turns off the in-app "git pull" for copies that must not change mid-case.
UPDATES_DISABLED = os.environ.get("JEB_DISABLE_UPDATES", "") == "1"
