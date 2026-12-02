"""Runtime configuration, read from environment variables."""

import os
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DATA_DIR = Path(os.environ.get("NXWATCH_DATA_DIR", "/data"))
DB_PATH = DATA_DIR / "nxwatch.db"

# Optional credentials for the first admin account. They are only used when the database has no
# users yet; otherwise a random password is generated and written to the log.
USERNAME = os.environ.get("NXWATCH_USERNAME", "")
PASSWORD = os.environ.get("NXWATCH_PASSWORD", "")

# How long a login stays valid (days).
SESSION_DAYS = int(os.environ.get("NXWATCH_SESSION_DAYS", "14"))

HOST = os.environ.get("NXWATCH_HOST", "0.0.0.0")
PORT = int(os.environ.get("NXWATCH_PORT", "8080"))
# Reverse proxies whose X-Forwarded-* headers are trusted (comma-separated IPs, or "*").
# The default trusts any proxy, since NXwatch usually runs behind one on a Docker network
# whose address isn't known in advance. Set specific IPs if the container is reachable directly.
FORWARDED_ALLOW_IPS = os.environ.get("NXWATCH_FORWARDED_ALLOW_IPS", "*")

# Time zone for schedules and displayed times.
try:
    TZ = ZoneInfo(os.environ.get("TZ", "UTC"))
except ZoneInfoNotFoundError:
    TZ = ZoneInfo("UTC")

# How often the scheduler checks whether a watch is due (seconds).
SCHEDULER_TICK = int(os.environ.get("NXWATCH_SCHEDULER_TICK", "30"))
