import json
import os
import threading
import time
from pathlib import Path

from .paths import DEFAULT_STATE_DIR


class AllowList:
    """SHA-256 of files the user restored from quarantine: they are trusted from then on.

    Without it a restored false positive would be quarantined again as soon as it changes or
    the protection restarts with the initial scan enabled.
    """

    _lock = threading.Lock()

    def __init__(self, state_dir=DEFAULT_STATE_DIR):
        self.path = Path(state_dir) / "allowlist.json"

    def _load(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def contains(self, sha256):
        return bool(sha256) and str(sha256).lower() in self._load()

    def add(self, sha256, note=""):
        with self._lock:
            data = self._load()
            data[str(sha256).lower()] = {"added": int(time.time()), "note": note}
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_name(self.path.name + ".tmp")
            temporary.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(temporary, self.path)
