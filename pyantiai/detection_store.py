import json
import os
import threading
import time
from datetime import datetime
from pathlib import Path

from .paths import DEFAULT_STATE_DIR


DETECTIONS_FILE = DEFAULT_STATE_DIR / "detections.json"


class DetectionStore:
    def __init__(self, path=DETECTIONS_FILE, limit=1000):
        self.path = Path(path)
        self.limit = limit
        self._lock = threading.Lock()

    def list(self):
        with self._lock:
            return self._load()

    def add_result(self, result):
        detection = result.get("detection", {})
        actions = result.get("actions", [])
        quarantine_action = next(
            (
                item
                for item in actions
                if item.get("type") == "quarantine_file" and item.get("status") == "completed"
            ),
            None,
        )
        metadata = quarantine_action.get("metadata", {}) if quarantine_action else {}
        record = {
            "id": str(time.time_ns()),
            "detected_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "file": str(result.get("file", "")),
            "score": int(detection.get("score", 0)),
            "severity": detection.get("severity", "info"),
            "decision": detection.get("action", "allow"),
            "signals": detection.get("signals") or result.get("signals", []),
            "actions": actions,
            "status": "quarantined" if quarantine_action else "observed",
            "quarantine_id": metadata.get("id"),
        }
        with self._lock:
            records = self._load()
            records.insert(0, record)
            self._save(records[: self.limit])
        return record

    def update(self, record_id, **changes):
        with self._lock:
            records = self._load()
            changed = False
            for record in records:
                if record.get("id") == record_id:
                    record.update(changes)
                    changed = True
                    break
            if changed:
                self._save(records)
            return changed

    def update_by_quarantine(self, quarantine_id, **changes):
        with self._lock:
            records = self._load()
            changed = False
            for record in records:
                if record.get("quarantine_id") == quarantine_id:
                    record.update(changes)
                    changed = True
            if changed:
                self._save(records)
            return changed

    def _load(self):
        if not self.path.exists():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return data
        except (OSError, ValueError, TypeError):
            pass
        # unreadable history: keep a copy instead of overwriting it with the next detection
        try:
            os.replace(self.path, self.path.with_name(f"{self.path.name}.corrupt-{int(time.time())}"))
        except OSError:
            pass
        return []

    def _save(self, records):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary.write_text(json.dumps(records, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(temporary, self.path)
