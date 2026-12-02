import os
import threading
import time
from pathlib import Path


class PollingRealtimeWatcher:
    """Scans files in the watched folders when they are created or modified.

    A file that cannot be scanned (locked by a download, deleted in the meantime, unreadable)
    is reported through `on_error` and protection goes on: it is scanned again when it
    changes. Paths under `exclude` (the quarantine and state folder) are never scanned.
    """

    def __init__(
        self,
        targets,
        scan_file,
        on_result,
        interval=1.0,
        initial_scan=False,
        on_heartbeat=None,
        heartbeat_interval=60.0,
        exclude=(),
        on_error=None,
    ):
        self.targets = [Path(item).resolve() for item in targets]
        self.scan_file = scan_file
        self.on_result = on_result
        self.interval = interval
        self.initial_scan = initial_scan
        self.on_heartbeat = on_heartbeat
        self.heartbeat_interval = heartbeat_interval
        self.exclude = [Path(item).resolve() for item in exclude]
        self.on_error = on_error
        self.last_heartbeat = 0.0
        self.seen = {}
        self.running = False
        self._stop_event = threading.Event()

    def start(self):
        self.running = True
        self._stop_event.clear()
        self.emit_heartbeat(force=True)
        if not self.initial_scan:
            self.seen = self.snapshot()
        while self.running:
            self.poll_once()
            self._stop_event.wait(self.interval)

    def poll_once(self):
        self.emit_heartbeat()
        current = self.snapshot()
        examined = {}
        for path, stamp in current.items():
            if not self.running:
                # files not examined yet stay unseen: they are scanned after a restart
                self.seen = {
                    **{key: value for key, value in self.seen.items() if key in current},
                    **examined,
                }
                return
            examined[path] = stamp
            if self.seen.get(path) == stamp:
                continue
            try:
                result = self.scan_file(path)
                if result is not None:
                    self.on_result(result)
            except Exception as error:  # noqa: BLE001 - one file must never stop protection
                self._report_error(path, error)
        self.seen = current

    def stop(self):
        self.running = False
        self._stop_event.set()

    def emit_heartbeat(self, force=False):
        if not self.on_heartbeat:
            return
        now = time.monotonic()
        if not force and now - self.last_heartbeat < self.heartbeat_interval:
            return
        self.last_heartbeat = now
        try:
            self.on_heartbeat(
                {
                    "type": "agent.heartbeat",
                    "mode": "watch",
                    "targets": [str(item) for item in self.targets],
                    "interval": self.interval,
                }
            )
        except Exception as error:  # noqa: BLE001 - the EDR server is optional
            self._report_error("heartbeat", error)

    def _report_error(self, path, error):
        if self.on_error is None:
            return
        try:
            self.on_error(str(path), error)
        except Exception:  # noqa: BLE001
            pass

    def is_excluded(self, path):
        return any(path == item or item in path.parents for item in self.exclude)

    def snapshot(self):
        out = {}
        for target in self.targets:
            if self.is_excluded(target):
                continue
            if target.is_file():
                add_file(out, target)
            elif target.is_dir():
                # os.walk skips folders that cannot be read instead of failing
                for folder, dirs, files in os.walk(target):
                    base = Path(folder)
                    dirs[:] = [name for name in dirs if not self.is_excluded(base / name)]
                    for name in files:
                        add_file(out, base / name)
        return out


def add_file(mapping, path):
    try:
        stat = path.stat()
        mapping[str(path)] = (stat.st_size, stat.st_mtime_ns)
    except OSError:
        return
