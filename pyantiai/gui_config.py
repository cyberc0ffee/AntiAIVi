import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .paths import DEFAULT_STATE_DIR


CONFIG_FILE = DEFAULT_STATE_DIR / "desktop.json"


def default_watch_paths():
    downloads = Path.home() / "Downloads"
    return [str(downloads if downloads.exists() else Path.home())]


@dataclass
class DesktopConfig:
    watch_paths: list[str] = field(default_factory=default_watch_paths)
    protection_enabled: bool = True
    quarantine: bool = False
    virustotal: bool = False
    virustotal_api_key: str = ""
    initial_scan: bool = False
    start_minimized: bool = False
    interval: float = 1.0
    heartbeat_interval: float = 60.0
    server_url: str = ""
    agent_id: str = ""
    api_key: str = ""

    @classmethod
    def from_mapping(cls, values):
        if not isinstance(values, dict):
            raise ValueError("Desktop configuration must be a JSON object.")
        known = {item.name for item in cls.__dataclass_fields__.values()}
        clean = {key: value for key, value in values.items() if key in known}
        config = cls(**clean)
        if not isinstance(config.watch_paths, list):
            raise ValueError("watch_paths must be a list.")
        config.watch_paths = [str(Path(item).expanduser()) for item in config.watch_paths if str(item).strip()]
        config.interval = max(0.2, float(config.interval))
        config.heartbeat_interval = max(5.0, float(config.heartbeat_interval))
        return config


class ConfigStore:
    def __init__(self, path=CONFIG_FILE):
        self.path = Path(path)

    def load(self):
        if not self.path.exists():
            return DesktopConfig()
        try:
            return DesktopConfig.from_mapping(json.loads(self.path.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError):
            return DesktopConfig()

    def save(self, config):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary.write_text(json.dumps(asdict(config), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(temporary, self.path)
