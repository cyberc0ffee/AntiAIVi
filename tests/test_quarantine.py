import hashlib
import json
import pathlib

import pytest

from pyantiai.allowlist import AllowList
from pyantiai.detection_store import DetectionStore
from pyantiai.engine import scan_and_respond
from pyantiai.response import (
    apply_response,
    list_quarantined_files,
    quarantine_file,
    restore_quarantined_file,
)
from tests.conftest import SUSPICIOUS_SCRIPT

DETECTION = {"score": 90, "severity": "high", "action": "suspend"}


def _qdir(state_dir):
    return state_dir / "quarantine_py"


def test_quarantined_file_is_neutralised(suspicious_file, state_dir):
    original = suspicious_file.read_bytes()
    metadata = quarantine_file(suspicious_file, DETECTION, state_dir)

    assert not suspicious_file.exists()
    payload = pathlib.Path(metadata["quarantine_path"])
    stored = payload.read_bytes()
    assert len(stored) == len(original) and stored != original
    assert b"DownloadString" not in stored  # other scanners do not see the original bytes
    # neither the name nor the extension of the original survive
    assert all("invoice" not in item.name and not item.name.endswith(".ps1") for item in _qdir(state_dir).iterdir())
    assert [item["id"] for item in list_quarantined_files(state_dir)] == [metadata["id"]]
    assert list_quarantined_files(state_dir)[0]["available"] is True


def test_restore_puts_the_file_back_and_trusts_it(scanner, suspicious_file, state_dir):
    original = suspicious_file.read_bytes()
    result = scan_and_respond(scanner, suspicious_file, quarantine=True, state_dir=state_dir)
    record = DetectionStore(state_dir / "detections.json").add_result(result)
    assert record["status"] == "quarantined" and not suspicious_file.exists()

    restored = restore_quarantined_file(record["quarantine_id"], state_dir)
    assert restored == suspicious_file.resolve()
    assert suspicious_file.read_bytes() == original
    assert list(_qdir(state_dir).iterdir()) == []

    # the user said it is safe: it is not quarantined again when scanned anew
    again = scan_and_respond(scanner, suspicious_file, quarantine=True, state_dir=state_dir)
    assert again["detection"]["action"] == "allow" and again["detection"]["allowlisted"]
    assert again["actions"] == [] and suspicious_file.exists()
    # ...but a different malicious file still is
    other = suspicious_file.with_name("other.ps1")
    other.write_text(SUSPICIOUS_SCRIPT + "# changed\n", encoding="utf-8")
    assert scan_and_respond(scanner, other, quarantine=True, state_dir=state_dir)["actions"][-1]["status"] == "completed"


def test_failed_quarantine_keeps_the_original_and_leaves_nothing_behind(
    suspicious_file, state_dir, monkeypatch
):
    real_unlink = pathlib.Path.unlink

    def locked(self, *args, **kwargs):
        if self.name == suspicious_file.name:
            raise PermissionError("file in use by another process")
        return real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, "unlink", locked)
    actions = apply_response(DETECTION, file_path=suspicious_file, quarantine=True, state_dir=state_dir)
    assert actions[-1]["type"] == "quarantine_file" and actions[-1]["status"] == "failed"
    assert "in use" in actions[-1]["note"]
    assert suspicious_file.exists()
    assert list(_qdir(state_dir).iterdir()) == []


def test_damaged_quarantine_is_not_restored(suspicious_file, state_dir):
    metadata = quarantine_file(suspicious_file, DETECTION, state_dir)
    payload = pathlib.Path(metadata["quarantine_path"])
    payload.write_bytes(b"x" + payload.read_bytes()[1:])
    with pytest.raises(ValueError, match="danneggiato"):
        restore_quarantined_file(metadata["id"], state_dir)
    assert not suspicious_file.exists()
    assert payload.exists()  # still in quarantine


def test_files_quarantined_by_older_versions_can_be_restored(tmp_path, state_dir):
    qdir = _qdir(state_dir)
    qdir.mkdir(parents=True)
    original = tmp_path / "tool.exe"
    qid = "1700000000000000000-tool.exe"
    (qdir / qid).write_bytes(b"MZ legacy")
    (qdir / f"{qid}.json").write_text(
        json.dumps({"id": qid, "original_path": str(original), "date": 1700000000, "detection_score": 50}),
        encoding="utf-8",
    )
    assert list_quarantined_files(state_dir)[0]["available"] is True
    assert restore_quarantined_file(qid, state_dir) == original
    assert original.read_bytes() == b"MZ legacy"
    assert AllowList(state_dir).contains(hashlib.sha256(b"MZ legacy").hexdigest())


def test_restore_refuses_bad_ids_and_existing_files(suspicious_file, state_dir):
    with pytest.raises(ValueError):
        restore_quarantined_file("../evil", state_dir)
    metadata = quarantine_file(suspicious_file, DETECTION, state_dir)
    suspicious_file.write_text("a new file with the same name", encoding="utf-8")
    with pytest.raises(FileExistsError):
        restore_quarantined_file(metadata["id"], state_dir)


def test_corrupt_detection_history_is_kept_aside(tmp_path):
    path = tmp_path / "detections.json"
    path.write_text("{ not json", encoding="utf-8")
    store = DetectionStore(path)
    store.add_result({"file": "x", "detection": {"score": 50}, "actions": []})
    assert len(store.list()) == 1
    assert len(list(tmp_path.glob("detections.json.corrupt-*"))) == 1


def test_only_high_scores_are_quarantined_automatically(suspicious_file, state_dir):
    monitor = {"score": 45, "severity": "high", "action": "monitor"}
    actions = apply_response(monitor, file_path=suspicious_file, quarantine=True, state_dir=state_dir)
    assert actions == [{"type": "monitor", "status": "planned"}]
    assert suspicious_file.exists()  # only reported: heuristics alone also match legitimate tools
    actions = apply_response(DETECTION, file_path=suspicious_file, quarantine=True, state_dir=state_dir)
    assert actions[-1]["status"] == "completed" and not suspicious_file.exists()
