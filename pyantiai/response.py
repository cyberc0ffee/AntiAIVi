import json
import shutil
import time
from datetime import datetime
from pathlib import Path

from .paths import DEFAULT_STATE_DIR
from .severity import severity_from_score


def apply_response(detection, file_path=None, quarantine=False, state_dir=DEFAULT_STATE_DIR):
    actions = []
    action = detection.get("action")
    if action == "monitor":
        actions.append({"type": "monitor", "status": "planned"})
    elif action == "suspend":
        actions.append({"type": "suspend_process", "status": "planned", "note": "OS enforcement is not enabled in the Python prototype."})
    elif action == "kill_quarantine":
        actions.append({"type": "terminate_process", "status": "planned", "note": "OS enforcement is not enabled in the Python prototype."})
    if action != "allow" and quarantine and file_path:
        metadata = quarantine_file(file_path, detection, state_dir)
        actions.append({"type": "quarantine_file", "status": "completed", "metadata": metadata})
    elif action == "kill_quarantine" and file_path:
        actions.append({"type": "quarantine_file", "status": "skipped", "note": "Pass --quarantine to move files into quarantine."})
    return actions


def quarantine_file(file_path, detection, state_dir=DEFAULT_STATE_DIR):
    source = Path(file_path)
    qdir = Path(state_dir) / "quarantine_py"
    qdir.mkdir(parents=True, exist_ok=True)
    qid = f"{time.time_ns()}-{source.name}"
    dest = qdir / qid
    shutil.move(str(source), str(dest))
    metadata = {
        "id": qid,
        "original_path": str(source.resolve()),
        "quarantine_path": str(dest.resolve()),
        "date": int(time.time()),
        "detection_score": detection.get("score"),
        "detection_severity": detection.get("severity", "info"),
        "detection_action": detection.get("action"),
        "encrypted": False,
    }
    (qdir / f"{qid}.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def list_quarantined_files(state_dir=DEFAULT_STATE_DIR):
    qdir = Path(state_dir) / "quarantine_py"
    items = []
    if not qdir.exists():
        return items
    for metadata_path in qdir.glob("*.json"):
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            qid = metadata.get("id")
            if not qid or Path(qid).name != qid:
                continue
            if not metadata.get("detection_severity"):
                metadata["detection_severity"] = severity_from_score(int(metadata.get("detection_score", 0) or 0))
                metadata["severity_estimated"] = True
            metadata["available"] = (qdir / qid).is_file()
            metadata["display_date"] = datetime.fromtimestamp(
                int(metadata.get("date", 0))
            ).strftime("%d/%m/%Y %H:%M:%S")
            items.append(metadata)
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            continue
    return sorted(items, key=lambda item: int(item.get("date", 0)), reverse=True)


def restore_quarantined_file(quarantine_id, state_dir=DEFAULT_STATE_DIR):
    if not quarantine_id or Path(quarantine_id).name != quarantine_id:
        raise ValueError("Identificativo di quarantena non valido.")
    qdir = (Path(state_dir) / "quarantine_py").resolve()
    metadata_path = qdir / f"{quarantine_id}.json"
    source = qdir / quarantine_id
    if not metadata_path.is_file() or not source.is_file():
        raise FileNotFoundError("Il file selezionato non è più presente in quarantena.")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    destination = Path(metadata["original_path"])
    if not destination.is_absolute():
        raise ValueError("Il percorso originale registrato non è valido.")
    if destination.exists():
        raise FileExistsError(f"Esiste già un file nel percorso originale: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(source), str(destination))
    metadata_path.unlink()
    return destination
