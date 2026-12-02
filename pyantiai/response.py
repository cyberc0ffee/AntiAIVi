import hashlib
import json
import os
import shutil
import time
import uuid
from datetime import datetime
from pathlib import Path

from .allowlist import AllowList
from .paths import DEFAULT_STATE_DIR
from .severity import severity_from_score

# Quarantined files are stored XOR-ed with a random per-file key and without their name or
# extension: they cannot be run by mistake and other scanners do not see the original bytes.
# This neutralises the file; it is not meant to keep it secret (the key is in the metadata).
QUARANTINE_FORMAT = "xor-v1"
QUARANTINE_SUFFIX = ".quarantined"
KEY_SIZE = 64
CHUNK_SIZE = 1024 * 1024  # a multiple of KEY_SIZE, so the key stays aligned across chunks
# Automatic quarantine only from "suspend" upwards: below it heuristics alone (packers,
# common API imports) would move legitimate programs. Lower scores are only reported.
AUTO_QUARANTINE_MIN_SCORE = 70


def apply_response(detection, file_path=None, quarantine=False, state_dir=DEFAULT_STATE_DIR):
    actions = []
    action = detection.get("action")
    if action == "monitor":
        actions.append({"type": "monitor", "status": "planned"})
    elif action == "suspend":
        actions.append({"type": "suspend_process", "status": "planned", "note": "OS enforcement is not enabled in the Python prototype."})
    elif action == "kill_quarantine":
        actions.append({"type": "terminate_process", "status": "planned", "note": "OS enforcement is not enabled in the Python prototype."})
    if quarantine and file_path and int(detection.get("score") or 0) >= AUTO_QUARANTINE_MIN_SCORE:
        try:
            metadata = quarantine_file(file_path, detection, state_dir)
            actions.append({"type": "quarantine_file", "status": "completed", "metadata": metadata})
        except OSError as error:  # e.g. the file is still open in the browser that downloads it
            actions.append({"type": "quarantine_file", "status": "failed", "note": str(error)})
    elif action == "kill_quarantine" and file_path:
        actions.append({"type": "quarantine_file", "status": "skipped", "note": "Pass --quarantine to move files into quarantine."})
    return actions


def _quarantine_dir(state_dir):
    return Path(state_dir) / "quarantine_py"


def _xor_copy(source_handle, target_handle, key, digest=None, digest_of_output=False):
    """Streams source to target XOR-ed with the repeating key (the same call decodes)."""
    pad = (key * (CHUNK_SIZE // len(key)))[:CHUNK_SIZE]
    pad_int = int.from_bytes(pad, "little")
    while True:
        chunk = source_handle.read(CHUNK_SIZE)
        if not chunk:
            return
        size = len(chunk)
        mask = pad_int if size == CHUNK_SIZE else int.from_bytes(pad[:size], "little")
        output = (int.from_bytes(chunk, "little") ^ mask).to_bytes(size, "little")
        if digest is not None:
            digest.update(output if digest_of_output else chunk)
        target_handle.write(output)


def _write_json(path, data):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(temporary, path)


def quarantine_file(file_path, detection, state_dir=DEFAULT_STATE_DIR):
    source = Path(file_path).resolve()
    qdir = _quarantine_dir(state_dir)
    qdir.mkdir(parents=True, exist_ok=True)
    qid = f"{time.time_ns()}-{uuid.uuid4().hex[:8]}"
    payload = qdir / f"{qid}{QUARANTINE_SUFFIX}"
    metadata_path = qdir / f"{qid}.json"
    key = os.urandom(KEY_SIZE)
    digest = hashlib.sha256()
    try:
        with source.open("rb") as reader, payload.open("xb") as writer:
            _xor_copy(reader, writer, key, digest)
            writer.flush()
            os.fsync(writer.fileno())
        metadata = {
            "id": qid,
            "format": QUARANTINE_FORMAT,
            "key": key.hex(),
            "sha256": digest.hexdigest(),
            "original_path": str(source),
            "quarantine_path": str(payload.resolve()),
            "date": int(time.time()),
            "detection_score": detection.get("score"),
            "detection_severity": detection.get("severity", "info"),
            "detection_action": detection.get("action"),
            "encrypted": False,
        }
        # metadata before removing the original: the file can always be restored
        _write_json(metadata_path, metadata)
        source.unlink()
    except BaseException:
        payload.unlink(missing_ok=True)
        metadata_path.unlink(missing_ok=True)
        raise
    return metadata


def list_quarantined_files(state_dir=DEFAULT_STATE_DIR):
    qdir = _quarantine_dir(state_dir)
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
            metadata["available"] = _payload_path(qdir, metadata).is_file()
            metadata["display_date"] = datetime.fromtimestamp(
                int(metadata.get("date", 0))
            ).strftime("%d/%m/%Y %H:%M:%S")
            items.append(metadata)
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            continue
    return sorted(items, key=lambda item: int(item.get("date", 0)), reverse=True)


def _payload_path(qdir, metadata):
    qid = metadata["id"]
    if metadata.get("format") == QUARANTINE_FORMAT:
        return qdir / f"{qid}{QUARANTINE_SUFFIX}"
    return qdir / qid  # quarantined before 0.2: the file was moved as it was


def restore_quarantined_file(quarantine_id, state_dir=DEFAULT_STATE_DIR, allowlist=None):
    """Puts the file back and trusts its SHA-256, so it is not quarantined again."""
    if not quarantine_id or Path(quarantine_id).name != quarantine_id:
        raise ValueError("Identificativo di quarantena non valido.")
    qdir = _quarantine_dir(state_dir).resolve()
    metadata_path = qdir / f"{quarantine_id}.json"
    if not metadata_path.is_file():
        raise FileNotFoundError("Il file selezionato non è più presente in quarantena.")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if metadata.get("id") != quarantine_id:
        raise ValueError("Metadati di quarantena non validi.")
    source = _payload_path(qdir, metadata)
    if not source.is_file():
        raise FileNotFoundError("Il file selezionato non è più presente in quarantena.")
    destination = Path(metadata["original_path"])
    if not destination.is_absolute():
        raise ValueError("Il percorso originale registrato non è valido.")
    if destination.exists():
        raise FileExistsError(f"Esiste già un file nel percorso originale: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)

    if metadata.get("format") == QUARANTINE_FORMAT:
        digest = hashlib.sha256()
        try:
            with source.open("rb") as reader, destination.open("xb") as writer:
                _xor_copy(reader, writer, bytes.fromhex(metadata["key"]), digest, digest_of_output=True)
            if digest.hexdigest() != metadata.get("sha256"):
                raise ValueError("Il file in quarantena è danneggiato: ripristino annullato.")
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
        sha256 = digest.hexdigest()
        source.unlink()
    else:
        shutil.move(str(source), str(destination))
        sha256 = _sha256(destination)
    metadata_path.unlink()
    (allowlist or AllowList(state_dir)).add(sha256, str(destination))
    return destination


def _sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()
