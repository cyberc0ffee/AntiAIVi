from .allowlist import AllowList
from .paths import DEFAULT_STATE_DIR
from .response import apply_response
from .severity import decide


def scan_and_respond(scanner, file_path, quarantine=False, state_dir=DEFAULT_STATE_DIR, debug=False):
    """Scans one file, scores it and applies the response (shared by the CLI and the GUI).

    Files whose SHA-256 the user trusted (restored from quarantine) are allowed.
    """
    result = scanner.scan_file(file_path, debug=debug)
    trusted = AllowList(state_dir).contains(result["hashes"]["sha256"])
    if trusted:
        detection = {**decide(file_path, []), "allowlisted": True}
        actions = []
    else:
        detection = decide(file_path, result["signals"])
        actions = apply_response(detection, file_path=file_path, quarantine=quarantine, state_dir=state_dir)
    if debug:
        trace = result.setdefault("debug_trace", [])
        if trusted:
            trace.append({"check": "allowlist", "status": "ok", "message": "File restored from quarantine by the user: trusted.", "details": {}})
        trace.append({"check": "decision.scoring", "status": "clean" if detection["action"] == "allow" else "hit", "message": "Signals were scored and mapped to a response threshold.", "details": {"total_score": detection["score"], "severity": detection["severity"], "action": detection["action"]}})
        trace.append({"check": "response.actions", "status": "ok" if actions else "skipped", "message": "Response actions were planned or applied." if actions else "No response action needed.", "details": {"actions": [f"{item['type']}:{item['status']}" for item in actions]}})
    return {**result, "detection": detection, "actions": actions}
