import json
import re
from pathlib import Path, PureWindowsPath

from .severity import decide, signal


OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe"}
# PROCESS_VM_READ: needed to read credentials from LSASS memory. Windows components open
# LSASS all the time with query-only rights; without this filter each of them is "critical".
PROCESS_VM_READ = 0x0010
MAX_TRACKED = 50_000  # processes / injection pairs remembered (bounded in follow mode)
LOLBINS = {"powershell.exe", "pwsh.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "wscript.exe", "cscript.exe", "cmd.exe"}


class BehaviorEngine:
    def __init__(self, ioc_store):
        self.ioc_store = ioc_store
        self.processes = {}
        self.memory_ops = {}
        self.emitted = set()

    def ingest(self, event):
        kind = event.get("type")
        if kind == "process.start":
            return self._process_start(event)
        if kind == "registry.set":
            return self._registry(event)
        if kind == "memory.api":
            return self._memory(event)
        if kind == "process.access":
            return self._process_access(event)
        if kind == "network.dns":
            return self._dns(event)
        if kind == "network.connect":
            return self._connect(event)
        return []

    def _process_start(self, event):
        pid = number(event.get("pid"))
        ppid = number(event.get("ppid"))
        image = basename(event.get("image"))
        remember(self.processes, pid, {"image": image, **event})
        parent = self.processes.get(ppid, {})
        commandline = event.get("commandline") or ""
        out = []
        if parent.get("image") in OFFICE and image in LOLBINS:
            out.append(self.once(f"office-lolbin:{pid}", signal("behavior.process", "office_lolbin_chain", 65, subject(pid, image), "Office process spawned a LOLBIN child process.", "high", {"parent": parent.get("image"), "child": image})))
        if re.search(r"(?:-|/)(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", commandline, re.I):
            out.append(self.once(f"encoded:{pid}", signal("behavior.process", "powershell_encoded_command", 30, subject(pid, image), "Encoded command line detected.", "high", {"commandline": commandline})))
        return [item for item in out if item]

    def _registry(self, event):
        key = str(event.get("key", "")).lower()
        if not any(marker in key for marker in ["\\currentversion\\run", "\\currentversion\\runonce", "\\services\\", "\\startup"]):
            return []
        pid = number(event.get("pid"))
        return [self.once(f"persistence:{pid}:{key}", signal("behavior.registry", "persistence", 25, subject(pid, self.processes.get(pid, {}).get("image")), "Persistence registry location modified.", "medium", {"key": event.get("key"), "value": event.get("value"), "data": event.get("data")}))]

    def _memory(self, event):
        pid = number(event.get("pid"))
        target = number(event.get("target_pid"))
        key = f"{pid}:{target}"
        if key not in self.memory_ops:
            remember(self.memory_ops, key, [])
        ops = self.memory_ops[key]
        ops.append(str(event.get("api", "")))
        if has_sequence(ops, ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]):
            return [self.once(f"injection:{key}", signal("behavior.memory", "process_injection", 75, subject(pid, self.processes.get(pid, {}).get("image")), "Remote process injection API sequence detected.", "high", {"target_pid": target}))]
        return []

    def _process_access(self, event):
        target = basename(event.get("target_image"))
        access = event.get("granted_access")
        if target == "lsass.exe" and (access in (None, "") or number(access) & PROCESS_VM_READ):
            pid = number(event.get("pid"))
            return [self.once(f"lsass:{pid}", signal("behavior.credential", "lsass_access", 90, subject(pid, basename(event.get("image"))), "Process accessed LSASS.", "critical", {"target_image": target}))]
        return []

    def _dns(self, event):
        domain = event.get("query") or event.get("domain")
        pid = number(event.get("pid"))
        hit = self.ioc_store.check_domain(domain) if domain else None
        if hit:
            return [self.once(f"domain:{domain}", signal("behavior.network", "known_c2_domain", int(hit.get("score", 90)), subject(pid, self.processes.get(pid, {}).get("image")), "DNS query matched threat intelligence domain IOC.", hit.get("severity", "critical"), {"domain": domain, "family": hit.get("family")}))]
        return []

    def _connect(self, event):
        ip = event.get("remote_ip") or event.get("ip")
        pid = number(event.get("pid"))
        hit = self.ioc_store.check_ip(ip) if ip else None
        if hit:
            return [self.once(f"ip:{ip}", signal("behavior.network", "known_c2_ip", int(hit.get("score", 90)), subject(pid, self.processes.get(pid, {}).get("image")), "Network connection matched threat intelligence IP IOC.", hit.get("severity", "critical"), {"ip": ip, "family": hit.get("family")}))]
        return []

    def once(self, key, value):
        if key in self.emitted:
            return None
        if len(self.emitted) > MAX_TRACKED:
            self.emitted.clear()
        self.emitted.add(key)
        return value


def replay_jsonl(path, ioc_store):
    engine = BehaviorEngine(ioc_store)
    signals = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        signals.extend(engine.ingest(json.loads(line)))
    return {"file": str(Path(path).resolve()), "signals": signals, "detection": decide(path, signals)}


def number(value):
    """Event fields as integers: decimal or 0x-prefixed (Sysmon GrantedAccess); bad values are 0."""
    try:
        text = str(value).strip()
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except (TypeError, ValueError):
        return 0


def remember(mapping, key, value):
    mapping[key] = value
    if len(mapping) > MAX_TRACKED:
        for old in list(mapping)[: MAX_TRACKED // 2]:
            del mapping[old]


def basename(value):
    """File name of a Windows path, also when the events are analysed on Linux."""
    return PureWindowsPath(str(value or "")).name.lower()


def subject(pid, image):
    return f"{image}:{pid}" if image else f"pid:{pid}"


def has_sequence(values, sequence):
    cursor = 0
    for value in values:
        if str(value).lower() == sequence[cursor].lower():
            cursor += 1
            if cursor == len(sequence):
                return True
    return False
