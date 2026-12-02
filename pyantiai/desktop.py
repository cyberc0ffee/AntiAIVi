import json
import queue
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .detection_store import DetectionStore
from .gui_config import ConfigStore, DesktopConfig
from .ioc import IocStore
from .logshipper import LogShipper
from .paths import DEFAULT_IOC_DIR, DEFAULT_RULES_FILE, DEFAULT_STATE_DIR, DEFAULT_VIRUSTOTAL_CONFIG, PROJECT_ROOT
from .realtime import PollingRealtimeWatcher
from .engine import scan_and_respond
from .response import (
    list_quarantined_files,
    quarantine_file,
    restore_quarantined_file,
)
from .static_scan import StaticScanner
from .virustotal import VirusTotalClient
from .windows_tray import WindowsTrayIcon


ASSET_DIR = PROJECT_ROOT / "assets"
SEVERITY_LABELS = {
    "info": "INFORMATIVA",
    "low": "BASSA",
    "medium": "MEDIA",
    "high": "ALTA",
    "critical": "CRITICA",
}
SEVERITY_COLORS = {
    "info": "#52606d",
    "low": "#276749",
    "medium": "#9c6500",
    "high": "#c05621",
    "critical": "#b91c1c",
}
STATUS_LABELS = {
    "observed": "File non modificato",
    "quarantined": "In quarantena",
    "restored": "Ripristinato",
}
CATEGORY_HELP = {
    "powershell_encoded_command": "Comando PowerShell codificato: può nascondere le istruzioni che verranno eseguite.",
    "powershell_downloader": "Script che può scaricare ed eseguire contenuti dalla rete.",
    "base64_payload": "Decodifica dati Base64, tecnica spesso usata per nascondere contenuti.",
    "known_malware_hash": "L'impronta del file corrisponde a un indicatore di compromissione noto.",
    "LOLBIN": "Uso sospetto di uno strumento legittimo di Windows.",
    "Loader": "Comportamento compatibile con il caricamento di altro codice.",
    "Trojan": "Comportamento compatibile con un programma che esegue azioni nascoste.",
}


def run_desktop():
    app = DesktopApp()
    app.run()
    return 0


class DesktopApp:
    def __init__(self, store=None, detection_store=None):
        self.store = store or ConfigStore()
        self.detection_store = detection_store or DetectionStore()
        self.config = self.store.load()
        self.quarantine_enabled = self.config.quarantine
        self.release_suppression = {}
        self.root = tk.Tk()
        self.root.title("AntiAiVi - Protezione locale")
        try:
            self.root.iconbitmap(str(ASSET_DIR / "antiai-active.ico"))
        except tk.TclError:
            pass
        self.root.geometry("940x700")
        self.root.minsize(760, 600)
        self.events = queue.Queue()
        self.watcher = None
        self.worker = None
        self.running = False
        self.exiting = False
        self.config_panels = {}
        self.config_buttons = {}
        self.open_panel_name = None
        self.threat_records = []
        self._build_window()
        self.tray = WindowsTrayIcon(
            ASSET_DIR / "antiai-active.ico",
            ASSET_DIR / "antiai-inactive.ico",
            self.events.put,
            lambda: self.running,
        )
        self.tray_started = self.tray.start()
        self.root.protocol("WM_DELETE_WINDOW", self.hide_window)
        self.root.after(100, self._process_events)

    def run(self):
        if self.config.protection_enabled:
            self.root.after(150, self.start_protection)
        if self.config.start_minimized and self.tray_started:
            self.root.withdraw()
        self.root.mainloop()

    def _build_window(self):
        style = ttk.Style(self.root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        outer = ttk.Frame(self.root, padding=16)
        outer.pack(fill="both", expand=True)

        header = ttk.Frame(outer)
        header.pack(fill="x", pady=(0, 10))
        self.logo = self._load_logo()
        if self.logo:
            ttk.Label(header, image=self.logo).pack(side="left", padx=(0, 12))
        title = ttk.Frame(header)
        title.pack(side="left", fill="x", expand=True)
        ttk.Label(title, text="AntiAiVi", font=("Segoe UI", 19, "bold")).pack(anchor="w")
        self.status_label = ttk.Label(title, text="Protezione non attiva", foreground="#a23b3b", font=("Segoe UI", 10, "bold"))
        self.status_label.pack(anchor="w")
        self.toggle_button = ttk.Button(header, text="Avvia protezione", command=self.toggle_protection)
        self.toggle_button.pack(side="right", padx=(8, 0))
        ttk.Button(header, text="Nascondi nella tray", command=self.hide_window).pack(side="right")

        self._build_configuration(outer)
        self._build_threat_console(outer)

    def _build_configuration(self, parent):
        bar = ttk.Frame(parent)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Label(bar, text="Configurazione:", font=("Segoe UI", 10, "bold")).pack(side="left", padx=(0, 6))
        for name, label in (
            ("paths", "Cartelle"),
            ("protection", "Protezione"),
            ("virustotal", "VirusTotal"),
            ("edr", "Server EDR"),
        ):
            button = ttk.Button(bar, text=f"{label} ▸", command=lambda item=name: self.toggle_config_panel(item))
            button.pack(side="left", padx=(0, 6))
            self.config_buttons[name] = (button, label)
        ttk.Button(bar, text="Salva configurazione", command=self.save_settings).pack(side="right")

        self.panel_host = ttk.Frame(parent)
        self.panel_host.pack(fill="x")

        paths_panel = ttk.LabelFrame(self.panel_host, text="Cartelle sorvegliate", padding=10)
        self.paths = tk.Listbox(paths_panel, height=4, activestyle="dotbox")
        self.paths.pack(side="left", fill="both", expand=True)
        for item in self.config.watch_paths:
            self.paths.insert("end", item)
        path_actions = ttk.Frame(paths_panel)
        path_actions.pack(side="left", fill="y", padx=(8, 0))
        ttk.Button(path_actions, text="Aggiungi…", command=self.add_path).pack(fill="x")
        ttk.Button(path_actions, text="Rimuovi", command=self.remove_path).pack(fill="x", pady=(6, 0))
        ttk.Label(path_actions, text="Le modifiche si applicano\nal riavvio della protezione.", foreground="#52606d").pack(anchor="w", pady=(10, 0))

        protection_panel = ttk.LabelFrame(self.panel_host, text="Opzioni di protezione", padding=10)
        self.quarantine_var = tk.BooleanVar(value=self.config.quarantine)
        self.initial_var = tk.BooleanVar(value=self.config.initial_scan)
        self.minimized_var = tk.BooleanVar(value=self.config.start_minimized)
        ttk.Checkbutton(
            protection_panel,
            text="Sposta automaticamente in quarantena le minacce con punteggio 70 o più (non elimina i file)",
            variable=self.quarantine_var,
            command=self._on_quarantine_changed,
        ).pack(anchor="w")
        ttk.Checkbutton(protection_panel, text="Analizza anche i file già presenti all'avvio", variable=self.initial_var).pack(anchor="w", pady=(4, 0))
        ttk.Checkbutton(protection_panel, text="Avvia ridotto nell'area di notifica", variable=self.minimized_var).pack(anchor="w", pady=(4, 0))
        ttk.Label(
            protection_panel,
            text="La quarantena sposta il file in un'area isolata. Potrai sempre esaminarlo e ripristinarlo dalla console.",
            foreground="#52606d",
            wraplength=780,
        ).pack(anchor="w", pady=(8, 0))

        vt_panel = ttk.LabelFrame(self.panel_host, text="Configurazione VirusTotal (opzionale)", padding=10)
        self.vt_var = tk.BooleanVar(value=self.config.virustotal)
        ttk.Checkbutton(vt_panel, text="Abilita controllo hash con VirusTotal", variable=self.vt_var).grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(vt_panel, text="Chiave API VirusTotal").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.vt_api_key_var = tk.StringVar(value=self.config.virustotal_api_key)
        ttk.Entry(vt_panel, textvariable=self.vt_api_key_var, show="•").grid(row=1, column=1, sticky="ew", padx=(10, 0), pady=(8, 0))
        ttk.Label(
            vt_panel,
            text="Opzionale. AntiAiVi invia soltanto l'impronta SHA-256, mai il contenuto del file. Senza chiave la protezione locale resta attiva.",
            foreground="#52606d",
            wraplength=780,
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(8, 0))
        vt_panel.columnconfigure(1, weight=1)

        edr_panel = ttk.LabelFrame(self.panel_host, text="Configurazione server EDR (opzionale)", padding=10)
        ttk.Label(edr_panel, text="Indirizzo server").grid(row=0, column=0, sticky="w")
        self.server_var = tk.StringVar(value=self.config.server_url)
        ttk.Entry(edr_panel, textvariable=self.server_var).grid(row=0, column=1, sticky="ew", padx=(10, 0))
        ttk.Label(edr_panel, text="ID agente").grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.agent_var = tk.StringVar(value=self.config.agent_id)
        ttk.Entry(edr_panel, textvariable=self.agent_var).grid(row=1, column=1, sticky="ew", padx=(10, 0), pady=(6, 0))
        ttk.Label(edr_panel, text="Chiave API EDR").grid(row=2, column=0, sticky="w", pady=(6, 0))
        self.api_key_var = tk.StringVar(value=self.config.api_key)
        ttk.Entry(edr_panel, textvariable=self.api_key_var, show="•").grid(row=2, column=1, sticky="ew", padx=(10, 0), pady=(6, 0))
        ttk.Label(
            edr_panel,
            text="Lascia vuoto per lavorare solo in locale. L'ID agente identifica questo PC nella console; se vuoto viene usato il nome del computer.",
            foreground="#52606d",
            wraplength=780,
        ).grid(row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))
        edr_panel.columnconfigure(1, weight=1)

        self.config_panels = {
            "paths": paths_panel,
            "protection": protection_panel,
            "virustotal": vt_panel,
            "edr": edr_panel,
        }

    def _build_threat_console(self, parent):
        box = ttk.LabelFrame(parent, text="Minacce rilevate", padding=10)
        box.pack(fill="both", expand=True, pady=(2, 0))
        top = ttk.Frame(box)
        top.pack(fill="x", pady=(0, 8))
        self.activity_label = ttk.Label(top, text="In attesa di eventi", foreground="#52606d")
        self.activity_label.pack(side="left", fill="x", expand=True)
        self.detection_count_label = ttk.Label(top, text="Rilevamenti registrati: 0")
        self.detection_count_label.pack(side="right")

        columns = ("date", "file", "severity", "score", "status", "path")
        self.threat_tree = ttk.Treeview(box, columns=columns, show="headings", selectmode="browse", height=10)
        headings = {
            "date": "Data",
            "file": "File",
            "severity": "Gravità",
            "score": "Punti",
            "status": "Stato",
            "path": "Percorso",
        }
        widths = {"date": 120, "file": 135, "severity": 78, "score": 50, "status": 125, "path": 290}
        for column in columns:
            self.threat_tree.heading(column, text=headings[column])
            self.threat_tree.column(column, width=widths[column], stretch=column == "path")
        for severity, color in SEVERITY_COLORS.items():
            self.threat_tree.tag_configure(severity, foreground=color)
        tree_scroll = ttk.Scrollbar(box, orient="vertical", command=self.threat_tree.yview)
        self.threat_tree.configure(yscrollcommand=tree_scroll.set)
        self.threat_tree.pack(side="top", fill="both", expand=True)
        tree_scroll.place(in_=self.threat_tree, relx=1.0, rely=0, relheight=1.0, anchor="ne")
        self.threat_tree.bind("<<TreeviewSelect>>", self._on_threat_selected)
        self.threat_tree.bind("<Double-1>", lambda _event: self.manage_selected_threat())

        ttk.Label(box, text="Dettagli e comportamento rilevato", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(10, 4))
        self.threat_details = tk.Text(box, height=7, wrap="word", relief="solid", borderwidth=1, padx=8, pady=6)
        self.threat_details.pack(fill="x")
        self.threat_details.configure(state="disabled")

        actions = ttk.Frame(box)
        actions.pack(fill="x", pady=(8, 0))
        ttk.Button(actions, text="Gestisci il file selezionato…", command=self.manage_selected_threat).pack(side="left")
        ttk.Button(actions, text="Tutti i file in quarantena…", command=self.open_quarantine).pack(side="left", padx=(8, 0))
        ttk.Label(actions, text="AntiAiVi non cancella direttamente i file.", foreground="#52606d").pack(side="right")
        self.refresh_threats()

    def _load_logo(self):
        try:
            return tk.PhotoImage(file=str(ASSET_DIR / "antiai-icon.png")).subsample(6, 6)
        except tk.TclError:
            return None

    def toggle_config_panel(self, name):
        for panel in self.config_panels.values():
            panel.pack_forget()
        if self.open_panel_name == name:
            self.open_panel_name = None
        else:
            self.config_panels[name].pack(fill="x", pady=(0, 8))
            self.open_panel_name = name
        for item, (button, label) in self.config_buttons.items():
            button.configure(text=f"{label} {'▾' if item == self.open_panel_name else '▸'}")

    def add_path(self):
        path = filedialog.askdirectory(title="Scegli una cartella da sorvegliare")
        if path and path not in self.paths.get(0, "end"):
            self.paths.insert("end", path)

    def remove_path(self):
        selected = self.paths.curselection()
        if selected:
            self.paths.delete(selected[0])

    def _on_quarantine_changed(self):
        self.quarantine_enabled = self.quarantine_var.get()
        self.save_settings(quiet=True)
        state = "attiva" if self.quarantine_enabled else "disattivata"
        self.activity_label.configure(text=f"Quarantena automatica {state} per i prossimi rilevamenti")

    def read_form(self):
        paths = [self.paths.get(index) for index in range(self.paths.size())]
        return DesktopConfig(
            watch_paths=paths,
            protection_enabled=self.running,
            quarantine=self.quarantine_var.get(),
            virustotal=self.vt_var.get(),
            virustotal_api_key=self.vt_api_key_var.get().strip(),
            initial_scan=self.initial_var.get(),
            start_minimized=self.minimized_var.get(),
            interval=self.config.interval,
            heartbeat_interval=self.config.heartbeat_interval,
            server_url=self.server_var.get().strip(),
            agent_id=self.agent_var.get().strip(),
            api_key=self.api_key_var.get(),
        )

    def save_settings(self, quiet=False):
        config = self.read_form()
        if not config.watch_paths:
            if not quiet:
                messagebox.showwarning("AntiAiVi", "Aggiungi almeno una cartella da sorvegliare.")
            return False
        self.config = config
        self.quarantine_enabled = config.quarantine
        self.store.save(config)
        if not quiet:
            messagebox.showinfo(
                "AntiAiVi",
                "Configurazione salvata. Riavvia la protezione per applicare cartelle, VirusTotal o EDR.",
            )
        return True

    def toggle_protection(self):
        self.stop_protection() if self.running else self.start_protection()

    def start_protection(self):
        if self.running:
            return
        if self.worker and self.worker.is_alive():
            # the previous watcher finishes the file it is scanning before a new one starts
            self.worker.join(timeout=5)
            if self.worker.is_alive():
                messagebox.showwarning("AntiAiVi", "La protezione si sta ancora fermando: riprova tra qualche secondo.")
                return
        config = self.read_form()
        missing = [item for item in config.watch_paths if not Path(item).exists()]
        if not config.watch_paths or missing:
            detail = "Aggiungi almeno una cartella valida." if not config.watch_paths else f"Percorso non trovato:\n{missing[0]}"
            self.show_window()
            messagebox.showerror("AntiAiVi", detail)
            return
        try:
            virus_total = None
            virustotal_warning = None
            if config.virustotal:
                try:
                    virus_total = VirusTotalClient.maybe(
                        DEFAULT_VIRUSTOTAL_CONFIG,
                        force_enabled=True,
                        api_key=config.virustotal_api_key or None,
                    )
                except (OSError, ValueError, RuntimeError) as error:
                    virustotal_warning = str(error)
                    config.virustotal = False
                    self.vt_var.set(False)
            scanner = StaticScanner(IocStore(DEFAULT_IOC_DIR), DEFAULT_RULES_FILE, virustotal=virus_total)
            shipper = LogShipper(config.server_url or None, config.agent_id or None, config.api_key or None)

            def scan_file(path):
                resolved = str(Path(path).resolve())
                expiry = self.release_suppression.pop(resolved, None)
                if expiry and expiry >= time.monotonic():
                    return None
                return scan_and_respond(
                    scanner, path, quarantine=self.quarantine_enabled, state_dir=DEFAULT_STATE_DIR
                )

            def on_result(result):
                if shipper.enabled:
                    shipper.send({"type": "realtime.scan", "result": result, "detection": result["detection"]})
                self.events.put(("scan", result))

            def on_heartbeat(event):
                if shipper.enabled:
                    shipper.send(event)

            self.watcher = PollingRealtimeWatcher(
                config.watch_paths,
                scan_file,
                on_result,
                interval=config.interval,
                initial_scan=config.initial_scan,
                on_heartbeat=on_heartbeat if shipper.enabled else None,
                heartbeat_interval=config.heartbeat_interval,
                exclude=[DEFAULT_STATE_DIR],
                on_error=lambda path, error: self.events.put(("scan_error", path, str(error))),
            )
            self.running = True
            self.worker = threading.Thread(target=self._watch, name="AntiAiViProtection", daemon=True)
            self.worker.start()
            self._update_status()
            self.save_settings(quiet=True)
            if virustotal_warning:
                messagebox.showwarning(
                    "VirusTotal non disponibile",
                    f"{virustotal_warning}\n\nLa protezione locale è comunque attiva. VirusTotal è stato disabilitato.",
                    parent=self.root,
                )
        except Exception as error:
            self.running = False
            messagebox.showerror("AntiAiVi", f"Impossibile avviare la protezione:\n{error}")

    def _watch(self):
        try:
            self.watcher.start()
        except Exception as error:
            self.events.put(("error", str(error)))
        finally:
            self.events.put("stopped")

    def stop_protection(self):
        if self.watcher:
            self.watcher.stop()
        self.running = False
        self._update_status()
        self.save_settings(quiet=True)

    def _update_status(self):
        if self.running:
            self.status_label.configure(text="Protezione locale attiva", foreground="#16734a")
            self.toggle_button.configure(text="Ferma protezione")
        else:
            self.status_label.configure(text="Protezione non attiva", foreground="#a23b3b")
            self.toggle_button.configure(text="Avvia protezione")
        self.tray.refresh()

    def _process_events(self):
        try:
            while True:
                event = self.events.get_nowait()
                if event == "open":
                    self.show_window()
                elif event == "start":
                    self.start_protection()
                elif event == "stop":
                    self.stop_protection()
                elif event == "exit":
                    self.exit_app()
                elif event == "stopped" and self.running:
                    self.running = False
                    self._update_status()
                elif isinstance(event, tuple) and event[0] == "error":
                    self.running = False
                    self._update_status()
                    self.show_window()
                    messagebox.showerror("AntiAiVi", f"La protezione si è fermata:\n{event[1]}")
                elif isinstance(event, tuple) and event[0] == "scan":
                    self._handle_scan_result(event[1])
                elif isinstance(event, tuple) and event[0] == "scan_error":
                    self.activity_label.configure(
                        text=f"Impossibile analizzare {Path(event[1]).name}: {event[2]} (verrà riprovato quando cambia)",
                        foreground="#9c6500",
                    )
        except queue.Empty:
            pass
        if not self.exiting:
            self.root.after(100, self._process_events)

    def _handle_scan_result(self, result):
        path = str(result.get("file", ""))
        score = int(result.get("detection", {}).get("score", 0))
        if score <= 0:
            self.activity_label.configure(text=f"Analizzato, nessuna minaccia: {path}", foreground="#276749")
            return
        record = self.detection_store.add_result(result)
        self.activity_label.configure(
            text=f"Minaccia rilevata: {Path(path).name} — {SEVERITY_LABELS.get(record['severity'], record['severity'].upper())}",
            foreground=SEVERITY_COLORS.get(record["severity"], "#b91c1c"),
        )
        self.refresh_threats(select_id=record["id"])

    def refresh_threats(self, select_id=None):
        self.threat_records = self.detection_store.list()
        for item in self.threat_tree.get_children():
            self.threat_tree.delete(item)
        for record in self.threat_records:
            detected_at = str(record.get("detected_at", "")).replace("T", " ")[:19]
            path = record.get("file", "")
            severity = record.get("severity", "info")
            self.threat_tree.insert(
                "",
                "end",
                iid=record["id"],
                tags=(severity,),
                values=(
                    detected_at,
                    Path(path).name,
                    SEVERITY_LABELS.get(severity, severity.upper()),
                    record.get("score", 0),
                    STATUS_LABELS.get(record.get("status"), record.get("status", "")),
                    path,
                ),
            )
        self.detection_count_label.configure(text=f"Rilevamenti registrati: {len(self.threat_records)}")
        if select_id and self.threat_tree.exists(select_id):
            self.threat_tree.selection_set(select_id)
            self.threat_tree.focus(select_id)
            self.threat_tree.see(select_id)
            self._show_record_details(self.get_record(select_id))
        elif self.threat_records:
            first = self.threat_records[0]["id"]
            self.threat_tree.selection_set(first)
            self.threat_tree.focus(first)
            self._show_record_details(self.threat_records[0])
        elif not self.threat_records:
            self._set_details("Nessuna minaccia registrata. I file puliti non vengono inseriti in questo elenco.")

    def get_record(self, record_id):
        return next((item for item in self.threat_records if item.get("id") == record_id), None)

    def selected_record(self):
        selected = self.threat_tree.selection()
        return self.get_record(selected[0]) if selected else None

    def _on_threat_selected(self, _event=None):
        record = self.selected_record()
        if record:
            self._show_record_details(record)

    def _set_details(self, text):
        self.threat_details.configure(state="normal")
        self.threat_details.delete("1.0", "end")
        self.threat_details.insert("1.0", text)
        self.threat_details.configure(state="disabled")

    def _show_record_details(self, record):
        self._set_details(format_threat_details(record))

    def manage_selected_threat(self):
        record = self.selected_record()
        if not record:
            messagebox.showwarning("Minacce", "Seleziona prima una minaccia dall'elenco.", parent=self.root)
            return
        ThreatDetailWindow(self, record)

    def manually_quarantine(self, record):
        path = Path(record.get("file", ""))
        if not path.is_file():
            messagebox.showerror("Gestione file", f"Il file non è più presente nel percorso indicato:\n{path}", parent=self.root)
            return False
        if not messagebox.askyesno(
            "Sposta in quarantena",
            f"Vuoi spostare questo file in quarantena?\n\n{path}\n\nIl file non verrà eliminato e potrà essere ripristinato.",
            parent=self.root,
        ):
            return False
        try:
            metadata = quarantine_file(
                path,
                {
                    "score": record.get("score", 0),
                    "severity": record.get("severity", "info"),
                    "action": "manual_quarantine",
                },
                DEFAULT_STATE_DIR,
            )
        except OSError as error:
            messagebox.showerror("Gestione file", f"Impossibile mettere il file in quarantena:\n{error}", parent=self.root)
            return False
        actions = list(record.get("actions", []))
        actions.append({"type": "quarantine_file", "status": "completed", "metadata": metadata})
        self.detection_store.update(
            record["id"],
            status="quarantined",
            quarantine_id=metadata["id"],
            actions=actions,
        )
        self.refresh_threats(select_id=record["id"])
        messagebox.showinfo("Gestione file", "File spostato in quarantena. Non è stato eliminato.", parent=self.root)
        return True

    def restore_record(self, record):
        quarantine_id = record.get("quarantine_id")
        if not quarantine_id:
            messagebox.showerror("Gestione file", "Questo rilevamento non è collegato a un file in quarantena.", parent=self.root)
            return False
        original = record.get("file", "")
        if not messagebox.askyesno(
            "Ripristina file",
            f"Vuoi ripristinare il file nel percorso originale?\n\n{original}\n\nFallo soltanto se ritieni che il file sia sicuro.",
            parent=self.root,
        ):
            return False
        try:
            restored = self.release_quarantined(quarantine_id, original)
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
            messagebox.showerror("Gestione file", f"Impossibile ripristinare il file:\n{error}", parent=self.root)
            return False
        self.refresh_threats(select_id=record["id"])
        messagebox.showinfo("Gestione file", f"File ripristinato in:\n{restored}", parent=self.root)
        return True

    def show_window(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def hide_window(self):
        if self.tray_started:
            self.root.withdraw()
        else:
            self.exit_app()

    def open_quarantine(self):
        QuarantineWindow(self)

    def release_quarantined(self, quarantine_id, original_path):
        resolved = str(Path(original_path).resolve())
        self.release_suppression[resolved] = time.monotonic() + 10
        try:
            restored = restore_quarantined_file(quarantine_id, DEFAULT_STATE_DIR)
        except Exception:
            self.release_suppression.pop(resolved, None)
            raise
        self.detection_store.update_by_quarantine(quarantine_id, status="restored")
        self.refresh_threats()
        return restored

    def exit_app(self):
        if self.exiting:
            return
        self.exiting = True
        restart_next_time = self.running
        self.stop_protection()
        if restart_next_time:
            self.config.protection_enabled = True
            self.store.save(self.config)
        if self.worker:
            self.worker.join(timeout=2)
        self.tray.stop()
        self.root.destroy()


def format_threat_details(record):
    severity = record.get("severity", "info")
    lines = [
        f"File: {record.get('file', '')}",
        f"Gravità: {SEVERITY_LABELS.get(severity, severity.upper())}    Punteggio: {record.get('score', 0)}",
        f"Stato: {STATUS_LABELS.get(record.get('status'), record.get('status', ''))}",
        "",
        "Perché è stato segnalato:",
    ]
    signals = record.get("signals", [])
    if not signals:
        lines.append("• Il motore non ha registrato dettagli aggiuntivi.")
    for signal in signals:
        category = signal.get("category", "rilevamento")
        message = signal.get("message", "Comportamento sospetto rilevato.")
        lines.append(f"• {category}: {message}")
        explanation = CATEGORY_HELP.get(category)
        if explanation:
            lines.append(f"  Significato: {explanation}")
    lines.extend(["", "Cosa ha fatto AntiAiVi:"])
    status = record.get("status")
    if status == "quarantined":
        lines.append("• Ha spostato il file in quarantena. Il file non è stato cancellato e può essere ripristinato.")
    elif status == "restored":
        lines.append("• Il file è stato ripristinato dall'utente nel percorso originale.")
    else:
        lines.append("• Ha registrato il rilevamento senza modificare o cancellare il file.")
    for action in record.get("actions", []):
        if action.get("type") == "quarantine_file" and action.get("status") == "failed":
            lines.append(f"• Non è riuscito a spostarlo in quarantena: {action.get('note', '')}")
        if action.get("type") == "suspend_process" and action.get("status") == "planned":
            lines.append("• La sospensione del processo è stata solo proposta: il prototipo non l'ha eseguita.")
        elif action.get("type") == "terminate_process" and action.get("status") == "planned":
            lines.append("• La terminazione del processo è stata solo proposta: il prototipo non l'ha eseguita.")
    return "\n".join(lines)


class ThreatDetailWindow:
    def __init__(self, app, record):
        self.app = app
        self.record = record
        self.window = tk.Toplevel(app.root)
        self.window.title(f"AntiAiVi - {Path(record.get('file', '')).name}")
        self.window.geometry("760x510")
        self.window.minsize(620, 420)
        self.window.transient(app.root)
        outer = ttk.Frame(self.window, padding=14)
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="Dettagli della minaccia", font=("Segoe UI", 15, "bold")).pack(anchor="w")
        text = tk.Text(outer, wrap="word", padx=10, pady=8)
        text.pack(fill="both", expand=True, pady=(10, 10))
        text.insert("1.0", format_threat_details(record))
        text.configure(state="disabled")
        buttons = ttk.Frame(outer)
        buttons.pack(fill="x")
        status = record.get("status")
        if status == "quarantined":
            ttk.Button(buttons, text="Ripristina dal contenitore…", command=self.restore).pack(side="left")
        elif status in {"observed", "restored"}:
            ttk.Button(buttons, text="Sposta in quarantena…", command=self.quarantine).pack(side="left")
        ttk.Button(buttons, text="Chiudi", command=self.window.destroy).pack(side="right")

    def quarantine(self):
        if self.app.manually_quarantine(self.record):
            self.window.destroy()

    def restore(self):
        if self.app.restore_record(self.record):
            self.window.destroy()


class QuarantineWindow:
    def __init__(self, app):
        self.app = app
        self.window = tk.Toplevel(app.root)
        self.window.title("AntiAiVi - Quarantena")
        self.window.geometry("920x420")
        self.window.minsize(760, 340)
        self.window.transient(app.root)
        try:
            self.window.iconbitmap(str(ASSET_DIR / "antiai-active.ico"))
        except tk.TclError:
            pass
        outer = ttk.Frame(self.window, padding=14)
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="File in quarantena", font=("Segoe UI", 14, "bold")).pack(anchor="w")
        ttk.Label(outer, text="La quarantena isola i file: non li elimina. Seleziona un elemento per ripristinarlo.").pack(anchor="w", pady=(0, 10))
        columns = ("date", "name", "severity", "score", "original")
        self.tree = ttk.Treeview(outer, columns=columns, show="headings", selectmode="browse")
        headings = {"date": "Data", "name": "File", "severity": "Gravità", "score": "Punti", "original": "Percorso originale"}
        widths = {"date": 130, "name": 160, "severity": 90, "score": 55, "original": 390}
        for column in columns:
            self.tree.heading(column, text=headings[column])
            self.tree.column(column, width=widths[column], stretch=column == "original")
        scrollbar = ttk.Scrollbar(outer, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="left", fill="y")
        buttons = ttk.Frame(self.window, padding=(14, 0, 14, 14))
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Aggiorna", command=self.refresh).pack(side="left")
        ttk.Button(buttons, text="Ripristina selezionato", command=self.restore).pack(side="right")
        ttk.Button(buttons, text="Chiudi", command=self.window.destroy).pack(side="right", padx=(0, 8))
        self.items = {}
        self.refresh()

    def refresh(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.items = {item["id"]: item for item in list_quarantined_files(DEFAULT_STATE_DIR)}
        for item in self.items.values():
            severity = item.get("detection_severity", "info")
            name = Path(item.get("original_path", item["id"])).name
            if not item.get("available", True):
                name += " (mancante)"
            self.tree.insert(
                "",
                "end",
                iid=item["id"],
                values=(
                    item.get("display_date", ""),
                    name,
                    SEVERITY_LABELS.get(severity, severity.upper()),
                    item.get("detection_score", ""),
                    item.get("original_path", ""),
                ),
            )

    def restore(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Quarantena", "Seleziona prima un file.", parent=self.window)
            return
        quarantine_id = selected[0]
        metadata = self.items[quarantine_id]
        original = metadata.get("original_path", "")
        if not messagebox.askyesno(
            "Ripristina file",
            f"Vuoi ripristinare questo file?\n\n{original}\n\nUsa questa funzione soltanto se ritieni che il rilevamento sia sicuro.",
            parent=self.window,
        ):
            return
        try:
            restored = self.app.release_quarantined(quarantine_id, original)
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
            messagebox.showerror("Quarantena", f"Impossibile ripristinare il file:\n{error}", parent=self.window)
            return
        self.refresh()
        messagebox.showinfo("Quarantena", f"File ripristinato in:\n{restored}", parent=self.window)
