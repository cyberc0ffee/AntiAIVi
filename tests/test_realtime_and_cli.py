from pyantiai import cli
from pyantiai.realtime import PollingRealtimeWatcher
from pyantiai.static_scan import StaticScanner
from tests.conftest import SUSPICIOUS_SCRIPT


def test_a_file_that_cannot_be_scanned_does_not_stop_protection(tmp_path):
    (tmp_path / "locked.zip.crdownload").write_text("partial download")
    (tmp_path / "good.txt").write_text("hello")
    scanned, errors = [], []

    def scan_file(path):
        if path.endswith("crdownload"):
            raise PermissionError("being written by the browser")
        scanned.append(path)
        return {"file": path}

    watcher = PollingRealtimeWatcher(
        [tmp_path], scan_file, lambda result: None, initial_scan=True,
        on_error=lambda path, error: errors.append((path, str(error))),
    )  # fmt: skip
    watcher.running = True
    watcher.poll_once()
    assert [p for p in scanned if p.endswith("good.txt")]
    assert errors and "being written" in errors[0][1]

    # nothing changed: nothing is scanned again; a change is scanned
    scanned.clear()
    watcher.poll_once()
    assert scanned == []
    (tmp_path / "good.txt").write_text("hello again, longer")
    watcher.poll_once()
    assert [p for p in scanned if p.endswith("good.txt")]


def test_errors_in_result_handling_do_not_stop_protection(tmp_path):
    (tmp_path / "a.txt").write_text("a")
    (tmp_path / "b.txt").write_text("b")
    handled = []

    def on_result(result):
        handled.append(result)
        raise RuntimeError("EDR server unreachable")

    watcher = PollingRealtimeWatcher([tmp_path], lambda path: {"file": path}, on_result, initial_scan=True)
    watcher.running = True
    watcher.poll_once()
    assert len(handled) == 2


def test_quarantine_folder_inside_a_watched_folder_is_never_scanned(tmp_path):
    state = tmp_path / ".antiai"
    (state / "quarantine_py").mkdir(parents=True)
    (state / "quarantine_py" / "123.quarantined").write_text("x")
    (tmp_path / "new.txt").write_text("x")
    watcher = PollingRealtimeWatcher([tmp_path], None, None, exclude=[state])
    assert [path.endswith("new.txt") for path in watcher.snapshot()] == [True]


def test_scan_command_goes_on_after_an_unreadable_file(tmp_path, monkeypatch, capsys):
    target = tmp_path / "files"
    target.mkdir()
    (target / "a_unreadable.ps1").write_text(SUSPICIOUS_SCRIPT)
    (target / "b_ok.ps1").write_text(SUSPICIOUS_SCRIPT)
    state = target / ".antiai"  # a state folder inside the scanned folder is skipped
    state.mkdir()
    (state / "detections.json").write_text("[]")
    real_scan = StaticScanner.scan_file

    def scan_file(self, path, debug=False):
        if "unreadable" in str(path):
            raise PermissionError("access denied")
        return real_scan(self, path, debug=debug)

    monkeypatch.setattr(StaticScanner, "scan_file", scan_file)
    code = cli.main(["scan", str(target), "--state-dir", str(state)])
    out, err = capsys.readouterr()
    assert code == 2
    assert "b_ok.ps1" in out and "detections.json" not in out
    assert "cannot scan" in err and "a_unreadable.ps1" in err
