import json

from pyantiai.virustotal import VirusTotalClient


def test_one_engine_is_not_enough_by_default(tmp_path, monkeypatch):
    client = VirusTotalClient(tmp_path / "missing.json", api_key="test-key")
    assert client.minimum_malicious == 3

    reports = iter([{"malicious": 1, "suspicious": 0}, {"malicious": 3, "suspicious": 0}])

    class Response:
        def __init__(self, stats):
            self.body = json.dumps({"data": {"attributes": {"last_analysis_stats": stats}}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return self.body

    # no network: the HTTP call is replaced by canned reports
    monkeypatch.setattr("urllib.request.urlopen", lambda *_a, **_k: Response(next(reports)))
    hashes = {"sha256": "0" * 64}
    assert client.lookup(tmp_path / "f", hashes)["signals"] == []
    assert client.lookup(tmp_path / "f", hashes)["signals"][0]["category"] == "virustotal_detection"
