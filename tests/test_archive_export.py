import json
import sys
from types import SimpleNamespace

from tools.export_private_archive import export_archive


def test_archive_export_uses_disposable_copy_and_omits_source_metadata(tmp_path, monkeypatch):
    original = tmp_path / "vector_db"
    original.mkdir()
    (original / "chroma.sqlite3").write_bytes(b"original synthetic index")
    destination = tmp_path / "archive.json"
    collection = SimpleNamespace(
        count=lambda: 1,
        get=lambda **kwargs: {"ids": ["fixture-1"], "documents": ["Synthetic archive passage."]},
    )

    def client(path, settings):
        assert path != str(original)
        assert settings == {"anonymized_telemetry": False}
        from pathlib import Path
        (Path(path) / "chroma.sqlite3").write_bytes(b"modified disposable index")
        return SimpleNamespace(get_collection=lambda name: collection)

    monkeypatch.setitem(sys.modules, "chromadb", SimpleNamespace(PersistentClient=client))
    monkeypatch.setitem(sys.modules, "chromadb.config", SimpleNamespace(Settings=lambda **kwargs: kwargs))
    assert export_archive(original, destination, "creative_archive") == 1
    assert (original / "chroma.sqlite3").read_bytes() == b"original synthetic index"
    assert json.loads(destination.read_text()) == {"schema_version": 1, "chunks": [
        {"id": "fixture-1", "text": "Synthetic archive passage."},
    ]}
    assert destination.stat().st_mode & 0o777 == 0o600
