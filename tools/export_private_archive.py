"""Copy an existing sharvilak_writes Chroma index into a local Launchpad export."""
import argparse
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from api.services.archive import MAX_ARCHIVE_BYTES
from api.services.storage import atomic_write


def export_archive(source: Path, destination: Path, collection_name: str) -> int:
    import chromadb
    from chromadb.config import Settings

    source = source.resolve()
    destination = destination.resolve()
    if not (source / "chroma.sqlite3").is_file():
        raise ValueError("Expected the existing archive vector_db directory")
    if destination.is_relative_to(source) or destination.is_relative_to(Path(__file__).resolve().parents[1]):
        raise ValueError("Choose an output outside the original index and Launchpad checkout")
    chunks = []
    size = 0
    # Chroma can update its local files when opening an index. Open a disposable copy.
    with TemporaryDirectory(prefix="launchpad-archive-") as directory:
        copy = Path(directory) / "vector_db"
        shutil.copytree(source, copy)
        client = chromadb.PersistentClient(path=str(copy), settings=Settings(anonymized_telemetry=False))
        collection = client.get_collection(collection_name)
        for offset in range(0, collection.count(), 200):
            page = collection.get(include=["documents"], limit=200, offset=offset)
            for identifier, text in zip(page["ids"], page["documents"], strict=True):
                if not identifier or len(identifier) > 256 or not isinstance(text, str) or not text.strip():
                    raise ValueError("Archive has an unusable passage")
                record = {"id": identifier, "text": text[:12000]}
                size += len(json.dumps(record)) + 2
                if size > MAX_ARCHIVE_BYTES - 1024:
                    raise ValueError("Archive exceeds the export size limit")
                chunks.append(record)
    if not chunks:
        raise ValueError("Archive collection has no passages")
    payload = {"schema_version": 1, "chunks": chunks}
    atomic_write(destination, json.dumps(payload).encode("utf-8"))
    return len(chunks)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vector_db", type=Path, help="Existing archive vector_db directory. Stop writers before copying.")
    parser.add_argument("output", type=Path, help="Private output file outside the original index and the Git checkout")
    parser.add_argument("--collection", default="creative_archive")
    args = parser.parse_args()
    try:
        count = export_archive(args.vector_db, args.output, args.collection)
    except ImportError:
        parser.exit(1, "Run this tool from the archive environment that has Chroma installed.\n")
    except Exception:
        parser.exit(1, "Export failed. Check the index, collection, and output permissions.\n")
    print(f"Exported {count} passages to the selected private file.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
