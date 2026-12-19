"""Produit la copie saine et le manifeste des références Sentinelle."""

import hashlib
import json
import shutil
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app import APP_VERSION
from app.db import db_path
from app.integrity import app_files_sha256
from app.schema import schema_signature


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main() -> None:
    database_path = db_path()
    if not database_path.is_file():
        raise SystemExit("Base absente. Lancez d'abord python scripts/init_db.py.")

    reference_dir = PROJECT_ROOT / "reference"
    reference_dir.mkdir(parents=True, exist_ok=True)
    reference_db = reference_dir / "bank.db.ref"
    shutil.copy2(database_path, reference_db)

    db_sha = sha256_file(reference_db)
    (reference_dir / "bank.db.sha256").write_text(
        db_sha + "\n",
        encoding="utf-8",
    )

    conn = sqlite3.connect(reference_db)
    conn.row_factory = sqlite3.Row
    try:
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise SystemExit("La base de référence échoue à PRAGMA integrity_check.")
        schema_sha = schema_signature(conn)
    finally:
        conn.close()

    manifest = {
        "db_sha256": db_sha,
        "schema_signature": schema_sha,
        "app_files_sha256": app_files_sha256(PROJECT_ROOT),
        "app_version": APP_VERSION,
        "created_at": utc_now(),
    }
    (reference_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"Copie créée : {reference_db}")
    print(f"Empreinte base : {db_sha}")
    print(f"Empreinte schéma : {schema_sha}")
    print(f"Empreinte application : {manifest['app_files_sha256']}")


if __name__ == "__main__":
    main()
