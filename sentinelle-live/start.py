"""Lance Sentinelle Bakila en local : python start.py"""

import os
import sys
from pathlib import Path

import uvicorn

ROOT = Path(__file__).resolve().parent


def main() -> None:
    """Démarre Uvicorn sur la boucle locale. Le port de test est SENTINELLE_PORT."""
    os.chdir(ROOT)
    root_str = str(ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    raw_port = os.environ.get("SENTINELLE_PORT", "8000")
    try:
        port = int(raw_port)
    except ValueError:
        raise SystemExit("SENTINELLE_PORT doit être un entier.") from None
    if port < 1 or port > 65535:
        raise SystemExit("SENTINELLE_PORT doit être compris entre 1 et 65535.")
    print(f"Sentinelle Bakila — http://127.0.0.1:{port}", flush=True)
    uvicorn.run(
        "app.main:app",
        host="127.0.0.1",
        port=port,
        reload=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
