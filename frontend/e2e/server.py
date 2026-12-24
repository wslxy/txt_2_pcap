"""Start a disposable server for the browser tests, independent of local Studio history."""

from pathlib import Path

import uvicorn

from backend.app.main import FRONTEND, create_app

if __name__ == "__main__":
    if not (FRONTEND / "index.html").is_file():
        raise SystemExit("Run npm --prefix frontend run build before the browser tests")
    # Playwright cleans its output directory before the next run, including on Windows.
    base = Path(__file__).resolve().parents[1] / "test-results" / "studio-data"
    uvicorn.run(create_app(base), host="127.0.0.1", port=18179, log_level="warning")
