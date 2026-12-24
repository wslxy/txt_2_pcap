"""Create a distribution with the tested frontend and dependency inventory, excluding local data."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]


def package() -> Path:
    dirty = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT, text=True)
    if dirty.strip():
        raise SystemExit("Release packaging requires a clean Git worktree")
    dist = ROOT / "frontend" / "dist"
    if not (dist / "index.html").is_file():
        raise SystemExit("Build the frontend before packaging")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    version = json.loads((ROOT / "frontend/package.json").read_text(encoding="utf-8"))["version"]
    destination = ROOT / "release" / f"studio-{version}-{commit[:10]}.zip"
    destination.parent.mkdir(exist_ok=True)
    files = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
    dependencies = subprocess.check_output(
        [sys.executable, "-m", "pip", "list", "--format=json", "--disable-pip-version-check"]
    )
    with ZipFile(destination, "w", compression=ZIP_DEFLATED) as bundle:
        for name in sorted(filter(None, files)):
            if name.startswith((".github/", "backend/data/", ".venv/", "frontend/node_modules/")):
                continue
            bundle.write(ROOT / name, name)
        for path in sorted(dist.rglob("*")):
            if path.is_file():
                bundle.write(path, path.relative_to(ROOT).as_posix())
        bundle.writestr(
            "build.json",
            json.dumps(
                {
                    "version": version,
                    "commit": commit,
                    "python": sys.version,
                    "installed": json.loads(dependencies),
                },
                indent=2,
            ),
        )
    with destination.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    destination.with_suffix(".sha256").write_text(f"{checksum}  {destination.name}\n", encoding="ascii")
    return destination


if __name__ == "__main__":
    print(package())
