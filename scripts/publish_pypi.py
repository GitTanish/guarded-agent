"""Publish async-tripwire -> async-human-approval-gate -> guarded-agent to PyPI.

Token file: C:\\Users\\Admin\\AppData\\Local\\Temp\\opencode\\pypi_token.txt
(override with argv[1]). The file may hold the bare token or a
`__token__=<token>` line (a common saving mistake: `__token__` is the
username uv fills in itself; the file just needs the secret somewhere
in it). We regex-extract the `pypi-...` value, publish, and delete the
token file in all cases. The token value is never printed.

Usage:
    uv run python scripts/publish_pypi.py [--dry-run] [--only TripWire,guarded-agent]
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # guarded-agent/
PROJECTS = [
    ROOT.parent / "TripWire",
    ROOT.parent / "Async Human Approval Gate",
    ROOT,
]
DEFAULT_TOKEN_FILE = Path(
    r"C:\Users\Admin\AppData\Local\Temp\opencode\pypi_token.txt"
)
TOKEN_RE = re.compile(r"pypi-[A-Za-z0-9_\-\.=]{20,}")


def load_token(path: Path) -> str:
    text = path.read_text(encoding="utf-8-sig")  # utf-8-sig strips a BOM if present
    found = TOKEN_RE.findall(text)
    if len(found) != 1:
        raise SystemExit(
            f"expected exactly 1 pypi- token in {path}, found {len(found)}; "
            "file must contain the token value (optionally as __token__=<token>)"
        )
    return found[0].rstrip(".")  # in case the token was pasted mid-sentence


def main(argv: list[str]) -> int:
    dry_run = "--dry-run" in argv
    only = next((a.split("=", 1)[1] for a in argv if a.startswith("--only=")), "")
    projects = [p for p in PROJECTS
                if not only or p.name in {n.strip() for n in only.split(",")}]
    args = [a for a in argv if not a.startswith("--")]
    token_file = Path(args[0]) if args else DEFAULT_TOKEN_FILE
    if not token_file.exists():
        print(f"token file not found: {token_file}")
        return 2
    token = load_token(token_file)
    print(f"token extracted: length={len(token)} prefix_ok={token.startswith('pypi-AgEI')}")
    if dry_run:
        print("dry-run: not publishing, token file kept")
        return 0
    env = {**os.environ, "UV_PUBLISH_TOKEN": token}
    failed: list[str] = []
    try:
        for project in projects:
            print(f"===== publish {project.name} =====")
            result = subprocess.run(["uv", "publish"], cwd=project, env=env)
            if result.returncode != 0:
                failed.append(project.name)
                print(f"FAILED: {project.name} (exit {result.returncode})")
    finally:
        token_file.unlink(missing_ok=True)
        print(f"token file deleted: {not token_file.exists()}")
    if failed:
        print(f"failed projects: {failed}")
        return 1
    print("all three projects published")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
