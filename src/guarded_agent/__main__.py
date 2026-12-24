"""guarded-agent CLI: `guarded-agent serve ...` / `guarded-agent console ...`."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in ("serve", "console"):
        print("usage: guarded-agent {serve|console} [options]", file=sys.stderr)
        return 2
    if args[0] == "serve":
        from .serve import main as serve_main

        return serve_main(args[1:])
    from .console import main as console_main

    return console_main(args[1:])


if __name__ == "__main__":
    raise SystemExit(main())
