"""Application entrypoint supporting both GUI launch and UAC-elevated hosts tasks."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Ensure workspace root is importable when invoked as `python src/main.py`
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.hosts_manager import handle_elevated_task_cli


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--elevated-task", type=str, default=None)
    args, _ = parser.parse_known_args(argv)

    if args.elevated_task:
        return handle_elevated_task_cli(args.elevated_task)

    from src.gui import run_gui

    return run_gui()


if __name__ == "__main__":
    raise SystemExit(main())

