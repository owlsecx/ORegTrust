from __future__ import annotations

import sys

from .cli import cli
from .colours import C, color
from .identity import __website__
from .menu import main_menu

def main() -> None:
    if len(sys.argv) > 1:
        try:
            rc = cli(sys.argv[1:])
        except KeyboardInterrupt:
            print("\ninterrupted", file=sys.stderr)
            rc = 130
        except BrokenPipeError:
            rc = 0
        if rc != -1:
            sys.exit(rc)
    try:
        main_menu()
    except KeyboardInterrupt:
        print(color(f"\n\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
        sys.exit(0)
