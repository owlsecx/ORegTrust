from __future__ import annotations

import sys
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .identity import __website__
from .interactive import module_about, module_auth, module_demo, module_engine, module_export_last, module_full, module_policy, module_registries, module_rules, module_runtimes, module_settings, module_single_file, module_templates
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1", C.GREEN,   "Full Audit",        "all trust & engine config"),
    ("2", C.GREEN,   "Signature Policy",  "policy.json + registries.d"),
    ("3", C.GREEN,   "Registries",        "registries.conf + drop-ins"),
    ("4", C.GREEN,   "Engine & Storage",  "containers.conf / storage.conf"),
    ("5", C.GREEN,   "Runtimes",          "containerd / CRI-O / Docker"),
    ("6", C.GREEN,   "Credentials",       "auth.json / config.json (masked)"),
    ("7", C.CYAN,    "Single File",       "audit any one config file"),
    ("8", C.CYAN,    "Rule Catalog",      "list & explain rules"),
    ("9", C.CYAN,    "Templates",         "hardened config templates"),
    ("D", C.MAGENTA, "Demo",              "self-test on vulnerable fixtures"),
    ("E", C.MAGENTA, "Export Last",       "TXT / MD / JSON / CSV / SARIF"),
    ("S", C.YELLOW,  "Settings",          "~/ORegTrust/config.json"),
    ("A", C.YELLOW,  "About",             ""),
    ("X", C.RED,     "Exit",              ""),
]

_DISPATCH = {
    "1": module_full, "2": module_policy, "3": module_registries,
    "4": module_engine, "5": module_runtimes, "6": module_auth,
    "7": module_single_file, "8": module_rules, "9": module_templates,
    "D": module_demo, "E": module_export_last, "S": module_settings,
    "A": module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
