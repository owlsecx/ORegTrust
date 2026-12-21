from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import AUDITORS, fail_on_hit, run_audit
from .colours import set_no_color
from .config import CONFIG
from .demo import _DEMO_EXPECTED, run_demo
from .exporters import EXPORTERS, report_to_md, report_to_txt
from .identity import __edition__, __website__
from .interactive import audit_single_file
from .render import render_report
from .rules_view import explain_text, list_rules_text
from .severity import SEVERITIES
from .templates import TEMPLATES, render_template
from .ui import banner

_EPILOG = """examples:
  ORegTrust                              interactive menu
  ORegTrust --audit                      audit this host (read-only)
  ORegTrust --audit --root /mnt/image    audit an extracted filesystem
  ORegTrust --file /etc/containers/policy.json
  ORegTrust --audit --format sarif -o oregtrust.sarif
  ORegTrust --audit --fail-on high       exit 2 on high+ findings (CI)
  ORegTrust --list-rules | --explain ORT-POL-002
  ORegTrust --template registries.conf
  ORegTrust --demo                       self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold hit · 3 demo detection missed
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"Saved → {p.resolve()}", file=sys.stderr)
        except OSError as e:
            print(f"error: cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ORegTrust",
        description="ORegTrust — offline container image trust & registry configuration auditor "
                    f"(v{__edition__}, {__website__})",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--audit", action="store_true", help="run a full audit and exit")
    ap.add_argument("--root", default=None, help="filesystem root to audit (default /)")
    ap.add_argument("--home", default=None, help="home directory for user-level files")
    ap.add_argument("--only", default=None,
                    help="comma list of auditors: " + ",".join(n for n, _ in AUDITORS))
    ap.add_argument("--file", default=None, help="audit a single config file")
    ap.add_argument("--format", choices=["text"] + list(EXPORTERS.keys()), default="text",
                    help="output format (default: coloured text)")
    ap.add_argument("-o", "--output", default=None, help="write output to file")
    ap.add_argument("--min-severity", choices=SEVERITIES, default=None,
                    help="hide findings below this severity")
    ap.add_argument("--fail-on", choices=SEVERITIES[:-1] + ["none"], default=None,
                    help="exit 2 if any finding at or above this severity")
    ap.add_argument("--no-perms", action="store_true", help="skip file permission checks")
    ap.add_argument("--no-user", action="store_true", help="skip per-user files")
    ap.add_argument("--list-rules", action="store_true", help="print the rule catalog")
    ap.add_argument("--category", default=None, help="filter --list-rules by category")
    ap.add_argument("--explain", metavar="RULE", default=None, help="explain a rule")
    ap.add_argument("--template", metavar="NAME", nargs="?", const="list", default=None,
                    help="print a hardened template (no NAME lists them)")
    ap.add_argument("--demo", action="store_true", help="run the built-in self-test")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    ap.add_argument("--version", action="version", version=f"ORegTrust {__edition__}")
    return ap


def _output_report(rep: Dict[str, Any], args: argparse.Namespace, min_sev: str) -> int:
    if args.format == "text" and not args.output:
        banner()
        render_report(rep, min_sev)
        return 0
    if args.format == "text":
        return _emit(report_to_txt(rep, min_sev), args.output)
    fn, _ext = EXPORTERS[args.format]
    if args.format in ("txt", "md"):
        return _emit(fn(rep) if min_sev == "info" else (report_to_txt(rep, min_sev) if args.format == "txt"
                                                         else report_to_md(rep, min_sev)), args.output)
    return _emit(fn(rep), args.output)


def cli(argv: List[str]) -> int:
    args = build_parser().parse_args(argv)
    if args.no_color:
        set_no_color(True)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if args.list_rules:
        return _emit(list_rules_text(args.category), args.output)
    if args.explain:
        txt = explain_text(args.explain)
        if not txt:
            print(f"error: unknown rule '{args.explain}'", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        if args.template == "list":
            return _emit("Templates:\n" + "\n".join(f"  {k:<26} → {v[0]}" for k, v in TEMPLATES.items()),
                         args.output)
        txt = render_template(args.template)
        if not txt:
            print(f"error: unknown template '{args.template}'", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.demo:
        rep, missing = run_demo()
        rc = _output_report(rep, args, min_sev)
        if missing:
            print(f"DEMO FAILED — missed {len(missing)} expected detection(s): {', '.join(missing)}",
                  file=sys.stderr)
            return 3
        print(f"DEMO OK — {len(_DEMO_EXPECTED)} expected detections fired, "
              f"{rep['summary']['total']} findings, grade {rep['grade']}, secrets masked.",
              file=sys.stderr)
        if rc == 0 and fail_on_hit(rep, fail_on):
            return 2
        return rc
    if args.file:
        p = Path(args.file).expanduser()
        if not p.is_file():
            print(f"error: not a file: {p}", file=sys.stderr)
            return 1
        if args.no_perms:
            CONFIG["check_perms"] = False
        rep = audit_single_file(p)
    elif args.audit or args.root or args.only:
        root = args.root or CONFIG.get("root", "/")
        if not Path(root).is_dir():
            print(f"error: root is not a directory: {root}", file=sys.stderr)
            return 1
        only = [x.strip() for x in args.only.split(",")] if args.only else None
        if only:
            bad = [x for x in only if x not in dict(AUDITORS)]
            if bad:
                print(f"error: unknown auditor(s): {bad}", file=sys.stderr)
                return 1
        rep = run_audit(root=root, home=args.home, only=only,
                        check_perms=not args.no_perms, scan_user=not args.no_user)
    else:
        return -1
    rc = _output_report(rep, args, min_sev)
    if rc:
        return rc
    if fail_on_hit(rep, fail_on):
        print(f"FAIL: findings at or above '{fail_on}' (grade {rep['grade']}, score {rep['score']})",
              file=sys.stderr)
        return 2
    return 0
