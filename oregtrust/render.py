from __future__ import annotations

from typing import Any, Dict, List

from .audit import _GRADE_COLOR, filter_findings
from .colours import C, color
from .severity import CATEGORIES, _SEV_COLOR, sev_label
from .ui import info, ok, print_header, section, table, wrap_print

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    clr = C.GREEN if score >= 80 else (C.YELLOW if score >= 60 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)


def render_files(report: Dict[str, Any]) -> None:
    section(f"Files audited ({len(report['files'])})")
    if not report["files"]:
        info("No container trust/engine configuration files found.")
        return
    table(["Kind", "Path"], [[f["kind"], f["path"]] for f in report["files"]], max_col=70)


def render_findings(report: Dict[str, Any], min_sev: str = "info",
                    verbose: bool = True) -> None:
    fl = filter_findings(report["findings"], min_sev)
    section(f"Findings ({len(fl)} at ≥ {min_sev})")
    if not fl:
        ok("No findings at this severity threshold.")
        return
    by_cat: Dict[str, List[Dict[str, Any]]] = {}
    for f in fl:
        by_cat.setdefault(f["category"], []).append(f)
    for cat in CATEGORIES:
        items = by_cat.get(cat)
        if not items:
            continue
        print()
        print(color(f"  ── {CATEGORIES[cat]} ({len(items)})", C.MAGENTA + C.BOLD))
        for f in items:
            loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
            print(f"  {sev_label(f['severity'])} {color(f['rule'], C.CYAN)}  {color(f['title'], C.WHITE)}")
            if loc:
                print("      " + color("file: ", C.DIM) + color(loc, C.BLUE))
            if f.get("evidence"):
                print("      " + color("evidence: ", C.DIM) + color(f["evidence"], C.YELLOW))
            if verbose:
                print("      " + color(f"{f['cwe']} │ ATT&CK {f['mitre']}", C.DIM))
                wrap_print("fix: " + f["fix"], indent=6, clr=C.GREEN)


def render_grade(report: Dict[str, Any]) -> None:
    section("Score & Grade")
    g = report["grade"]
    s = report["summary"]
    print(f"  {color('Grade', C.BOLD)}  {color(f' {g} ', _GRADE_COLOR.get(g, C.WHITE) + C.BOLD)}"
          f"   {color('Score', C.BOLD)} {report['score']:>3}/100  {score_bar(report['score'])}")
    parts = []
    for k in ("critical", "high", "medium", "low", "info"):
        parts.append(color(f"{k}: {s.get(k, 0)}", _SEV_COLOR[k]))
    print("  " + "  │  ".join(parts))
    cats: Dict[str, int] = {}
    for f in report["findings"]:
        cats[f["category"]] = cats.get(f["category"], 0) + 1
    if cats:
        rows = [[CATEGORIES.get(c, c), str(n)] for c, n in sorted(cats.items(), key=lambda x: -x[1])]
        print()
        table(["Category", "Findings"], rows)


def top_actions(report: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for f in report["findings"]:
        if f["rule"] in seen or f["severity"] in ("info", "pass"):
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out


def render_report(report: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    print_header(f"ORegTrust Report — root {report['root']}")
    info(f"Generated {report['generated']}  │  {report['duration_s']}s  │  "
         f"{len(report['files'])} file(s)  │  {report['summary']['total']} finding(s)")
    render_files(report)
    render_findings(report, min_sev, verbose)
    render_grade(report)
    acts = top_actions(report)
    if acts:
        section("Top remediation actions")
        for i, f in enumerate(acts, 1):
            print(f"  {color(str(i) + '.', C.CYAN)} {color(f['title'], C.WHITE)} "
                  + color(f"({f['rule']})", C.DIM))
            wrap_print(f["fix"], indent=6, clr=C.GREEN)
