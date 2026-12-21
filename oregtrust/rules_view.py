from __future__ import annotations

import textwrap
from typing import Optional

from .colours import C, color
from .identity import __version__
from .rules_catalog import RULES
from .severity import CATEGORIES, _SEV_COLOR
from .ui import print_header, table

def list_rules_text(category: Optional[str] = None) -> str:
    lines = [f"ORegTrust v{__version__} — {len(RULES)} rules", ""]
    lines.append(f"{'ID':<13} {'SEV':<9} {'CWE':<9} {'ATT&CK':<10} TITLE")
    lines.append("-" * 90)
    for rid, r in RULES.items():
        if category and r.category != category:
            continue
        lines.append(f"{rid:<13} {r.severity:<9} {r.cwe:<9} {r.mitre:<10} {r.title}")
    return "\n".join(lines)


def render_rules(category: Optional[str] = None) -> None:
    print_header(f"Rule Catalog — {len(RULES)} rules")
    rows = []
    for rid, r in RULES.items():
        if category and r.category != category:
            continue
        rows.append([color(rid, C.CYAN), color(r.severity.upper(), _SEV_COLOR.get(r.severity, C.WHITE)),
                     r.cwe, r.mitre, r.title])
    table(["ID", "Severity", "CWE", "ATT&CK", "Title"], rows, max_col=60)


def explain_text(rid: str) -> Optional[str]:
    r = RULES.get(rid.upper().strip())
    if r is None:
        cand = [k for k in RULES if k.endswith(rid.upper().strip())]
        if len(cand) == 1:
            r = RULES[cand[0]]
    if r is None:
        return None
    return "\n".join([
        f"{r.rid} — {r.title}",
        f"Category : {CATEGORIES.get(r.category, r.category)}",
        f"Severity : {r.severity}",
        f"CWE      : {r.cwe}  (https://cwe.mitre.org/data/definitions/{r.cwe.split('-')[-1]}.html)",
        f"ATT&CK   : {r.mitre}  (https://attack.mitre.org/techniques/{r.mitre.replace('.', '/')}/)",
        "",
        "Why it matters:",
        textwrap.fill(r.rationale, 76, initial_indent="  ", subsequent_indent="  "),
        "",
        "Remediation:",
        textwrap.fill(r.fix, 76, initial_indent="  ", subsequent_indent="  "),
    ])
