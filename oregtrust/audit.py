from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .checks_auth import audit_auth
from .checks_containerd import audit_containerd
from .checks_containers import audit_containers_conf, audit_storage
from .checks_crio_docker import audit_crio, audit_docker
from .checks_policy import audit_policy
from .checks_registries import audit_registries, audit_registries_d, cross_check_signatures
from .colours import C
from .config import CONFIG
from .context import AuditContext
from .identity import __author__, __version__
from .severity import SEVERITIES, _SEV_PENALTY, _SEV_RANK
from .ui import stamp

AUDITORS: List[Tuple[str, Callable[[AuditContext], None]]] = [
    ("policy",     audit_policy),
    ("registries", audit_registries),
    ("sigstore",   audit_registries_d),
    ("engine",     audit_containers_conf),
    ("storage",    audit_storage),
    ("containerd", audit_containerd),
    ("crio",       audit_crio),
    ("docker",     audit_docker),
    ("auth",       audit_auth),
]


def run_audit(root: str = "/", home: Optional[str] = None,
              only: Optional[List[str]] = None, check_perms: Optional[bool] = None,
              scan_user: Optional[bool] = None) -> Dict[str, Any]:
    t0 = time.time()
    ctx = AuditContext(root=root, home=home or CONFIG.get("home") or str(Path.home()),
                       check_perms=CONFIG["check_perms"] if check_perms is None else check_perms,
                       scan_user=CONFIG["scan_user_files"] if scan_user is None else scan_user)
    for name, fn in AUDITORS:
        if only and name not in only:
            continue
        try:
            fn(ctx)
        except Exception as e:  # never abort the whole audit
            ctx.findings.append({"rule": "ORT-GEN-003", "category": "general", "severity": "low",
                                 "title": f"Auditor '{name}' error", "file": "", "line": 0,
                                 "evidence": f"{type(e).__name__}: {e}", "detail": "",
                                 "fix": "Report this bug to owlsec.org", "cwe": "CWE-703",
                                 "mitre": "T1562.001"})
    if not only or "policy" in only:
        cross_check_signatures(ctx)
    if not ctx.files:
        ctx.add("ORT-GEN-002", None, f"root={root}")
    ctx.findings.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"]))
    score, grade = compute_score(ctx.findings)
    return {
        "tool": "ORegTrust", "version": __version__, "author": __author__,
        "generated": stamp(), "generated_utc": stamp(utc=True) + " UTC",
        "root": str(ctx.root), "home": ctx.home,
        "files": ctx.files, "findings": ctx.findings,
        "score": score, "grade": grade, "summary": summarize(ctx.findings),
        "duration_s": round(time.time() - t0, 3),
    }


def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    penalty = 0
    per_rule: Dict[str, int] = {}
    for f in findings:
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        base = _SEV_PENALTY.get(f["severity"], 0)
        penalty += base if n == 0 else max(1, base // 3)   # diminishing repeats
    score = max(0, 100 - penalty)
    crit = any(f["severity"] == "critical" for f in findings)
    high = any(f["severity"] == "high" for f in findings)
    if score >= 97 and not high and not crit:
        g = "A+"
    elif score >= 90 and not crit:
        g = "A"
    elif score >= 80 and not crit:
        g = "B"
    elif score >= 65:
        g = "C"
    elif score >= 50:
        g = "D"
    else:
        g = "F"
    if crit and g in ("A+", "A", "B", "C"):
        g = "D" if score >= 50 else "F"
    return score, g


_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "F": C.RED + C.BOLD}


def summarize(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    s = {k: 0 for k in SEVERITIES}
    for f in findings:
        s[f["severity"]] = s.get(f["severity"], 0) + 1
    s["total"] = len(findings)
    return s


def filter_findings(findings: List[Dict[str, Any]], min_sev: str) -> List[Dict[str, Any]]:
    th = _SEV_RANK.get(min_sev, 1)
    return [f for f in findings if _SEV_RANK.get(f["severity"], 0) >= th]


def fail_on_hit(report: Dict[str, Any], level: str) -> bool:
    if not level or level == "none":
        return False
    th = _SEV_RANK.get(level, 99)
    return any(_SEV_RANK.get(f["severity"], 0) >= th for f in report["findings"])
