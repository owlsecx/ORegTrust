from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import textwrap
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Tuple

from .audit import filter_findings
from .identity import __author__, __license__, __version__, __website__
from .rules_catalog import RULES
from .severity import _SARIF_LEVEL

def report_to_txt(report: Dict[str, Any], min_sev: str = "info") -> str:
    buf = io.StringIO()
    buf.write(f"ORegTrust v{__version__} — Container Image Trust & Registry Config Report\n")
    buf.write(f"Generated: {report['generated']}  |  {__website__}\n")
    buf.write(f"Root: {report['root']}   Home: {report['home']}\n")
    buf.write("=" * 72 + "\n")
    buf.write(f"Grade: {report['grade']}   Score: {report['score']}/100\n")
    s = report["summary"]
    buf.write("  ".join(f"{k}={s.get(k, 0)}" for k in ("critical", "high", "medium", "low", "info")) + "\n\n")
    buf.write("Files audited:\n")
    for f in report["files"]:
        buf.write(f"  - [{f['kind']}] {f['path']}\n")
    buf.write("\nFindings:\n")
    for f in filter_findings(report["findings"], min_sev):
        loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
        buf.write(f"\n[{f['severity'].upper()}] {f['rule']}  {f['title']}\n")
        if loc:
            buf.write(f"    file     : {loc}\n")
        if f.get("evidence"):
            buf.write(f"    evidence : {f['evidence']}\n")
        buf.write(f"    cwe      : {f['cwe']}   mitre: {f['mitre']}\n")
        for i, ln in enumerate(textwrap.wrap(f["fix"], 64)):
            buf.write(("    fix      : " if i == 0 else "               ") + ln + "\n")
    buf.write("\n" + "=" * 72 + "\n")
    buf.write(f"ORegTrust by {__author__} — {__website__} — {__license__}\n")
    return buf.getvalue()


def _md_cell(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def report_to_md(report: Dict[str, Any], min_sev: str = "info") -> str:
    out = [f"# ORegTrust Report", "",
           f"*ORegTrust v{__version__} — {__website__} — generated {report['generated']}*", "",
           f"- **Root:** `{report['root']}`",
           f"- **Grade:** **{report['grade']}**  (score {report['score']}/100)",
           f"- **Files audited:** {len(report['files'])}",
           f"- **Findings:** {report['summary']['total']}", "",
           "| Severity | Count |", "|---|---|"]
    for k in ("critical", "high", "medium", "low", "info"):
        out.append(f"| {k} | {report['summary'].get(k, 0)} |")
    out += ["", "## Files", ""]
    for f in report["files"]:
        out.append(f"- `{f['path']}` ({f['kind']})")
    out += ["", "## Findings", "",
            "| Sev | Rule | Title | File | Evidence | CWE | ATT&CK |",
            "|---|---|---|---|---|---|---|"]
    for f in filter_findings(report["findings"], min_sev):
        loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
        out.append("| " + " | ".join(_md_cell(x) for x in (
            f["severity"].upper(), f["rule"], f["title"], loc, f["evidence"], f["cwe"], f["mitre"])) + " |")
    out += ["", "## Remediation", ""]
    seen = set()
    for f in report["findings"]:
        if f["rule"] in seen:
            continue
        seen.add(f["rule"])
        out.append(f"- **{f['rule']}** — {f['title']}: {f['fix']}")
    out.append("")
    return "\n".join(out)


def report_to_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)


def report_to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "rule", "category", "title", "file", "line", "evidence",
                "cwe", "mitre", "fix"])
    for f in report["findings"]:
        w.writerow([f["severity"], f["rule"], f["category"], f["title"], f["file"],
                    f.get("line", 0), f["evidence"], f["cwe"], f["mitre"], f["fix"]])
    return buf.getvalue()


def report_to_sarif(report: Dict[str, Any]) -> str:
    used = sorted({f["rule"] for f in report["findings"]})
    rules = []
    for rid in used:
        r = RULES.get(rid)
        if not r:
            continue
        rules.append({
            "id": rid,
            "name": re.sub(r"[^A-Za-z0-9]+", "", r.title.title())[:60] or rid,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.rationale},
            "help": {"text": r.fix, "markdown": f"**Remediation:** {r.fix}"},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(r.severity, "warning")},
            "properties": {
                "security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5",
                                      "low": "3.0", "info": "0.0"}.get(r.severity, "0.0"),
                "tags": ["security", r.category, r.cwe, "ATT&CK " + r.mitre],
            },
        })
    results = []
    for f in report["findings"]:
        res: Dict[str, Any] = {
            "ruleId": f["rule"],
            "level": _SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": f"{f['title']}" + (f" — {f['evidence']}" if f["evidence"] else "")},
            "properties": {"severity": f["severity"], "cwe": f["cwe"], "mitre": f["mitre"]},
        }
        if f["file"]:
            loc: Dict[str, Any] = {"physicalLocation": {
                "artifactLocation": {"uri": "file://" + f["file"] if f["file"].startswith("/") else f["file"]}}}
            if f.get("line"):
                loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
            res["locations"] = [loc]
        res["partialFingerprints"] = {"oregtrust/v1": hashlib.sha256(
            (f["rule"] + f["file"] + f["evidence"]).encode()).hexdigest()[:32]}
        results.append(res)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ORegTrust", "version": __version__,
                "informationUri": f"https://{__website__}",
                "organization": __website__, "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}],
        }],
    }
    return json.dumps(sarif, indent=2)


EXPORTERS: Dict[str, Tuple[Callable[[Dict[str, Any]], str], str]] = {
    "txt":   (report_to_txt, ".txt"),
    "md":    (report_to_md, ".md"),
    "json":  (report_to_json, ".json"),
    "csv":   (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
}
