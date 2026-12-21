from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import compute_score, run_audit, summarize
from .checks_auth import analyze_auth_file
from .checks_containerd import analyze_containerd_config, analyze_hosts_toml
from .checks_containers import analyze_containers_conf, analyze_storage_conf
from .checks_crio_docker import analyze_crio, analyze_daemon_json
from .checks_policy import analyze_policy_file
from .checks_registries import _check_lookaside_block, analyze_registries_file
from .colours import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .context import AuditContext
from .demo import _DEMO_EXPECTED, run_demo
from .identity import __author__, __edition__, __license__, __version__, __website__
from .render import render_report
from .rules_catalog import RULES
from .rules_view import explain_text, render_rules
from .save_export import offer_export, offer_save
from .severity import SEVERITIES, _SEV_RANK
from .templates import TEMPLATES, render_template
from .ui import ask, err, info, menu_choice, ok, print_header, spinner_run, stamp, table, warn, wrap_print
from .yaml_parse import parse_simple_yaml

_LAST: Dict[str, Any] = {"report": None}


def _audit_interactive(only: Optional[List[str]] = None, title: str = "Full Audit") -> None:
    print_header(title)
    root = ask("Filesystem root to audit", CONFIG.get("root", "/"))
    if not Path(root).is_dir():
        err(f"Not a directory: {root}")
        return
    rep = spinner_run(lambda: run_audit(root=root, only=only), "auditing")
    _LAST["report"] = rep
    render_report(rep, CONFIG.get("min_severity", "info"))
    offer_export(rep)


def module_full() -> None:
    _audit_interactive(None, "Full Trust & Registry Audit")


def module_policy() -> None:
    _audit_interactive(["policy", "sigstore"], "Signature Policy & Sigstore")


def module_registries() -> None:
    _audit_interactive(["registries"], "Registries / Short-Name Resolution")


def module_engine() -> None:
    _audit_interactive(["engine", "storage"], "Engine Defaults & Storage")


def module_runtimes() -> None:
    _audit_interactive(["containerd", "crio", "docker"], "containerd / CRI-O / Docker Engine")


def module_auth() -> None:
    _audit_interactive(["auth"], "Registry Credentials (masked)")


def module_single_file() -> None:
    print_header("Audit a Single File")
    raw = ask("Path to file").strip("'\"")
    if not raw:
        return
    p = Path(raw).expanduser()
    if not p.is_file():
        err(f"Not a file: {p}")
        return
    rep = audit_single_file(p)
    _LAST["report"] = rep
    render_report(rep, CONFIG.get("min_severity", "info"))
    offer_export(rep)


def detect_kind(p: Path) -> str:
    name = p.name.lower()
    text = ""
    try:
        text = p.read_text(encoding="utf-8", errors="replace")[:4096]
    except OSError:
        pass
    if name == "policy.json" or ('"default"' in text and '"type"' in text and "transports" in text):
        return "policy"
    if name == "hosts.toml":
        return "hosts"
    if name in ("auth.json", "config.json") and '"auths"' in text:
        return "auth"
    if name == "daemon.json" or "insecure-registries" in text:
        return "daemon"
    if name.endswith((".yaml", ".yml")):
        return "registries.d"
    if "[crio" in text:
        return "crio"
    if "io.containerd" in text or "[plugins" in text:
        return "containerd"
    if "[storage" in text:
        return "storage"
    if "[containers]" in text or "[engine]" in text:
        return "containers"
    if "registry" in text or "unqualified-search-registries" in text or name.startswith("registries"):
        return "registries"
    return "unknown"


def audit_single_file(p: Path) -> Dict[str, Any]:
    t0 = time.time()
    ctx = AuditContext(root="/", check_perms=CONFIG["check_perms"], scan_user=False)
    kind = detect_kind(p)
    if kind == "policy":
        analyze_policy_file(ctx, p)
    elif kind == "registries":
        state: Dict[str, Any] = {"search": None, "snm": None, "blocked": 0, "mirrors": 0,
                                 "search_file": None, "snm_file": None}
        analyze_registries_file(ctx, p, state)
        if state["search"] and any(str(s).lower() == "docker.io" for s in state["search"]):
            ctx.add("ORT-REG-005", p, f"unqualified-search-registries={state['search']}")
        if state["search"] and len(state["search"]) > 1:
            ctx.add("ORT-REG-006", p, f"{state['search']}")
        if (state["snm"] or "").lower() == "permissive":
            ctx.add("ORT-REG-007", p, 'short-name-mode="permissive"')
        elif (state["snm"] or "").lower() == "disabled":
            ctx.add("ORT-REG-008", p, 'short-name-mode="disabled"')
    elif kind == "registries.d":
        text = ctx.read(p) or ""
        data, problems = parse_simple_yaml(text)
        ctx.note_file(p, "registries.d")
        if problems:
            ctx.add("ORT-SIG-005", p, "; ".join(problems[:3]))
        if isinstance(data.get("default-docker"), dict):
            _check_lookaside_block(ctx, p, text, "default-docker", data["default-docker"])
        for scope, blk in (data.get("docker") or {}).items():
            if isinstance(blk, dict):
                _check_lookaside_block(ctx, p, text, scope, blk)
    elif kind == "containers":
        analyze_containers_conf(ctx, p)
    elif kind == "storage":
        analyze_storage_conf(ctx, p, rootful=True)
    elif kind == "containerd":
        analyze_containerd_config(ctx, p)
    elif kind == "hosts":
        analyze_hosts_toml(ctx, p)
    elif kind == "crio":
        analyze_crio(ctx, p)
    elif kind == "daemon":
        analyze_daemon_json(ctx, p)
    elif kind == "auth":
        analyze_auth_file(ctx, p)
    else:
        ctx.add("ORT-GEN-002", p, "unrecognised file type")
    ctx.findings.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"]))
    score, grade = compute_score(ctx.findings)
    return {"tool": "ORegTrust", "version": __version__, "author": __author__,
            "generated": stamp(), "generated_utc": stamp(utc=True) + " UTC",
            "root": str(p), "home": "", "files": ctx.files, "findings": ctx.findings,
            "score": score, "grade": grade, "summary": summarize(ctx.findings),
            "duration_s": round(time.time() - t0, 3), "kind": kind}


def module_rules() -> None:
    render_rules()
    print()
    rid = ask("Explain a rule ID (blank to skip)")
    if rid:
        txt = explain_text(rid)
        if txt:
            print()
            for ln in txt.splitlines():
                print("  " + ln)
        else:
            err(f"Unknown rule: {rid}")


def module_templates() -> None:
    print_header("Hardened Configuration Templates")
    names = list(TEMPLATES.keys())
    opts = {str(i): n for i, n in enumerate(names, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    name = opts[ch]
    txt = render_template(name) or ""
    print()
    print(color(txt, C.GREEN))
    offer_save(txt, name.replace("/", "_"))


def module_demo() -> None:
    print_header("Demo / Self-Test")
    rep, missing = spinner_run(lambda: run_demo(), "running demo")
    _LAST["report"] = rep
    render_report(rep, "info", verbose=False)
    print()
    if missing:
        err(f"Demo missed {len(missing)} expected detection(s): {', '.join(missing)}")
    else:
        ok(f"All {len(_DEMO_EXPECTED)} expected detections fired; secrets masked.")


def module_export_last() -> None:
    print_header("Export Last Report")
    rep = _LAST.get("report")
    if not rep:
        warn("No report yet — run an audit first.")
        return
    offer_export(rep)


def module_settings() -> None:
    print_header("Settings")
    info(f"Config file: {_CONFIG_FILE}")
    print()
    keys = list(_DEFAULT_CONFIG.keys())
    rows = [[str(i), k, json.dumps(CONFIG.get(k))] for i, k in enumerate(keys, 1)]
    table(["#", "Key", "Value"], rows, max_col=60)
    print()
    sel = ask("Number to edit (blank = back)")
    if not sel:
        return
    try:
        key = keys[int(sel) - 1]
    except (ValueError, IndexError):
        err("Invalid selection.")
        return
    cur = CONFIG.get(key)
    raw = ask(f"New value for {key}", json.dumps(cur) if not isinstance(cur, str) else cur)
    try:
        if isinstance(cur, bool):
            val: Any = raw.strip().lower() in ("1", "true", "yes", "y", "on")
        elif isinstance(cur, int):
            val = int(raw)
        elif isinstance(cur, float):
            val = float(raw)
        elif isinstance(cur, list):
            val = json.loads(raw) if raw.strip().startswith("[") else [x.strip() for x in raw.split(",") if x.strip()]
        else:
            val = raw
    except ValueError:
        err("Invalid value type.")
        return
    if key in ("min_severity",) and val not in SEVERITIES:
        err(f"Must be one of {SEVERITIES}")
        return
    if key == "fail_on" and val not in SEVERITIES + ["none"]:
        err("Must be a severity or 'none'")
        return
    CONFIG[key] = val
    if save_config(CONFIG):
        ok(f"{key} = {json.dumps(val)}  (saved)")


def module_about() -> None:
    print_header("About ORegTrust")
    print(f"  {color('Name', C.BOLD)}      ORegTrust — Container Image Trust & Registry Config Auditor")
    print(f"  {color('Version', C.BOLD)}   {__edition__}")
    print(f"  {color('Author', C.BOLD)}    {__author__}")
    print(f"  {color('Website', C.BOLD)}   {__website__}")
    print(f"  {color('License', C.BOLD)}   {__license__}")
    print(f"  {color('Rules', C.BOLD)}     {len(RULES)}")
    print()
    wrap_print("Offline, read-only auditor for the container image trust chain: "
               "containers-policy.json signature enforcement, registries.conf short-name "
               "and mirror trust, sigstore lookaside, containers.conf / storage.conf "
               "engine defaults, containerd hosts.toml, CRI-O and Docker daemon registry "
               "settings and registry credential files. Never modifies any file; "
               "credentials are always masked. Complements ODockerFile (Dockerfile "
               "linting) and OContainer (runtime scan).", indent=2, clr=C.WHITE)
