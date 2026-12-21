from __future__ import annotations

import stat
import tomllib
from pathlib import Path
from typing import Any, Dict, List

from .context import AuditContext, line_of
from .data_const import _KNOWN_CRED_HELPERS, _OFFICIAL_ALIAS_HOSTS
from .helpers import host_of, is_http, is_ip_host
from .yaml_parse import parse_simple_yaml

def _analyze_registry_table(ctx: AuditContext, path: Path, text: str,
                            reg: Dict[str, Any], state: Dict[str, Any]) -> None:
    prefix = str(reg.get("prefix") or reg.get("location") or "")
    location = str(reg.get("location") or prefix)
    if reg.get("blocked") is True:
        state["blocked"] += 1
    if reg.get("insecure") is True:
        ctx.add("ORT-REG-003", path, f"{location} insecure=true", line=line_of(text, location))
    for loc in (prefix, location):
        if is_http(loc):
            ctx.add("ORT-REG-011", path, loc, line=line_of(text, loc))
        if loc and is_ip_host(loc):
            ctx.add("ORT-REG-017", path, loc, line=line_of(text, loc))
    if reg.get("prefix") and reg.get("location"):
        ph = host_of(str(reg["prefix"]).lstrip("*."))
        lh = host_of(str(reg["location"]))
        if ph and lh and ph != lh:
            ctx.add("ORT-REG-012", path, f"{reg['prefix']} → {reg['location']}",
                    line=line_of(text, str(reg["location"])))
    mirrors = reg.get("mirror") or []
    if isinstance(mirrors, list) and mirrors:
        state["mirrors"] += len(mirrors)
        digest_only = reg.get("mirror-by-digest-only") is True
        for m in mirrors:
            if not isinstance(m, dict):
                continue
            mloc = str(m.get("location", ""))
            if m.get("insecure") is True:
                ctx.add("ORT-REG-004", path, f"{location} mirror {mloc}", line=line_of(text, mloc))
            if is_http(mloc):
                ctx.add("ORT-REG-011", path, f"mirror {mloc}", line=line_of(text, mloc))
            if mloc and is_ip_host(mloc):
                ctx.add("ORT-REG-017", path, f"mirror {mloc}", line=line_of(text, mloc))
            if m.get("pull-from-mirror") in ("digest-only",):
                digest_only = True
        if not digest_only:
            ctx.add("ORT-REG-014", path, f"{location} ({len(mirrors)} mirror(s))",
                    line=line_of(text, "mirror"))


def analyze_registries_file(ctx: AuditContext, path: Path, state: Dict[str, Any]) -> None:
    text = ctx.read(path)
    if text is None:
        return
    ctx.note_file(path, "registries.conf")
    ctx.perm_check(path, "ORT-REG-016")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        ctx.add("ORT-REG-002", path, str(e))
        return
    regs_v1 = data.get("registries")
    if isinstance(regs_v1, dict):
        ctx.add("ORT-REG-013", path, "[registries.*] tables", line=line_of(text, "[registries."))
        ins = (regs_v1.get("insecure") or {}).get("registries") or []
        for r in ins:
            ctx.add("ORT-REG-003", path, f"{r} (v1 insecure)", line=line_of(text, str(r)))
        srch = (regs_v1.get("search") or {}).get("registries") or []
        if srch:
            state["search"] = list(srch)
            state["search_file"] = path
        blk = (regs_v1.get("block") or {}).get("registries") or []
        state["blocked"] += len(blk)
    if "unqualified-search-registries" in data:
        state["search"] = list(data.get("unqualified-search-registries") or [])
        state["search_file"] = path
    if "short-name-mode" in data:
        state["snm"] = str(data.get("short-name-mode"))
        state["snm_file"] = path
    helpers = data.get("credential-helpers") or []
    for h in helpers if isinstance(helpers, list) else []:
        if str(h) not in _KNOWN_CRED_HELPERS:
            ctx.add("ORT-REG-018", path, f"credential-helper {h}", line=line_of(text, str(h)))
    reg_list = data.get("registry") or []
    if isinstance(reg_list, list):
        for reg in reg_list:
            if isinstance(reg, dict):
                _analyze_registry_table(ctx, path, text, reg, state)
    aliases = data.get("aliases") or {}
    if isinstance(aliases, dict):
        for short, target in aliases.items():
            th = host_of(str(target))
            if th and th not in _OFFICIAL_ALIAS_HOSTS:
                ctx.add("ORT-REG-015", path, f"{short} = {target}", line=line_of(text, str(target)))
            if is_http(str(target)):
                ctx.add("ORT-REG-011", path, f"alias {short} = {target}")


def audit_registries(ctx: AuditContext) -> None:
    state: Dict[str, Any] = {"search": None, "snm": None, "blocked": 0,
                             "mirrors": 0, "search_file": None, "snm_file": None}
    main = ctx.p("/etc/containers/registries.conf")
    files: List[Path] = []
    if main.is_file():
        files.append(main)
    else:
        ctx.add("ORT-REG-001", main, "missing")
    files += ctx.glob("/etc/containers/registries.conf.d/*.conf")
    if ctx.scan_user:
        u = Path(ctx.home) / ".config/containers/registries.conf"
        if ctx.root != Path("/"):
            u = ctx.p(str(u))
        if u.is_file():
            files.append(u)
        ud = Path(ctx.home) / ".config/containers/registries.conf.d"
        if ctx.root != Path("/"):
            ud = ctx.p(str(ud))
        files += sorted(ud.glob("*.conf")) if ud.is_dir() else []
    for f in files:
        analyze_registries_file(ctx, f, state)
    if not files:
        return
    search = state["search"]
    sf = state["search_file"] or main
    if search:
        if any(str(s).lower() in ("docker.io", "registry-1.docker.io", "index.docker.io")
               for s in search):
            ctx.add("ORT-REG-005", sf, f"unqualified-search-registries={search}")
        if len(search) > 1:
            ctx.add("ORT-REG-006", sf, f"{len(search)} search registries: {search}")
        for s in search:
            if is_http(str(s)):
                ctx.add("ORT-REG-011", sf, f"search {s}")
    snm = (state["snm"] or "").lower()
    if snm == "permissive":
        ctx.add("ORT-REG-007", state["snm_file"], 'short-name-mode="permissive"')
    elif snm == "disabled":
        ctx.add("ORT-REG-008", state["snm_file"], 'short-name-mode="disabled"')
    elif not snm:
        ctx.add("ORT-REG-009", main if main.is_file() else files[0], "short-name-mode unset")
    if state["blocked"] == 0:
        ctx.add("ORT-REG-010", main if main.is_file() else files[0], "no blocked=true entries")


# ═══════════════════════════════════════════════════════════════
# REGISTRIES.D (LOOKASIDE) ANALYZER
# ═══════════════════════════════════════════════════════════════

def _check_lookaside_block(ctx: AuditContext, path: Path, text: str,
                           scope: str, blk: Dict[str, Any]) -> None:
    for key in ("lookaside", "sigstore"):
        url = blk.get(key)
        if url:
            ctx.facts["lookaside_scopes"][scope] = str(url)
            if is_http(str(url)):
                ctx.add("ORT-SIG-001", path, f"{scope}: {key}: {url}", line=line_of(text, str(url)))
    for key in ("lookaside-staging", "sigstore-staging"):
        url = blk.get(key)
        if not url:
            continue
        u = str(url)
        if is_http(u):
            ctx.add("ORT-SIG-002", path, f"{scope}: {key}: {u}", line=line_of(text, u))
        elif u.startswith("file://"):
            lp = ctx.p(u[len("file://"):])
            try:
                if lp.exists() and stat.S_IMODE(lp.stat().st_mode) & stat.S_IWOTH:
                    ctx.add("ORT-SIG-002", path, f"{scope}: {u} world-writable")
            except OSError:
                pass
    if blk.get("use-sigstore-attachments") is True:
        ctx.facts["sigstore_attach_scopes"].append(scope)


def audit_registries_d(ctx: AuditContext) -> None:
    files = ctx.glob("/etc/containers/registries.d/*.yaml") + \
        ctx.glob("/etc/containers/registries.d/*.yml")
    for f in files:
        text = ctx.read(f)
        if text is None:
            continue
        ctx.note_file(f, "registries.d")
        ctx.perm_check(f, "ORT-SIG-006")
        data, problems = parse_simple_yaml(text)
        if problems:
            ctx.add("ORT-SIG-005", f, "; ".join(problems[:3]))
        dd = data.get("default-docker")
        if isinstance(dd, dict):
            _check_lookaside_block(ctx, f, text, "default-docker", dd)
        docker = data.get("docker")
        if isinstance(docker, dict):
            for scope, blk in docker.items():
                if isinstance(blk, dict):
                    _check_lookaside_block(ctx, f, text, scope, blk)


def _scope_covered(scope: str, configured: List[str]) -> bool:
    for c in configured:
        if c == "default-docker" or scope == c or scope.startswith(c + "/"):
            return True
    return False


def cross_check_signatures(ctx: AuditContext) -> None:
    pol = ctx.p("/etc/containers/policy.json")
    attach = ctx.facts["sigstore_attach_scopes"]
    for scope in ctx.facts["policy_sigstore_scopes"]:
        if scope and not _scope_covered(scope, attach):
            ctx.add("ORT-SIG-003", pol, f"sigstoreSigned scope {scope}")
    looks = list(ctx.facts["lookaside_scopes"].keys())
    for scope in ctx.facts["policy_signedby_scopes"]:
        if scope and not _scope_covered(scope, looks) and not scope.startswith("registry.redhat.io") \
                and not scope.startswith("registry.access.redhat.com"):
            ctx.add("ORT-SIG-004", pol, f"signedBy scope {scope}")
