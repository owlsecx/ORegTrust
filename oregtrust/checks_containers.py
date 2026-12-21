from __future__ import annotations

import re
import stat
import tomllib
from pathlib import Path
from typing import Any, List, Optional

from .context import AuditContext, line_of
from .data_const import _DANGEROUS_CAPS, _SECRET_KEYS_RE, _SENSITIVE_MOUNTS
from .helpers import mask_secret

def _norm_caps(caps: Any) -> List[str]:
    out = []
    for c in caps if isinstance(caps, list) else []:
        s = str(c).upper()
        out.append(s[4:] if s.startswith("CAP_") else s)
    return out


def _check_caps(ctx: AuditContext, path: Path, text: str, caps: Any,
                sysadmin_rule: str, netadmin_rule: str, other_rule: Optional[str]) -> None:
    norm = _norm_caps(caps)
    if "SYS_ADMIN" in norm or "ALL" in norm:
        ctx.add(sysadmin_rule, path, "default_capabilities: SYS_ADMIN", line=line_of(text, "SYS_ADMIN"))
    if "NET_ADMIN" in norm:
        ctx.add(netadmin_rule, path, "default_capabilities: NET_ADMIN", line=line_of(text, "NET_ADMIN"))
    if other_rule:
        bad = sorted(set(norm) & _DANGEROUS_CAPS)
        if bad:
            ctx.add(other_rule, path, "default_capabilities: " + ", ".join(bad),
                    line=line_of(text, bad[0]))


def analyze_containers_conf(ctx: AuditContext, path: Path) -> None:
    text = ctx.read(path)
    if text is None:
        return
    ctx.note_file(path, "containers.conf")
    ctx.perm_check(path, "ORT-ENG-023")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        ctx.add("ORT-REG-002", path, f"containers.conf: {e}", severity="medium")
        return
    cont = data.get("containers") or {}
    eng = data.get("engine") or {}

    def ln(k: str) -> int:
        return line_of(text, k)

    seccomp = str(cont.get("seccomp_profile", ""))
    if seccomp.lower() == "unconfined":
        ctx.add("ORT-ENG-001", path, 'seccomp_profile="unconfined"', line=ln("seccomp_profile"))
    elif seccomp and seccomp.startswith("/") and not ctx.p(seccomp).exists():
        ctx.add("ORT-ENG-021", path, f"seccomp_profile={seccomp}", line=ln("seccomp_profile"))
    if str(cont.get("apparmor_profile", "")).lower() == "unconfined":
        ctx.add("ORT-ENG-002", path, 'apparmor_profile="unconfined"', line=ln("apparmor_profile"))
    if "default_capabilities" in cont:
        _check_caps(ctx, path, text, cont.get("default_capabilities"),
                    "ORT-ENG-003", "ORT-ENG-004", "ORT-ENG-005")
    ns_rules = {"userns": "ORT-ENG-006", "netns": "ORT-ENG-007", "pidns": "ORT-ENG-008",
                "ipcns": "ORT-ENG-009", "cgroupns": "ORT-ENG-014", "utsns": "ORT-ENG-015"}
    for key, rid in ns_rules.items():
        if str(cont.get(key, "")).lower() == "host":
            ctx.add(rid, path, f'{key}="host"', line=ln(key))
    if "pids_limit" in cont:
        try:
            if int(cont.get("pids_limit")) <= 0:
                ctx.add("ORT-ENG-010", path, f"pids_limit={cont.get('pids_limit')}", line=ln("pids_limit"))
        except (TypeError, ValueError):
            pass
    if cont.get("no_new_privileges") is False:
        ctx.add("ORT-ENG-011", path, "no_new_privileges=false", line=ln("no_new_privileges"))
    pp = str(eng.get("pull_policy", cont.get("pull_policy", ""))).lower()
    if pp == "always":
        ctx.add("ORT-ENG-012", path, 'pull_policy="always"', line=ln("pull_policy"))
    if cont.get("label") is False:
        ctx.add("ORT-ENG-013", path, "label=false", line=ln("label"))
    if cont.get("keyring") is False:
        ctx.add("ORT-ENG-024", path, "keyring=false", line=ln("keyring"))
    for e in cont.get("env") or []:
        s = str(e)
        if "=" in s:
            k, v = s.split("=", 1)
            if _SECRET_KEYS_RE.search(k) and v:
                ctx.add("ORT-ENG-016", path, f"env {k}={mask_secret(v)}", line=ln(k))
    for v in cont.get("volumes") or []:
        src = str(v).split(":", 1)[0].rstrip("/") or "/"
        if src in _SENSITIVE_MOUNTS:
            ctx.add("ORT-ENG-017", path, f"volumes {v}", line=ln(str(v)))
    if cont.get("devices"):
        ctx.add("ORT-ENG-018", path, f"devices={cont.get('devices')}", line=ln("devices"))
    try:
        if "log_size_max" in cont and int(cont.get("log_size_max")) < 0:
            ctx.add("ORT-ENG-020", path, f"log_size_max={cont.get('log_size_max')}",
                    line=ln("log_size_max"))
    except (TypeError, ValueError):
        pass
    for s in cont.get("default_sysctls") or []:
        if re.search(r"ip_unprivileged_port_start\s*=\s*0\b", str(s)):
            ctx.add("ORT-ENG-022", path, str(s), line=ln("ip_unprivileged_port_start"))
    idt = eng.get("image_default_transport")
    if idt and str(idt) != "docker://":
        ctx.add("ORT-ENG-025", path, f"image_default_transport={idt}", line=ln("image_default_transport"))
    dests = eng.get("service_destinations") or {}
    if isinstance(dests, dict):
        for name, d in dests.items():
            uri = str((d or {}).get("uri", "")) if isinstance(d, dict) else ""
            if uri.lower().startswith("tcp://"):
                ctx.add("ORT-ENG-019", path, f"{name}: {uri}", line=ln(uri))
    rem = str(eng.get("remote_uri", ""))
    if rem.lower().startswith("tcp://"):
        ctx.add("ORT-ENG-019", path, f"remote_uri={rem}", line=ln("remote_uri"))


def audit_containers_conf(ctx: AuditContext) -> None:
    files = []
    for p in ("/usr/share/containers/containers.conf", "/etc/containers/containers.conf"):
        if ctx.p(p).is_file():
            files.append(ctx.p(p))
    files += ctx.glob("/etc/containers/containers.conf.d/*.conf")
    if ctx.scan_user:
        u = Path(ctx.home) / ".config/containers/containers.conf"
        if ctx.root != Path("/"):
            u = ctx.p(str(u))
        if u.is_file():
            files.append(u)
    for f in files:
        analyze_containers_conf(ctx, f)


# ═══════════════════════════════════════════════════════════════
# STORAGE.CONF ANALYZER
# ═══════════════════════════════════════════════════════════════

def analyze_storage_conf(ctx: AuditContext, path: Path, rootful: bool) -> None:
    text = ctx.read(path)
    if text is None:
        return
    ctx.note_file(path, "storage.conf")
    ctx.perm_check(path, "ORT-STO-007")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        ctx.add("ORT-REG-002", path, f"storage.conf: {e}", severity="medium")
        return
    st = data.get("storage") or {}
    driver = str(st.get("driver", "")).lower()
    if driver == "vfs":
        ctx.add("ORT-STO-001", path, 'driver="vfs"', line=line_of(text, "vfs"))
    opts = st.get("options") or {}
    ov = opts.get("overlay") or {}
    mountopt = str(ov.get("mountopt", opts.get("mountopt", "")))
    if driver in ("overlay", "overlay2") and rootful:
        flags = [x.strip() for x in mountopt.split(",") if x.strip()]
        if "nodev" not in flags:
            ctx.add("ORT-STO-002", path, f'mountopt="{mountopt}"', line=line_of(text, "mountopt") or line_of(text, "driver"))
        if "nosuid" not in flags:
            ctx.add("ORT-STO-008", path, f'mountopt="{mountopt}"', line=line_of(text, "mountopt") or line_of(text, "driver"))
    if opts.get("additionalimagestores"):
        ctx.add("ORT-STO-004", path, f"additionalimagestores={opts.get('additionalimagestores')}",
                line=line_of(text, "additionalimagestores"))
    if ov.get("ignore_chown_errors") in (True, "true") or opts.get("ignore_chown_errors") in (True, "true"):
        ctx.add("ORT-STO-005", path, "ignore_chown_errors=true", line=line_of(text, "ignore_chown_errors"))
    pull = opts.get("pull_options") or {}
    if isinstance(pull, dict) and str(pull.get("enable_partial_images", "")).lower() == "true":
        ctx.add("ORT-STO-006", path, "enable_partial_images=true", line=line_of(text, "enable_partial_images"))
    if rootful and ctx.check_perms:
        for key in ("graphroot", "runroot"):
            d = st.get(key)
            if d:
                dp = ctx.p(str(d))
                try:
                    if dp.is_dir() and stat.S_IMODE(dp.stat().st_mode) & (stat.S_IWGRP | stat.S_IWOTH):
                        ctx.add("ORT-STO-003", path, f"{key}={d} mode {oct(stat.S_IMODE(dp.stat().st_mode))}")
                except OSError:
                    pass


def audit_storage(ctx: AuditContext) -> None:
    for p in ("/usr/share/containers/storage.conf", "/etc/containers/storage.conf"):
        if ctx.p(p).is_file():
            analyze_storage_conf(ctx, ctx.p(p), rootful=True)
    if ctx.scan_user:
        u = Path(ctx.home) / ".config/containers/storage.conf"
        if ctx.root != Path("/"):
            u = ctx.p(str(u))
        if u.is_file():
            analyze_storage_conf(ctx, u, rootful=False)
