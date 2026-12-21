from __future__ import annotations

import stat
import tomllib
from pathlib import Path

from .checks_containers import _check_caps
from .context import AuditContext, line_of, load_json
from .helpers import has_digest, is_http

def analyze_crio(ctx: AuditContext, path: Path) -> None:
    text = ctx.read(path)
    if text is None:
        return
    ctx.note_file(path, "crio.conf")
    ctx.perm_check(path, "ORT-CRI-011")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        ctx.add("ORT-REG-002", path, f"crio.conf: {e}", severity="medium")
        return
    crio = data.get("crio") or {}
    img = crio.get("image") or {}
    rt = crio.get("runtime") or {}
    ins = img.get("insecure_registries") or []
    if ins:
        ctx.add("ORT-CRI-001", path, f"insecure_registries={ins}", line=line_of(text, "insecure_registries"))
    sp = img.get("signature_policy")
    if sp and not ctx.p(str(sp)).exists():
        ctx.add("ORT-CRI-002", path, f"signature_policy={sp}", line=line_of(text, "signature_policy"))
    gaf = img.get("global_auth_file")
    if gaf and ctx.check_perms:
        gp = ctx.p(str(gaf))
        try:
            if gp.is_file() and stat.S_IMODE(gp.stat().st_mode) & (stat.S_IRGRP | stat.S_IROTH):
                ctx.add("ORT-CRI-003", path, f"{gaf} mode {oct(stat.S_IMODE(gp.stat().st_mode))}")
        except OSError:
            pass
    pi = img.get("pause_image")
    if pi and not has_digest(str(pi)):
        ctx.add("ORT-CRI-008", path, f"pause_image={pi}", line=line_of(text, "pause_image"))
    if str(img.get("image_volumes", "")).lower() == "bind":
        ctx.add("ORT-CRI-009", path, 'image_volumes="bind"', line=line_of(text, "image_volumes"))
    dt = img.get("default_transport")
    if dt and str(dt) != "docker://":
        ctx.add("ORT-CRI-012", path, f"default_transport={dt}", line=line_of(text, "default_transport"))
    if str(rt.get("seccomp_profile", "")).lower() == "unconfined":
        ctx.add("ORT-CRI-004", path, 'seccomp_profile="unconfined"', line=line_of(text, "seccomp_profile"))
    if str(rt.get("apparmor_profile", "")).lower() == "unconfined":
        ctx.add("ORT-CRI-005", path, 'apparmor_profile="unconfined"', line=line_of(text, "apparmor_profile"))
    if "default_capabilities" in rt:
        _check_caps(ctx, path, text, rt.get("default_capabilities"),
                    "ORT-CRI-006", "ORT-CRI-006", None)
    try:
        if "pids_limit" in rt and int(rt.get("pids_limit")) <= 0:
            ctx.add("ORT-CRI-007", path, f"pids_limit={rt.get('pids_limit')}", line=line_of(text, "pids_limit"))
    except (TypeError, ValueError):
        pass
    if rt.get("selinux") is False:
        ctx.add("ORT-CRI-010", path, "selinux=false", line=line_of(text, "selinux"))


def audit_crio(ctx: AuditContext) -> None:
    files = []
    if ctx.p("/etc/crio/crio.conf").is_file():
        files.append(ctx.p("/etc/crio/crio.conf"))
    files += ctx.glob("/etc/crio/crio.conf.d/*.conf")
    for f in files:
        analyze_crio(ctx, f)


# ═══════════════════════════════════════════════════════════════
# DOCKER DAEMON.JSON ANALYZER
# ═══════════════════════════════════════════════════════════════

def analyze_daemon_json(ctx: AuditContext, path: Path) -> None:
    data = load_json(ctx, path, "ORT-DKR-008")
    if data is None:
        return
    ctx.note_file(path, "daemon.json")
    ctx.perm_check(path, "ORT-DKR-009")
    if not isinstance(data, dict):
        ctx.add("ORT-DKR-008", path, "top level is not an object")
        return
    ins = data.get("insecure-registries") or []
    if ins:
        ctx.add("ORT-DKR-001", path, f"insecure-registries={ins}")
    for m in data.get("registry-mirrors") or []:
        if is_http(str(m)):
            ctx.add("ORT-DKR-002", path, f"registry-mirrors {m}")
    tlsverify = data.get("tlsverify") is True
    for h in data.get("hosts") or []:
        if str(h).lower().startswith("tcp://") and not tlsverify:
            ctx.add("ORT-DKR-003", path, f"hosts {h} (tlsverify not set)")
    if not data.get("userns-remap"):
        ctx.add("ORT-DKR-004", path, "userns-remap unset")
    if data.get("no-new-privileges") is not True:
        ctx.add("ORT-DKR-005", path, "no-new-privileges not true")
    if str(data.get("seccomp-profile", "")).lower() == "unconfined":
        ctx.add("ORT-DKR-006", path, 'seccomp-profile="unconfined"')
    if data.get("allow-nondistributable-artifacts"):
        ctx.add("ORT-DKR-007", path, f"allow-nondistributable-artifacts={data.get('allow-nondistributable-artifacts')}")


def audit_docker(ctx: AuditContext) -> None:
    p = ctx.p("/etc/docker/daemon.json")
    if p.is_file():
        analyze_daemon_json(ctx, p)
