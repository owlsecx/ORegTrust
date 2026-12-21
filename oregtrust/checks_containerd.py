from __future__ import annotations

import stat
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .context import AuditContext, line_of
from .helpers import has_digest, host_of, is_http, mask_basic_auth, mask_secret

def _walk_dicts(d: Any, path: Tuple[str, ...] = ()) -> List[Tuple[Tuple[str, ...], Dict[str, Any]]]:
    out: List[Tuple[Tuple[str, ...], Dict[str, Any]]] = []
    if isinstance(d, dict):
        out.append((path, d))
        for k, v in d.items():
            out.extend(_walk_dicts(v, path + (str(k),)))
    return out


def analyze_containerd_config(ctx: AuditContext, path: Path) -> None:
    text = ctx.read(path)
    if text is None:
        return
    ctx.note_file(path, "containerd config.toml")
    ctx.perm_check(path, "ORT-GEN-001")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        ctx.add("ORT-CTD-001", path, str(e))
        return
    has_auth = False
    used_mirrors = False
    config_path = False
    grpc = data.get("grpc") or {}
    if grpc.get("tcp_address") and not (grpc.get("tcp_tls_cert") and grpc.get("tcp_tls_ca")):
        ctx.add("ORT-CTD-011", path, f"tcp_address={grpc.get('tcp_address')}", line=line_of(text, "tcp_address"))
    for kp, d in _walk_dicts(data):
        last = kp[-1] if kp else ""
        if last == "registry":
            if d.get("config_path"):
                config_path = True
            mirrors = d.get("mirrors") or {}
            for host, m in (mirrors.items() if isinstance(mirrors, dict) else []):
                used_mirrors = True
                eps = (m or {}).get("endpoint") or [] if isinstance(m, dict) else []
                for ep in eps:
                    if is_http(str(ep)):
                        ctx.add("ORT-CTD-002", path, f"{host} → {ep}", line=line_of(text, str(ep)))
                    if host == "docker.io" and "docker.io" not in host_of(str(ep)) \
                            and "docker.com" not in host_of(str(ep)):
                        ctx.add("ORT-CTD-009", path, f"docker.io → {ep}", line=line_of(text, str(ep)))
            configs = d.get("configs") or {}
            for host, c in (configs.items() if isinstance(configs, dict) else []):
                if not isinstance(c, dict):
                    continue
                tls = c.get("tls") or {}
                if tls.get("insecure_skip_verify") is True:
                    ctx.add("ORT-CTD-003", path, f"{host} insecure_skip_verify=true",
                            line=line_of(text, "insecure_skip_verify"))
                auth = c.get("auth") or {}
                if any(auth.get(k) for k in ("password", "auth", "identitytoken")):
                    has_auth = True
                    user = auth.get("username", "")
                    if auth.get("auth"):
                        user, masked, _w = mask_basic_auth(str(auth.get("auth")))
                    else:
                        masked = mask_secret(str(auth.get("password") or auth.get("identitytoken")))
                    ctx.add("ORT-CTD-004", path, f"{host} user={user} secret={masked}",
                            line=line_of(text, "[" + ".".join(kp) + ".configs"))
        if d.get("disable_apparmor") is True:
            ctx.add("ORT-CTD-010", path, "disable_apparmor=true", line=line_of(text, "disable_apparmor"))
        si = d.get("sandbox_image")
        pinned = d.get("pinned_images")
        if not si and isinstance(pinned, dict):
            si = pinned.get("sandbox")
        if si and isinstance(si, str) and not has_digest(si):
            ctx.add("ORT-CTD-013", path, f"sandbox_image={si}", line=line_of(text, si))
    if used_mirrors and not config_path:
        ctx.add("ORT-CTD-007", path, "registry.mirrors without config_path", line=line_of(text, "mirrors"))
    if has_auth and ctx.check_perms:
        try:
            if stat.S_IMODE(path.stat().st_mode) & (stat.S_IRGRP | stat.S_IROTH):
                ctx.add("ORT-CTD-012", path, f"mode {oct(stat.S_IMODE(path.stat().st_mode))}")
        except OSError:
            pass


def analyze_hosts_toml(ctx: AuditContext, path: Path) -> None:
    text = ctx.read(path)
    if text is None:
        return
    ctx.note_file(path, "containerd hosts.toml")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        ctx.add("ORT-CTD-001", path, str(e))
        return
    server = str(data.get("server", ""))
    if is_http(server):
        ctx.add("ORT-CTD-006", path, f"server={server}", line=line_of(text, server))
    if data.get("skip_verify") is True:
        ctx.add("ORT-CTD-005", path, "skip_verify=true (top level)", line=line_of(text, "skip_verify"))
    hosts = data.get("host") or {}
    for hurl, h in (hosts.items() if isinstance(hosts, dict) else []):
        if is_http(hurl):
            ctx.add("ORT-CTD-006", path, f"host {hurl}", line=line_of(text, hurl))
        if not isinstance(h, dict):
            continue
        if h.get("skip_verify") is True:
            ctx.add("ORT-CTD-005", path, f"{hurl} skip_verify=true", line=line_of(text, hurl))
        caps = [str(c) for c in h.get("capabilities") or []]
        if "push" in caps and host_of(hurl) != host_of(server or path.parent.name):
            ctx.add("ORT-CTD-008", path, f"{hurl} capabilities={caps}", line=line_of(text, "push"))
        if path.parent.name == "docker.io" and "docker" not in host_of(hurl):
            ctx.add("ORT-CTD-009", path, f"docker.io → {hurl}", line=line_of(text, hurl))


def audit_containerd(ctx: AuditContext) -> None:
    cfg = ctx.p("/etc/containerd/config.toml")
    if cfg.is_file():
        analyze_containerd_config(ctx, cfg)
    for f in ctx.glob("/etc/containerd/conf.d/*.toml"):
        analyze_containerd_config(ctx, f)
    for f in ctx.glob("/etc/containerd/certs.d/*/hosts.toml"):
        analyze_hosts_toml(ctx, f)
