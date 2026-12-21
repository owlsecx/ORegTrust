from __future__ import annotations

import os
import re
from pathlib import Path

from .context import AuditContext, load_json
from .helpers import is_http, mask_basic_auth, mask_secret

def analyze_auth_file(ctx: AuditContext, path: Path) -> None:
    data = load_json(ctx, path, "ORT-AUT-006")
    if data is None:
        return
    ctx.note_file(path, "auth file")
    if not isinstance(data, dict):
        ctx.add("ORT-AUT-006", path, "top level is not an object")
        return
    auths = data.get("auths") or {}
    if not isinstance(auths, dict):
        auths = {}
    stored = 0
    for reg, ent in auths.items():
        if not isinstance(ent, dict):
            continue
        b64 = ent.get("auth")
        if b64:
            stored += 1
            user, masked, weak = mask_basic_auth(str(b64))
            ctx.add("ORT-AUT-001", path, f"{reg}: user={user} password={masked}")
            if weak:
                ctx.add("ORT-AUT-007", path, f"{reg}: user={user} (weak password pattern)")
        if ent.get("password"):
            stored += 1
            ctx.add("ORT-AUT-001", path, f"{reg}: user={ent.get('username', '?')} password={mask_secret(str(ent.get('password')), 0)}")
        for tk in ("identitytoken", "registrytoken"):
            if ent.get(tk):
                stored += 1
                ctx.add("ORT-AUT-004", path, f"{reg}: {tk}={mask_secret(str(ent.get(tk)))}")
        if is_http(reg) and (b64 or ent.get("password") or ent.get("identitytoken")):
            ctx.add("ORT-AUT-005", path, f"{reg}")
        if (b64 or ent.get("identitytoken")) and \
                re.sub(r"^https?://", "", reg).rstrip("/") in ("docker.io", "index.docker.io/v1",
                                                               "registry-1.docker.io", "quay.io"):
            ctx.add("ORT-AUT-008", path, f"{reg}: registry-wide credential")
    if not data.get("credsStore") and not data.get("credHelpers"):
        if stored or auths:
            ctx.add("ORT-AUT-002", path, "no credsStore / credHelpers")
    if stored and ctx.check_perms:
        ctx.perm_check(path, "ORT-AUT-003", "ORT-AUT-003")


def audit_auth(ctx: AuditContext) -> None:
    cands = ["/etc/containers/auth.json", "/root/.docker/config.json",
             "/root/.config/containers/auth.json", "/var/lib/kubelet/config.json",
             "/etc/crio/auth.json"]
    cands += [str(p.relative_to(ctx.root)) if ctx.root != Path("/") else str(p)
              for p in ctx.glob("/run/containers/*/auth.json")]
    cands += [str(p.relative_to(ctx.root)) if ctx.root != Path("/") else str(p)
              for p in ctx.glob("/run/user/*/containers/auth.json")]
    if ctx.scan_user:
        cands += [str(Path(ctx.home) / ".docker/config.json"),
                  str(Path(ctx.home) / ".config/containers/auth.json")]
        cands += [str(p.relative_to(ctx.root)) if ctx.root != Path("/") else str(p)
                  for p in ctx.glob("/home/*/.docker/config.json")]
    env_auth = os.environ.get("REGISTRY_AUTH_FILE")
    if env_auth and ctx.root == Path("/"):
        cands.append(env_auth)
    seen = set()
    for c in cands:
        p = ctx.p(c)
        try:
            rp = str(p.resolve()) if p.exists() else str(p)
            if rp in seen:
                continue
            seen.add(rp)
            if p.is_file():
                analyze_auth_file(ctx, p)
        except OSError:
            continue        # unreadable location (e.g. /root as non-root)
