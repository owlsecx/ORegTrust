from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .context import AuditContext, line_of

_POLICY_TYPES = {"reject", "insecureAcceptAnything", "signedBy", "sigstoreSigned"}


def _scope_is_production(ctx: AuditContext, scope: str) -> bool:
    s = scope.lower()
    for p in ctx.prod:
        if s == p or s.startswith(p + "/") or s.startswith(p + ":"):
            return True
    return False


def _check_requirement(ctx: AuditContext, path: Path, text: str, transport: str,
                       scope: str, req: Dict[str, Any]) -> None:
    rtype = str(req.get("type", ""))
    label = f"{transport}:{scope or '<transport default>'}"
    if rtype not in _POLICY_TYPES:
        ctx.add("ORT-POL-017", path, f"{label} type={rtype!r}", line=line_of(text, rtype))
        return
    if rtype in ("signedBy", "sigstoreSigned"):
        ctx.facts["policy_has_signed"] = True
        key = "policy_signedby_scopes" if rtype == "signedBy" else "policy_sigstore_scopes"
        ctx.facts[key].append(scope)
        ident = req.get("signedIdentity") or {}
        if isinstance(ident, dict) and ident.get("type") in ("matchRepository", "remapIdentity"):
            ctx.add("ORT-POL-010", path, f"{label} signedIdentity={ident.get('type')}",
                    line=line_of(text, str(ident.get("type"))))
    if rtype == "signedBy":
        kt = req.get("keyType", "")
        if kt and kt != "GPGKeys":
            ctx.add("ORT-POL-007", path, f"{label} keyType={kt}", line=line_of(text, str(kt)))
        for kp in [req.get("keyPath")] + list(req.get("keyPaths") or []):
            if kp and not ctx.p(str(kp)).exists():
                ctx.add("ORT-POL-006", path, f"{label} keyPath={kp}", line=line_of(text, str(kp)))
    if rtype == "sigstoreSigned":
        has_key = any(req.get(k) for k in ("keyPath", "keyData", "keyPaths", "keyDatas",
                                            "fulcio", "pki"))
        if not has_key:
            ctx.add("ORT-POL-008", path, f"{label} has no trust root")
        for kp in [req.get("keyPath")] + list(req.get("keyPaths") or []):
            if kp and not ctx.p(str(kp)).exists():
                ctx.add("ORT-POL-006", path, f"{label} keyPath={kp}", line=line_of(text, str(kp)))
        if req.get("fulcio") and not (req.get("rekorPublicKeyPath") or req.get("rekorPublicKeyData")
                                      or req.get("rekorPublicKeyPaths")):
            ctx.add("ORT-POL-009", path, f"{label} fulcio without rekor")
        fulcio = req.get("fulcio") or {}
        if isinstance(fulcio, dict):
            ca = fulcio.get("caPath")
            if ca and not ctx.p(str(ca)).exists():
                ctx.add("ORT-POL-006", path, f"{label} fulcio caPath={ca}")
    if rtype == "insecureAcceptAnything" and scope:
        if transport == "docker" and scope.startswith("*."):
            ctx.add("ORT-POL-016", path, f"{label}", line=line_of(text, scope))
        elif transport == "docker" and _scope_is_production(ctx, scope):
            ctx.add("ORT-POL-004", path, f"{label}", line=line_of(text, scope))
    if rtype == "insecureAcceptAnything" and transport == "docker-daemon":
        ctx.add("ORT-POL-011", path, label, line=line_of(text, "docker-daemon"))
    if rtype == "insecureAcceptAnything" and transport == "atomic":
        ctx.add("ORT-POL-014", path, label, line=line_of(text, "atomic"))


def analyze_policy_file(ctx: AuditContext, path: Path, user: bool = False) -> None:
    text = ctx.read(path)
    if text is None:
        return
    ctx.note_file(path, "policy.json")
    ctx.perm_check(path, "ORT-POL-013")
    if user:
        ctx.add("ORT-POL-015", path, "user policy present")
    try:
        data = json.loads(text)
    except ValueError as e:
        ctx.add("ORT-POL-012", path, str(e))
        return
    if not isinstance(data, dict):
        ctx.add("ORT-POL-012", path, "top level is not an object")
        return
    ctx.facts["policy_loaded"] = True
    default = data.get("default") or []
    dtypes = [str(d.get("type")) for d in default if isinstance(d, dict)]
    if "insecureAcceptAnything" in dtypes:
        ctx.add("ORT-POL-002", path, 'default: insecureAcceptAnything',
                line=line_of(text, "insecureAcceptAnything"))
    elif dtypes != ["reject"]:
        ctx.add("ORT-POL-003", path, f"default types={dtypes or 'empty'}",
                line=line_of(text, '"default"'))
    for d in default:
        if isinstance(d, dict):
            _check_requirement(ctx, path, text, "*", "", d)
    transports = data.get("transports") or {}
    if not isinstance(transports, dict):
        ctx.add("ORT-POL-012", path, "transports is not an object")
        return
    for tname, scopes in transports.items():
        if not isinstance(scopes, dict):
            continue
        for scope, reqs in scopes.items():
            if not isinstance(reqs, list):
                continue
            for req in reqs:
                if isinstance(req, dict):
                    _check_requirement(ctx, path, text, tname, scope, req)
    if not ctx.facts["policy_has_signed"]:
        ctx.add("ORT-POL-005", path, "no signedBy/sigstoreSigned entries")


def audit_policy(ctx: AuditContext) -> None:
    sys_pol = ctx.p("/etc/containers/policy.json")
    if sys_pol.is_file():
        analyze_policy_file(ctx, sys_pol)
    else:
        ctx.add("ORT-POL-001", sys_pol, "missing")
    if ctx.scan_user:
        upol = Path(ctx.home) / ".config/containers/policy.json"
        if ctx.root != Path("/"):
            upol = ctx.p(str(upol))
        if upol.is_file():
            analyze_policy_file(ctx, upol, user=True)
