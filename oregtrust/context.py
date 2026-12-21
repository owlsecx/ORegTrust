from __future__ import annotations

import json
import stat
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import CONFIG
from .helpers import redact_text
from .rules_catalog import RULES
import glob

class AuditContext:
    """Holds scan roots, discovered files and collected findings."""

    def __init__(self, root: str = "/", home: Optional[str] = None,
                 prod_registries: Optional[List[str]] = None,
                 check_perms: bool = True, scan_user: bool = True) -> None:
        self.root = Path(root or "/")
        self.home = home or str(Path.home())
        self.prod = [p.lower() for p in (prod_registries or CONFIG["production_registries"])]
        self.check_perms = check_perms
        self.scan_user = scan_user
        self.findings: List[Dict[str, Any]] = []
        self.files: List[Dict[str, Any]] = []
        self.facts: Dict[str, Any] = {
            "policy_has_signed": False, "policy_sigstore_scopes": [],
            "policy_signedby_scopes": [], "lookaside_scopes": {},
            "sigstore_attach_scopes": [], "policy_loaded": False,
        }
        self.max_bytes = int(CONFIG.get("max_file_kb", 2048)) * 1024

    # path helpers ---------------------------------------------------
    def p(self, path: str) -> Path:
        """Map an absolute host path under the audit root."""
        rel = str(path).lstrip("/")
        return self.root / rel

    def display(self, path: Path) -> str:
        try:
            rel = path.relative_to(self.root)
            return "/" + str(rel)
        except ValueError:
            return str(path)

    def glob(self, pattern: str) -> List[Path]:
        return sorted(Path(x) for x in glob.glob(str(self.p(pattern))))

    def read(self, path: Path) -> Optional[str]:
        try:
            if not path.is_file():
                return None
            if path.stat().st_size > self.max_bytes:
                self.add("ORT-GEN-003", path, f"size {path.stat().st_size} bytes")
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.add("ORT-GEN-003", path, str(e))
            return None

    def note_file(self, path: Path, kind: str) -> None:
        self.files.append({"path": self.display(path), "kind": kind})

    # findings -------------------------------------------------------
    def add(self, rid: str, path: Optional[Path], evidence: str = "",
            detail: str = "", line: int = 0, severity: Optional[str] = None) -> None:
        rule = RULES.get(rid)
        if rule is None:
            return
        f = {
            "rule": rid,
            "category": rule.category,
            "severity": severity or rule.severity,
            "title": rule.title,
            "file": self.display(path) if path is not None else "",
            "line": line,
            "evidence": redact_text(str(evidence))[:300],
            "detail": detail or rule.rationale,
            "fix": rule.fix,
            "cwe": rule.cwe,
            "mitre": rule.mitre,
        }
        key = (rid, f["file"], f["evidence"])
        for g in self.findings:
            if (g["rule"], g["file"], g["evidence"]) == key:
                return
        self.findings.append(f)

    # permission checks ---------------------------------------------
    def perm_check(self, path: Path, writable_rule: str,
                   readable_rule: Optional[str] = None) -> None:
        if not self.check_perms:
            return
        try:
            st = path.stat()
        except OSError:
            return
        mode = stat.S_IMODE(st.st_mode)
        if mode & (stat.S_IWGRP | stat.S_IWOTH):
            self.add(writable_rule, path, f"mode {oct(mode)}")
        if readable_rule and mode & (stat.S_IRGRP | stat.S_IROTH):
            self.add(readable_rule, path, f"mode {oct(mode)}")
        if str(self.root) == "/" and st.st_uid != 0 and \
                not str(path).startswith(self.home) and "/etc/" in str(path):
            self.add("ORT-GEN-001", path, f"uid {st.st_uid}")


def line_of(text: str, needle: str) -> int:
    """Best-effort 1-based line number of the first occurrence of needle."""
    if not needle:
        return 0
    for i, ln in enumerate(text.splitlines(), 1):
        if needle in ln:
            return i
    return 0


def load_toml(ctx: AuditContext, path: Path, parse_rule: str) -> Optional[Dict[str, Any]]:
    text = ctx.read(path)
    if text is None:
        return None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        ctx.add(parse_rule, path, str(e))
        return None


def load_json(ctx: AuditContext, path: Path, parse_rule: str) -> Optional[Any]:
    text = ctx.read(path)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError as e:
        ctx.add(parse_rule, path, str(e))
        return None
