from __future__ import annotations

import base64
import ipaddress
import re
from typing import Tuple

from .data_const import _WEAK_PASSWORDS

def mask_secret(value: str, keep: int = 2) -> str:
    """Mask a secret, keeping only a short prefix and the length."""
    v = str(value or "")
    if not v:
        return ""
    if len(v) <= keep + 2:
        return "*" * len(v)
    return v[:keep] + "*" * min(8, len(v) - keep) + f"…({len(v)} chars)"


def mask_basic_auth(b64: str) -> Tuple[str, str, bool]:
    """Decode base64 user:pass → (user, masked, weak_flag). Never returns the password."""
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4)).decode("utf-8", "replace")
    except (ValueError, TypeError):
        return ("?", mask_secret(b64), False)
    if ":" not in raw:
        return ("?", mask_secret(raw), False)
    user, pw = raw.split(":", 1)
    weak = pw.lower() in _WEAK_PASSWORDS or pw.lower() == user.lower() or len(pw) < 8
    return (user, mask_secret(pw, 0), weak)


def redact_text(text: str) -> str:
    """Redact obvious secrets from evidence strings."""
    t = re.sub(r'("?(?:auth|password|identitytoken|registrytoken|token|secret)"?\s*[:=]\s*")([^"]{3,})(")',
               lambda m: m.group(1) + mask_secret(m.group(2)) + m.group(3), text, flags=re.I)
    t = re.sub(r"(://[^:/@\s]+:)([^@\s]+)(@)", lambda m: m.group(1) + "****" + m.group(3), t)
    return t


def is_http(url: str) -> bool:
    return str(url).strip().lower().startswith("http://")


def host_of(ref: str) -> str:
    """Return host part of a registry location / URL."""
    s = str(ref).strip()
    s = re.sub(r"^[a-z]+://", "", s, flags=re.I)
    return s.split("/", 1)[0]


def is_ip_host(ref: str) -> bool:
    h = host_of(ref)
    if h.startswith("["):
        h = h[1:].split("]", 1)[0]
    else:
        h = h.rsplit(":", 1)[0] if h.count(":") == 1 else h
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def has_digest(ref: str) -> bool:
    return "@sha256:" in str(ref) or "@sha512:" in str(ref)
