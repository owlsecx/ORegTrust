from __future__ import annotations

from typing import Dict, List

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_RANK: Dict[str, int] = {"critical": 5, "high": 4, "medium": 3,
                             "low": 2, "info": 1, "pass": 0}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "policy":     "Signature Policy (policy.json)",
    "registries": "Registries (registries.conf)",
    "sigstore":   "Sigstore / Lookaside (registries.d)",
    "engine":     "Engine Defaults (containers.conf)",
    "storage":    "Storage (storage.conf)",
    "containerd": "containerd (config.toml / hosts.toml)",
    "crio":       "CRI-O (crio.conf)",
    "docker":     "Docker Engine (daemon.json)",
    "auth":       "Registry Credentials (auth files)",
    "general":    "General / File Hygiene",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))
