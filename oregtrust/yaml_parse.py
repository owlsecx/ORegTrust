from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

def _yaml_scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return None
    if (v[0] == v[-1]) and v[0] in "'\"" and len(v) >= 2:
        return v[1:-1]
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    return v


def parse_simple_yaml(text: str) -> Tuple[Dict[str, Any], List[str]]:
    """Parse the block-mapping subset of YAML used by registries.d.

    Supports nested mappings via indentation, scalars, quoted keys and
    comments. Returns (data, problems)."""
    root: Dict[str, Any] = {}
    stack: List[Tuple[int, Dict[str, Any]]] = [(-1, root)]
    problems: List[str] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip() or line.strip() == "---":
            continue
        if "\t" in line[:len(line) - len(line.lstrip())]:
            problems.append(f"line {n}: tab indentation")
            continue
        indent = len(line) - len(line.lstrip())
        body = line.strip()
        if body.startswith("- "):
            problems.append(f"line {n}: sequences not expected here")
            continue
        m = re.match(r"""^(?:"([^"]+)"|'([^']+)'|([^:]+?))\s*:(?:\s+(.*))?$""", body)
        if not m:
            problems.append(f"line {n}: cannot parse '{body[:40]}'")
            continue
        key = m.group(1) or m.group(2) or m.group(3)
        val = m.group(4)
        while stack and indent <= stack[-1][0]:
            stack.pop()
        if not stack:
            stack = [(-1, root)]
        parent = stack[-1][1]
        if val is None or val == "":
            child: Dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
        else:
            parent[key] = _yaml_scalar(val)
    return root, problems
