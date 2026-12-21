from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .audit import run_audit
from .exporters import report_to_json

_DEMO_FILES: Dict[str, str] = {
    "etc/containers/policy.json": """{
  "default": [ { "type": "insecureAcceptAnything" } ],
  "transports": {
    "docker": {
      "quay.io": [ { "type": "insecureAcceptAnything" } ],
      "*.corp.example": [ { "type": "insecureAcceptAnything" } ],
      "registry.example.com/prod": [
        { "type": "sigstoreSigned", "keyPath": "/etc/containers/keys/missing.pub" } ],
      "ghcr.io/acme": [
        { "type": "sigstoreSigned", "fulcio": { "oidcIssuer": "https://issuer", "subjectEmail": "a@b" } } ],
      "registry.example.com/legacy": [
        { "type": "signedBy", "keyType": "X509", "keyPath": "/nope.gpg",
          "signedIdentity": { "type": "matchRepository" } } ]
    },
    "docker-daemon": { "": [ { "type": "insecureAcceptAnything" } ] },
    "atomic": { "": [ { "type": "insecureAcceptAnything" } ] }
  }
}
""",
    "etc/containers/registries.conf": """unqualified-search-registries = ["registry.fedoraproject.org", "docker.io"]
short-name-mode = "permissive"
credential-helpers = ["containers-auth.json", "evil-helper"]

[[registry]]
prefix = "registry.example.com"
location = "registry.example.com"
insecure = true

[[registry.mirror]]
location = "http://10.0.0.5:5000/example"
insecure = true

[[registry]]
prefix = "quay.io/team"
location = "attacker.example.net/team"

[aliases]
"nginx" = "evil.example.org/library/nginx"
""",
    "etc/containers/registries.conf.d/50-legacy.conf": """[registries.search]
registries = ["quay.io", "docker.io"]

[registries.insecure]
registries = ["old.example.com"]
""",
    "etc/containers/registries.d/default.yaml": """default-docker:
  lookaside: http://sigs.example.com/sigstore
  lookaside-staging: http://sigs.example.com/upload
docker:
  registry.example.com:
    sigstore: http://sigs.example.com/sigstore
""",
    "etc/containers/containers.conf": """[containers]
seccomp_profile = "unconfined"
apparmor_profile = "unconfined"
default_capabilities = ["CHOWN", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE"]
userns = "host"
netns = "host"
pidns = "host"
ipcns = "host"
cgroupns = "host"
utsns = "host"
pids_limit = 0
no_new_privileges = false
label = false
keyring = false
log_size_max = -1
env = ["REGISTRY_PASSWORD=SuperSecretValue123"]
volumes = ["/var/run/docker.sock:/var/run/docker.sock"]
devices = ["/dev/fuse"]
default_sysctls = ["net.ipv4.ip_unprivileged_port_start=0"]

[engine]
pull_policy = "always"
image_default_transport = "docker-daemon:"

[engine.service_destinations.prod]
uri = "tcp://10.0.0.9:8888"
""",
    "etc/containers/storage.conf": """[storage]
driver = "overlay"
graphroot = "/var/lib/containers/storage"

[storage.options]
additionalimagestores = ["/mnt/shared-images"]

[storage.options.overlay]
mountopt = "metacopy=on"
ignore_chown_errors = "true"
""",
    "etc/containerd/config.toml": """version = 2
[grpc]
  tcp_address = "0.0.0.0:7777"
[plugins."io.containerd.grpc.v1.cri"]
  sandbox_image = "registry.k8s.io/pause:3.9"
  disable_apparmor = true
[plugins."io.containerd.grpc.v1.cri".registry.mirrors."docker.io"]
  endpoint = ["http://mirror.local:5000"]
[plugins."io.containerd.grpc.v1.cri".registry.configs."registry.example.com".tls]
  insecure_skip_verify = true
[plugins."io.containerd.grpc.v1.cri".registry.configs."registry.example.com".auth]
  username = "ci"
  password = "ci-plaintext-password"
""",
    "etc/containerd/certs.d/docker.io/hosts.toml": """server = "http://registry-1.docker.io"
[host."http://mirror.example.net"]
  capabilities = ["pull", "resolve", "push"]
  skip_verify = true
""",
    "etc/crio/crio.conf": """[crio.image]
insecure_registries = ["registry.example.com"]
signature_policy = "/etc/crio/missing-policy.json"
pause_image = "registry.k8s.io/pause:3.9"
image_volumes = "bind"

[crio.runtime]
seccomp_profile = "unconfined"
apparmor_profile = "unconfined"
default_capabilities = ["SYS_ADMIN"]
pids_limit = -1
selinux = false
""",
    "etc/docker/daemon.json": """{
  "insecure-registries": ["10.0.0.5:5000"],
  "registry-mirrors": ["http://mirror.local"],
  "hosts": ["tcp://0.0.0.0:2375", "unix:///var/run/docker.sock"],
  "seccomp-profile": "unconfined",
  "allow-nondistributable-artifacts": ["registry.example.com"]
}
""",
    "home/demo/.docker/config.json": None,  # built at runtime (base64)
}

_DEMO_EXPECTED: List[str] = [
    "ORT-POL-002", "ORT-POL-004", "ORT-POL-006", "ORT-POL-007", "ORT-POL-009",
    "ORT-POL-010", "ORT-POL-011", "ORT-POL-014", "ORT-POL-016",
    "ORT-REG-003", "ORT-REG-004", "ORT-REG-005", "ORT-REG-006", "ORT-REG-007",
    "ORT-REG-010", "ORT-REG-011", "ORT-REG-012", "ORT-REG-013", "ORT-REG-014",
    "ORT-REG-015", "ORT-REG-017", "ORT-REG-018",
    "ORT-SIG-001", "ORT-SIG-002", "ORT-SIG-003",
    "ORT-ENG-001", "ORT-ENG-002", "ORT-ENG-003", "ORT-ENG-004", "ORT-ENG-005",
    "ORT-ENG-006", "ORT-ENG-007", "ORT-ENG-008", "ORT-ENG-009", "ORT-ENG-010",
    "ORT-ENG-011", "ORT-ENG-012", "ORT-ENG-013", "ORT-ENG-014", "ORT-ENG-015",
    "ORT-ENG-016", "ORT-ENG-017", "ORT-ENG-018", "ORT-ENG-019", "ORT-ENG-020",
    "ORT-ENG-022", "ORT-ENG-024", "ORT-ENG-025",
    "ORT-STO-002", "ORT-STO-004", "ORT-STO-005", "ORT-STO-008",
    "ORT-CTD-002", "ORT-CTD-003", "ORT-CTD-004", "ORT-CTD-005", "ORT-CTD-006",
    "ORT-CTD-007", "ORT-CTD-008", "ORT-CTD-009", "ORT-CTD-010", "ORT-CTD-011",
    "ORT-CTD-013",
    "ORT-CRI-001", "ORT-CRI-002", "ORT-CRI-004", "ORT-CRI-005", "ORT-CRI-006",
    "ORT-CRI-007", "ORT-CRI-008", "ORT-CRI-009", "ORT-CRI-010",
    "ORT-DKR-001", "ORT-DKR-002", "ORT-DKR-003", "ORT-DKR-004", "ORT-DKR-005",
    "ORT-DKR-006", "ORT-DKR-007",
    "ORT-AUT-001", "ORT-AUT-002", "ORT-AUT-003", "ORT-AUT-004", "ORT-AUT-005",
    "ORT-AUT-007", "ORT-AUT-008",
]

_DEMO_PASSWORD = "admin"   # deliberately weak fixture; never printed unmasked


def build_demo_tree(base: Path) -> Path:
    """Write the vulnerable demo filesystem under base and return it."""
    for rel, content in _DEMO_FILES.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if content is None:
            cred = base64.b64encode(("demo:" + _DEMO_PASSWORD).encode()).decode()
            content = json.dumps({"auths": {
                "https://index.docker.io/v1/": {"auth": cred},
                "http://registry.internal:5000": {"auth": cred},
                "quay.io": {"identitytoken": "eyJhbGciOiJSUzI1NiJ9.demo.token"},
            }}, indent=2)
        p.write_text(content, encoding="utf-8")
    os.chmod(base / "home/demo/.docker/config.json", 0o644)
    return base


def run_demo(quiet: bool = False) -> Tuple[Dict[str, Any], List[str]]:
    with tempfile.TemporaryDirectory(prefix="oregtrust-demo-") as td:
        root = build_demo_tree(Path(td))
        rep = run_audit(root=str(root), home="/home/demo", check_perms=True, scan_user=True)
        rep["root"] = "<demo>"
        for f in rep["files"]:
            f["path"] = f["path"]
    got = {f["rule"] for f in rep["findings"]}
    missing = [r for r in _DEMO_EXPECTED if r not in got]
    leaked = _DEMO_PASSWORD + "\"" in report_to_json(rep) or "ci-plaintext-password" in report_to_json(rep)
    if leaked:
        missing.append("SECRET-MASKING")
    return rep, missing
