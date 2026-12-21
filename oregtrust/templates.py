from __future__ import annotations

from typing import Dict, Optional, Tuple

from .identity import __version__, __website__

TEMPLATES: Dict[str, Tuple[str, str]] = {
    "policy.json": ("/etc/containers/policy.json", """{
  "default": [ { "type": "reject" } ],
  "transports": {
    "docker": {
      "registry.redhat.io": [
        { "type": "signedBy", "keyType": "GPGKeys",
          "keyPath": "/etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release" }
      ],
      "registry.access.redhat.com": [
        { "type": "signedBy", "keyType": "GPGKeys",
          "keyPath": "/etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release" }
      ],
      "registry.example.com/prod": [
        { "type": "sigstoreSigned",
          "keyPath": "/etc/containers/keys/prod-cosign.pub",
          "signedIdentity": { "type": "matchRepoDigestOrExact" } }
      ],
      "ghcr.io/example-org": [
        { "type": "sigstoreSigned",
          "fulcio": { "caPath": "/etc/containers/keys/fulcio.pem",
                      "oidcIssuer": "https://token.actions.githubusercontent.com",
                      "subjectEmail": "release@example.org" },
          "rekorPublicKeyPath": "/etc/containers/keys/rekor.pub" }
      ]
    },
    "docker-daemon": { "": [ { "type": "reject" } ] }
  }
}
"""),
    "registries.conf": ("/etc/containers/registries.conf", """# ORegTrust hardened registries.conf (v2)
unqualified-search-registries = []
short-name-mode = "enforcing"
credential-helpers = ["containers-auth.json"]

[[registry]]
prefix   = "registry.example.com"
location = "registry.example.com"
insecure = false

[[registry.mirror]]
location = "mirror.example.com/registry.example.com"
pull-from-mirror = "digest-only"

[[registry]]
prefix   = "docker.io"
location = "docker.io"
blocked  = true            # force fully-qualified, approved sources only

[aliases]
"ubi9" = "registry.access.redhat.com/ubi9"
"""),
    "registries.d/default.yaml": ("/etc/containers/registries.d/default.yaml", """# ORegTrust hardened lookaside / sigstore attachment config
default-docker:
  use-sigstore-attachments: true
docker:
  registry.example.com/prod:
    use-sigstore-attachments: true
  registry.access.redhat.com:
    lookaside: https://access.redhat.com/webassets/docker/content/sigstore
  registry.redhat.io:
    lookaside: https://registry.redhat.io/containers/sigstore
"""),
    "containers.conf": ("/etc/containers/containers.conf", """# ORegTrust hardened containers.conf
[containers]
default_capabilities = [
  "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL",
  "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID",
]
seccomp_profile   = "/usr/share/containers/seccomp.json"
apparmor_profile  = "containers-default-0.50.0"
label             = true
no_new_privileges = true
pids_limit        = 2048
log_size_max      = 10485760
userns  = "auto"
netns   = "private"
pidns   = "private"
ipcns   = "shareable"
cgroupns = "private"
utsns   = "private"
keyring = true

[engine]
pull_policy = "missing"          # pair with @sha256 digest pinning
image_default_transport = "docker://"
"""),
    "storage.conf": ("/etc/containers/storage.conf", """# ORegTrust hardened storage.conf
[storage]
driver    = "overlay"
runroot   = "/run/containers/storage"
graphroot = "/var/lib/containers/storage"

[storage.options.overlay]
mountopt = "nodev,nosuid,metacopy=on"
"""),
    "containerd/config.toml": ("/etc/containerd/config.toml", """# ORegTrust hardened containerd (v2 schema) — registry section
version = 2

[plugins."io.containerd.grpc.v1.cri"]
  sandbox_image = "registry.k8s.io/pause:3.9@sha256:7031c1b283388d2c2e09b57badb803c05ebed362dc88d84b480cc47f72a21097"
  disable_apparmor = false

[plugins."io.containerd.grpc.v1.cri".registry]
  config_path = "/etc/containerd/certs.d"
"""),
    "containerd/hosts.toml": ("/etc/containerd/certs.d/docker.io/hosts.toml", """# ORegTrust hardened hosts.toml
server = "https://registry-1.docker.io"

[host."https://mirror.example.com"]
  capabilities = ["pull", "resolve"]
  ca = "/etc/containerd/certs.d/docker.io/mirror-ca.crt"
"""),
    "crio.conf": ("/etc/crio/crio.conf.d/10-oregtrust.conf", """# ORegTrust hardened CRI-O drop-in
[crio.image]
default_transport = "docker://"
signature_policy  = "/etc/containers/policy.json"
pause_image = "registry.k8s.io/pause:3.9@sha256:7031c1b283388d2c2e09b57badb803c05ebed362dc88d84b480cc47f72a21097"
image_volumes = "mkdir"
insecure_registries = []

[crio.runtime]
selinux = true
apparmor_profile = "crio-default"
default_capabilities = ["CHOWN", "DAC_OVERRIDE", "FSETID", "FOWNER", "SETGID",
                        "SETUID", "SETPCAP", "NET_BIND_SERVICE", "KILL"]
"""),
    "daemon.json": ("/etc/docker/daemon.json", """{
  "insecure-registries": [],
  "registry-mirrors": ["https://mirror.example.com"],
  "hosts": ["unix:///var/run/docker.sock"],
  "userns-remap": "default",
  "no-new-privileges": true
}
"""),
    "auth/config.json": ("~/.docker/config.json  |  ${XDG_RUNTIME_DIR}/containers/auth.json", """{
  "auths": {},
  "credsStore": "secretservice",
  "credHelpers": {
    "123456789012.dkr.ecr.us-east-1.amazonaws.com": "ecr-login",
    "gcr.io": "gcloud"
  }
}
"""),
}


def render_template(name: str) -> Optional[str]:
    t = TEMPLATES.get(name)
    if not t:
        return None
    return f"# Target: {t[0]}\n# Generated by ORegTrust v{__version__} — {__website__}\n{t[1]}"
