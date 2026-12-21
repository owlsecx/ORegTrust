from __future__ import annotations

import re

_SECRET_KEYS_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|auth|credential|private[_-]?key)", re.I)

_WEAK_PASSWORDS = {"password", "passw0rd", "admin", "admin123", "changeme",
                   "secret", "123456", "12345678", "registry", "docker",
                   "root", "toor", "letmein", "qwerty", "test", "harbor12345"}

_DANGEROUS_CAPS = {"SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO",
                   "NET_RAW", "BPF", "PERFMON", "SYS_BOOT", "SYS_TIME",
                   "MAC_ADMIN", "MAC_OVERRIDE", "SYSLOG"}

_SENSITIVE_MOUNTS = ("/", "/etc", "/root", "/var/run/docker.sock",
                     "/run/docker.sock", "/run/podman/podman.sock",
                     "/var/lib/containers", "/var/lib/docker", "/proc",
                     "/sys", "/dev", "/boot", "/run/containerd/containerd.sock")

_OFFICIAL_ALIAS_HOSTS = ("docker.io", "registry.fedoraproject.org",
                         "registry.access.redhat.com", "registry.redhat.io",
                         "quay.io", "registry.opensuse.org", "registry.suse.com",
                         "gcr.io", "registry.k8s.io", "ghcr.io", "mcr.microsoft.com",
                         "public.ecr.aws", "registry.gitlab.com", "docker.elastic.co",
                         "registry.centos.org", "registry.access.redhat.com")

_KNOWN_CRED_HELPERS = {"containers-auth.json", "secretservice", "pass",
                       "ecr-login", "gcloud", "acr-env", "osxkeychain",
                       "wincred", "desktop"}
