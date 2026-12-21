# ORegTrust — Container Image Trust & Registry Auditor
# Read-only auditor for container image-trust and registry configuration across
# Podman/Buildah/skopeo (policy.json, registries.conf, sigstore lookaside),
# containerd, CRI-O and Docker (daemon.json), plus storage.conf, containers.conf
# and auth files. A 120-rule engine checks signature enforcement, insecure
# registries, HTTP/IP endpoints, capabilities, sensitive mounts and exposed
# credentials, with severity-graded CWE/ATT&CK findings, a grade, hardening
# templates and TXT/MD/JSON/CSV/SARIF export.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"

# Importing the rule catalogue runs its _r(...) registration calls, which
# populate the shared RULES table before any audit is performed.
from . import rules_catalog as _rules_catalog  # noqa: E402,F401
