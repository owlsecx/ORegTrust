from __future__ import annotations

from typing import Dict

class Rule:
    __slots__ = ("rid", "category", "severity", "title", "cwe", "mitre",
                 "rationale", "fix")

    def __init__(self, rid: str, category: str, severity: str, title: str,
                 cwe: str, mitre: str, rationale: str, fix: str) -> None:
        self.rid = rid
        self.category = category
        self.severity = severity
        self.title = title
        self.cwe = cwe
        self.mitre = mitre
        self.rationale = rationale
        self.fix = fix

    def as_dict(self) -> Dict[str, str]:
        return {k: getattr(self, k) for k in self.__slots__}

RULES: Dict[str, Rule] = {}

def _r(rid: str, category: str, severity: str, title: str, cwe: str,
       mitre: str, rationale: str, fix: str) -> None:
    RULES[rid] = Rule(rid, category, severity, title, cwe, mitre, rationale, fix)

# ── policy.json ────────────────────────────────────────────────
_r("ORT-POL-001", "policy", "high",
   "policy.json not found",
   "CWE-345", "T1525",
   "Without /etc/containers/policy.json the containers/image library refuses "
   "to pull, so operators frequently drop in a permissive copy. Its absence "
   "indicates trust policy is unmanaged on this host.",
   "Deploy a managed /etc/containers/policy.json whose default is 'reject' "
   "and which lists explicit signedBy / sigstoreSigned scopes.")
_r("ORT-POL-002", "policy", "critical",
   "Default signature policy is insecureAcceptAnything",
   "CWE-345", "T1195.002",
   "A default of insecureAcceptAnything means any image from any registry is "
   "accepted without signature verification, enabling tampered or "
   "typosquatted images to run unchallenged.",
   "Set \"default\": [{\"type\": \"reject\"}] and add per-registry "
   "signedBy or sigstoreSigned requirements for allowed sources.")
_r("ORT-POL-003", "policy", "medium",
   "Default signature policy is not 'reject'",
   "CWE-1188", "T1525",
   "A deny-by-default posture ensures only explicitly trusted scopes are "
   "pullable. Any default other than reject widens the trust boundary.",
   "Use reject as the global default and enumerate trusted scopes.")
_r("ORT-POL-004", "policy", "high",
   "Production registry scope accepts unsigned images",
   "CWE-347", "T1195.002",
   "A production registry (docker.io, quay.io, registry.redhat.io, ...) is "
   "explicitly configured with insecureAcceptAnything, so compromised "
   "upstream repositories or MITM'd pulls are trusted.",
   "Replace insecureAcceptAnything for that scope with signedBy (GPG) or "
   "sigstoreSigned (cosign key / Fulcio) requirements.")
_r("ORT-POL-005", "policy", "high",
   "No signedBy / sigstoreSigned requirement anywhere in policy",
   "CWE-347", "T1553",
   "The policy never requires a cryptographic signature. Image provenance is "
   "therefore based purely on transport, not on publisher identity.",
   "Add signedBy or sigstoreSigned entries for every registry you pull "
   "production images from.")
_r("ORT-POL-006", "policy", "medium",
   "Signature key file referenced by policy is missing",
   "CWE-295", "T1553",
   "A signedBy/sigstoreSigned keyPath points to a file that does not exist. "
   "Pulls will fail closed, but operators often 'fix' this by loosening policy.",
   "Install the publisher public key at the referenced path (root-owned, 0644) "
   "or use keyData.")
_r("ORT-POL-007", "policy", "low",
   "signedBy keyType is not GPGKeys",
   "CWE-347", "T1553",
   "containers/image only implements GPGKeys for signedBy. Other keyType "
   "values cause verification errors and are a misconfiguration signal.",
   "Use \"keyType\": \"GPGKeys\" for signedBy requirements.")
_r("ORT-POL-008", "policy", "medium",
   "sigstoreSigned has no key, Fulcio or PKI trust root",
   "CWE-295", "T1553",
   "A sigstoreSigned requirement without keyPath/keyData/keyPaths/fulcio/pki "
   "cannot verify anything and is rejected or misinterpreted at pull time.",
   "Provide keyPath (cosign public key) or a fulcio block with caPath, "
   "oidcIssuer and subjectEmail.")
_r("ORT-POL-009", "policy", "low",
   "Fulcio keyless sigstoreSigned without Rekor public key",
   "CWE-345", "T1553",
   "Keyless (Fulcio) verification should be paired with a Rekor transparency "
   "log key so short-lived certificates are validated against the log.",
   "Add rekorPublicKeyPath (or rekorPublicKeyData) next to the fulcio block.")
_r("ORT-POL-010", "policy", "low",
   "Weak signedIdentity matching",
   "CWE-290", "T1036",
   "signedIdentity matchRepository / remapIdentity accept any tag in the "
   "repository, allowing tag rollback to older signed-but-vulnerable images.",
   "Prefer the default matchRepoDigestOrExact or exactReference identities.")
_r("ORT-POL-011", "policy", "medium",
   "docker-daemon transport accepts anything",
   "CWE-345", "T1610",
   "Images copied from the local Docker daemon bypass registry signatures; "
   "an insecureAcceptAnything entry for docker-daemon trusts whatever is there.",
   "Remove or reject the docker-daemon transport unless explicitly needed.")
_r("ORT-POL-012", "policy", "high",
   "policy.json cannot be parsed",
   "CWE-20", "T1562.001",
   "Invalid JSON makes all pulls fail, and repair under pressure tends to "
   "produce an accept-anything policy.",
   "Validate policy.json with `python3 -m json.tool` and the containers-policy.json(5) schema.")
_r("ORT-POL-013", "policy", "high",
   "Signature policy file is group/world-writable",
   "CWE-732", "T1222.002",
   "A writable policy.json lets local users disable signature enforcement "
   "for every container tool on the host.",
   "chown root:root and chmod 0644 policy.json and its directory.")
_r("ORT-POL-014", "policy", "low",
   "Legacy atomic transport accepts anything",
   "CWE-345", "T1525",
   "The atomic transport (OpenShift integrated registry) with "
   "insecureAcceptAnything bypasses signature checks for that path.",
   "Remove the atomic transport or require signatures.")
_r("ORT-POL-015", "policy", "info",
   "Per-user policy.json overrides system policy",
   "CWE-15", "T1562.001",
   "~/.config/containers/policy.json silently replaces the system policy for "
   "rootless tools run by that user.",
   "Ensure user policies are at least as strict as /etc/containers/policy.json.")
_r("ORT-POL-016", "policy", "high",
   "Wildcard registry scope accepts unsigned images",
   "CWE-345", "T1195.002",
   "A '*.domain' scope with insecureAcceptAnything trusts every current and "
   "future registry under that domain, including attacker-registered subdomains.",
   "Narrow the scope to explicit registries and require signatures.")
_r("ORT-POL-017", "policy", "medium",
   "Unknown policy requirement type",
   "CWE-20", "T1562.001",
   "An unrecognised requirement type will cause pulls to fail or is a typo "
   "of a stricter type that is therefore not enforced.",
   "Use one of reject, insecureAcceptAnything, signedBy, sigstoreSigned.")
_r("ORT-POL-018", "policy", "info",
   "Registry trusted by policy",
   "CWE-0", "T1525",
   "Informational: scope requires a signature (good practice).",
   "No action required.")

# ── registries.conf ────────────────────────────────────────────
_r("ORT-REG-001", "registries", "low",
   "registries.conf not found",
   "CWE-1188", "T1525",
   "Without registries.conf, tool built-in defaults (which may include "
   "docker.io short-name search) apply.",
   "Deploy a managed /etc/containers/registries.conf.")
_r("ORT-REG-002", "registries", "high",
   "registries.conf (or drop-in) cannot be parsed",
   "CWE-20", "T1562.001",
   "Invalid TOML causes tools to ignore or error on registry configuration, "
   "potentially falling back to permissive defaults.",
   "Fix TOML syntax; validate with `python3 -c 'import tomllib,sys;tomllib.load(open(sys.argv[1],\"rb\"))' FILE`.")
_r("ORT-REG-003", "registries", "high",
   "Registry marked insecure = true",
   "CWE-319", "T1557",
   "insecure = true permits plain HTTP and unverified TLS for this registry, "
   "allowing MITM image substitution.",
   "Serve the registry over TLS with a trusted CA and set insecure = false.")
_r("ORT-REG-004", "registries", "high",
   "Registry mirror marked insecure = true",
   "CWE-319", "T1557",
   "An insecure mirror is consulted before the primary location; an attacker "
   "on-path can serve arbitrary layers.",
   "Use TLS for the mirror and drop insecure = true.")
_r("ORT-REG-005", "registries", "high",
   "docker.io in unqualified-search-registries (short-name squatting)",
   "CWE-426", "T1036.005",
   "Short names like 'nginx' may resolve to docker.io where anyone can "
   "register lookalike namespaces, enabling image squatting.",
   "Remove docker.io from unqualified-search-registries; use fully qualified "
   "references or aliases in registries.conf.d/000-shortnames.conf.")
_r("ORT-REG-006", "registries", "medium",
   "Multiple unqualified search registries",
   "CWE-426", "T1036.005",
   "With several search registries, the first registry to answer wins; an "
   "attacker can publish the short name on an earlier registry.",
   "Keep at most one trusted internal registry, or none.")
_r("ORT-REG-007", "registries", "medium",
   "short-name-mode = permissive",
   "CWE-426", "T1036.005",
   "Permissive mode silently picks the first match when no TTY is present "
   "(CI, systemd), so ambiguous short names resolve without confirmation.",
   "Set short-name-mode = \"enforcing\".")
_r("ORT-REG-008", "registries", "high",
   "short-name-mode = disabled",
   "CWE-426", "T1036.005",
   "Disabled mode ignores aliases and resolves short names through all "
   "search registries without any prompt.",
   "Set short-name-mode = \"enforcing\".")
_r("ORT-REG-009", "registries", "low",
   "short-name-mode not set",
   "CWE-1188", "T1036.005",
   "Behaviour depends on the shipped default which differs between distros "
   "and versions.",
   "Explicitly set short-name-mode = \"enforcing\".")
_r("ORT-REG-010", "registries", "low",
   "No blocked registries defined",
   "CWE-183", "T1195.002",
   "No [[registry]] has blocked = true. Known-bad or unapproved public "
   "registries cannot be denied centrally.",
   "Add [[registry]] entries with blocked = true for unapproved sources.")
_r("ORT-REG-011", "registries", "high",
   "Registry mirror or location uses http://",
   "CWE-319", "T1557",
   "Plain HTTP exposes image pulls to interception and layer substitution.",
   "Use https:// endpoints with valid certificates.")
_r("ORT-REG-012", "registries", "medium",
   "Prefix remapped to a different registry host",
   "CWE-441", "T1557",
   "A [[registry]] prefix is redirected to another host. This is legitimate "
   "for mirroring but also a classic stealth redirection of trusted names.",
   "Verify the remap is intended and that policy.json covers the new location.")
_r("ORT-REG-013", "registries", "medium",
   "Legacy v1 registries.conf format",
   "CWE-1188", "T1525",
   "[registries.search]/[registries.insecure] is deprecated and lacks "
   "short-name protection, mirrors and blocking.",
   "Migrate to v2 format with [[registry]] tables.")
_r("ORT-REG-014", "registries", "medium",
   "Mirrors used without mirror-by-digest-only",
   "CWE-345", "T1195.002",
   "Tag-based pulls from mirrors trust the mirror's tag mapping; a compromised "
   "mirror can serve different content for the same tag.",
   "Set mirror-by-digest-only = true or pull-from-mirror = \"digest-only\".")
_r("ORT-REG-015", "registries", "medium",
   "Short-name alias points to unexpected registry",
   "CWE-426", "T1036.005",
   "An alias maps a well-known image name to a non-official location, which "
   "can silently redirect common pulls.",
   "Review [aliases]; map short names only to approved registries.")
_r("ORT-REG-016", "registries", "high",
   "registries.conf / drop-in is group/world-writable",
   "CWE-732", "T1222.002",
   "Local users could add insecure mirrors or redirect registries.",
   "chown root:root; chmod 0644 on the file and 0755 on the directory.")
_r("ORT-REG-017", "registries", "low",
   "Registry referenced by raw IP address",
   "CWE-297", "T1557",
   "IP-based registries usually lack hostname-verified certificates and are "
   "often configured insecure.",
   "Use a DNS name with a valid certificate.")
_r("ORT-REG-018", "registries", "medium",
   "Credential helper list contains an unknown helper",
   "CWE-522", "T1552.001",
   "credential-helpers names a binary that will be executed during pulls.",
   "Restrict credential-helpers to containers-auth.json and vetted helpers.")

# ── registries.d (sigstore lookaside) ─────────────────────────
_r("ORT-SIG-001", "sigstore", "high",
   "Signature lookaside served over http://",
   "CWE-319", "T1557",
   "Signatures fetched over HTTP can be stripped or replayed. With a strict "
   "policy this causes DoS; with a loose one it hides tampering.",
   "Serve lookaside (sigstore) URLs over https://.")
_r("ORT-SIG-002", "sigstore", "medium",
   "lookaside-staging writes to insecure or world-writable location",
   "CWE-732", "T1565.001",
   "Signatures created by `podman image sign` land in lookaside-staging; "
   "a writable staging dir lets others plant signatures.",
   "Use a root-owned file:// path (0755) or an authenticated upload pipeline.")
_r("ORT-SIG-003", "sigstore", "medium",
   "sigstoreSigned policy but use-sigstore-attachments not enabled",
   "CWE-345", "T1553",
   "sigstoreSigned requirements need use-sigstore-attachments: true for the "
   "scope; otherwise verification fails and operators loosen policy.",
   "Set use-sigstore-attachments: true in registries.d for that scope.")
_r("ORT-SIG-004", "sigstore", "medium",
   "signedBy policy but no lookaside configured",
   "CWE-345", "T1553",
   "GPG signedBy requires a lookaside (or registry extension) source; with "
   "none configured pulls fail closed.",
   "Add a docker: <scope>: lookaside: https://... entry in registries.d.")
_r("ORT-SIG-005", "sigstore", "low",
   "registries.d YAML could not be fully parsed",
   "CWE-20", "T1562.001",
   "Unparseable YAML is ignored by the tools, silently dropping signature sources.",
   "Fix YAML indentation and keys.")
_r("ORT-SIG-006", "sigstore", "high",
   "registries.d file is group/world-writable",
   "CWE-732", "T1222.002",
   "Local users could redirect signature lookups to attacker-controlled hosts.",
   "chown root:root; chmod 0644.")

# ── containers.conf ────────────────────────────────────────────
_r("ORT-ENG-001", "engine", "high",
   "seccomp_profile = unconfined",
   "CWE-250", "T1611",
   "Every container started by Podman/Buildah runs without syscall filtering, "
   "greatly expanding kernel attack surface for escapes.",
   "Remove the override or point seccomp_profile to the default profile.")
_r("ORT-ENG-002", "engine", "high",
   "apparmor_profile = unconfined",
   "CWE-250", "T1611",
   "Containers run without the AppArmor MAC layer.",
   "Use apparmor_profile = \"containers-default-0.x\" (the shipped default).")
_r("ORT-ENG-003", "engine", "critical",
   "default_capabilities includes SYS_ADMIN",
   "CWE-250", "T1611",
   "CAP_SYS_ADMIN is near-root and enables mount-based container escapes.",
   "Remove SYS_ADMIN from default_capabilities; grant per-container if needed.")
_r("ORT-ENG-004", "engine", "high",
   "default_capabilities includes NET_ADMIN",
   "CWE-250", "T1557",
   "CAP_NET_ADMIN lets every container reconfigure networking, sniff or "
   "spoof traffic in shared namespaces.",
   "Remove NET_ADMIN from default_capabilities.")
_r("ORT-ENG-005", "engine", "medium",
   "default_capabilities includes other dangerous capabilities",
   "CWE-250", "T1611",
   "Capabilities like SYS_PTRACE, SYS_MODULE, DAC_READ_SEARCH, SYS_RAWIO, "
   "NET_RAW or BPF raise escape and lateral-movement risk.",
   "Trim default_capabilities to the documented minimal default set.")
_r("ORT-ENG-006", "engine", "medium",
   "userns = host",
   "CWE-269", "T1611",
   "Containers share the host user namespace; root in the container is root "
   "on the host (rootful).",
   "Use userns = \"auto\" or keep-id for rootless.")
_r("ORT-ENG-007", "engine", "high",
   "netns = host",
   "CWE-668", "T1046",
   "Default host networking exposes host interfaces and localhost services "
   "to every container.",
   "Use netns = \"private\" / bridge / pasta.")
_r("ORT-ENG-008", "engine", "high",
   "pidns = host",
   "CWE-668", "T1057",
   "Host PID namespace lets containers see and signal host processes.",
   "Use pidns = \"private\".")
_r("ORT-ENG-009", "engine", "medium",
   "ipcns = host",
   "CWE-668", "T1559",
   "Host IPC namespace exposes shared memory segments of host processes.",
   "Use ipcns = \"private\" or \"shareable\".")
_r("ORT-ENG-010", "engine", "medium",
   "pids_limit disabled (0 or negative)",
   "CWE-770", "T1499",
   "Unlimited PIDs allows fork bombs to exhaust the host.",
   "Set pids_limit = 2048 (default) or lower.")
_r("ORT-ENG-011", "engine", "medium",
   "no_new_privileges = false",
   "CWE-250", "T1548.001",
   "setuid binaries inside containers can still escalate privileges.",
   "Set no_new_privileges = true.")
_r("ORT-ENG-012", "engine", "low",
   "pull_policy = always (prefer pinned digests)",
   "CWE-494", "T1195.002",
   "'always' re-resolves mutable tags on each run; without digest pinning a "
   "moved tag silently changes what runs.",
   "Pin images by @sha256 digest and use pull_policy = \"missing\".")
_r("ORT-ENG-013", "engine", "high",
   "SELinux labeling disabled (label = false)",
   "CWE-250", "T1611",
   "Containers run without SELinux separation (container_t / MCS).",
   "Set label = true.")
_r("ORT-ENG-014", "engine", "medium",
   "cgroupns = host",
   "CWE-668", "T1611",
   "Host cgroup namespace exposes host cgroup hierarchy (release_agent escapes).",
   "Use cgroupns = \"private\".")
_r("ORT-ENG-015", "engine", "low",
   "utsns = host",
   "CWE-668", "T1082",
   "Containers can change the host hostname.",
   "Use utsns = \"private\".")
_r("ORT-ENG-016", "engine", "medium",
   "Default env contains a secret",
   "CWE-798", "T1552.001",
   "Secrets in containers.conf env are injected into every container and "
   "readable by any image.",
   "Use podman secrets instead of global env.")
_r("ORT-ENG-017", "engine", "critical",
   "Default volume mounts a sensitive host path",
   "CWE-668", "T1611",
   "Global volumes mounting /, /etc, the container socket or /var/lib/containers "
   "give every container host-level control.",
   "Remove sensitive host paths from the volumes default.")
_r("ORT-ENG-018", "engine", "medium",
   "Default devices exposed to all containers",
   "CWE-668", "T1611",
   "Global devices give every container raw device access.",
   "Remove the devices default; add per container.")
_r("ORT-ENG-019", "engine", "high",
   "Remote service destination over unauthenticated TCP",
   "CWE-306", "T1021",
   "A tcp:// service destination exposes the Podman API without TLS/SSH auth.",
   "Use ssh:// or unix:// destinations.")
_r("ORT-ENG-020", "engine", "low",
   "log_size_max unlimited",
   "CWE-400", "T1499",
   "Containers can fill the disk through logs.",
   "Set log_size_max to a bounded value (e.g. 10485760).")
_r("ORT-ENG-021", "engine", "medium",
   "seccomp_profile path does not exist",
   "CWE-1188", "T1611",
   "A missing custom profile may cause fallback or failed starts.",
   "Install the profile or revert to the default.")
_r("ORT-ENG-022", "engine", "low",
   "Unprivileged low port binding enabled by default sysctl",
   "CWE-668", "T1599",
   "net.ipv4.ip_unprivileged_port_start=0 lets non-root processes in "
   "containers bind privileged ports.",
   "Remove the sysctl from default_sysctls.")
_r("ORT-ENG-023", "engine", "medium",
   "containers.conf is group/world-writable",
   "CWE-732", "T1222.002",
   "Local users could weaken security defaults for all containers.",
   "chown root:root; chmod 0644.")
_r("ORT-ENG-024", "engine", "low",
   "keyring = false",
   "CWE-200", "T1552",
   "Containers share the session keyring of the caller.",
   "Set keyring = true (default).")
_r("ORT-ENG-025", "engine", "medium",
   "image_default_transport is not docker://",
   "CWE-345", "T1525",
   "A non-registry default transport (e.g. docker-daemon:, dir:) may bypass "
   "registry signature policy.",
   "Leave image_default_transport = \"docker://\".")

# ── storage.conf ───────────────────────────────────────────────
_r("ORT-STO-001", "storage", "medium",
   "Storage driver vfs",
   "CWE-400", "T1499",
   "vfs copies every layer fully; besides disk exhaustion it is commonly a "
   "sign of fallback from a broken overlay setup.",
   "Use driver = \"overlay\" with native overlay or fuse-overlayfs.")
_r("ORT-STO-002", "storage", "medium",
   "overlay mountopt missing nodev",
   "CWE-276", "T1611",
   "Without nodev, device nodes inside image layers are usable from the "
   "container rootfs.",
   "Set mountopt = \"nodev,metacopy=on\" under [storage.options.overlay].")
_r("ORT-STO-003", "storage", "high",
   "graphroot / runroot is group/world-writable",
   "CWE-732", "T1525",
   "Writable image storage lets local users implant layers into images.",
   "chmod 0700 graphroot (rootful) and ensure root ownership.")
_r("ORT-STO-004", "storage", "low",
   "additionalimagestores configured",
   "CWE-345", "T1525",
   "Read-only shared stores are trusted without pull-time signature checks.",
   "Ensure additional image stores are root-owned and populated from signed images.")
_r("ORT-STO-005", "storage", "low",
   "ignore_chown_errors = true",
   "CWE-281", "T1222",
   "Ownership of files in layers is silently flattened, which can break "
   "permission-based protections inside images.",
   "Leave ignore_chown_errors = false unless on single-UID rootless systems.")
_r("ORT-STO-006", "storage", "info",
   "Partial (zstd:chunked) image pulls enabled",
   "CWE-345", "T1525",
   "Partial pulls reuse local files by checksum; ensure your version enforces "
   "full digest validation.",
   "Keep containers/storage up to date when enable_partial_images is on.")
_r("ORT-STO-007", "storage", "medium",
   "storage.conf is group/world-writable",
   "CWE-732", "T1222.002",
   "Local users could relocate image storage.",
   "chown root:root; chmod 0644.")
_r("ORT-STO-008", "storage", "low",
   "overlay mountopt missing nosuid",
   "CWE-276", "T1548.001",
   "Without nosuid, setuid bits in layers remain effective.",
   "Add nosuid to mountopt where workloads permit.")

# ── containerd ─────────────────────────────────────────────────
_r("ORT-CTD-001", "containerd", "medium",
   "containerd config.toml cannot be parsed",
   "CWE-20", "T1562.001",
   "containerd refuses to start or ignores sections with invalid TOML.",
   "Fix TOML syntax (`containerd config dump` to validate).")
_r("ORT-CTD-002", "containerd", "high",
   "containerd registry mirror endpoint uses http://",
   "CWE-319", "T1557",
   "Image pulls via plain-HTTP mirror are interceptable.",
   "Use https endpoints in certs.d/<host>/hosts.toml.")
_r("ORT-CTD-003", "containerd", "high",
   "containerd registry TLS insecure_skip_verify = true",
   "CWE-295", "T1557",
   "Certificate validation disabled for the registry.",
   "Provide ca_file and remove insecure_skip_verify.")
_r("ORT-CTD-004", "containerd", "critical",
   "Plaintext registry credentials in containerd config",
   "CWE-256", "T1552.001",
   "configs.<host>.auth username/password/auth are stored in clear in config.toml.",
   "Use kubelet image credential providers or imagePullSecrets instead.")
_r("ORT-CTD-005", "containerd", "high",
   "hosts.toml skip_verify = true",
   "CWE-295", "T1557",
   "TLS verification disabled for registry host.",
   "Remove skip_verify; set ca = \"/etc/containerd/certs.d/<host>/ca.crt\".")
_r("ORT-CTD-006", "containerd", "high",
   "hosts.toml server/host uses http://",
   "CWE-319", "T1557",
   "Plain-HTTP registry host in certs.d.",
   "Use https:// for server and [host.\"...\"] entries.")
_r("ORT-CTD-007", "containerd", "low",
   "Deprecated registry.mirrors used instead of config_path",
   "CWE-1188", "T1525",
   "Inline mirrors are deprecated and hide per-host TLS settings.",
   "Set config_path = \"/etc/containerd/certs.d\" and migrate to hosts.toml.")
_r("ORT-CTD-008", "containerd", "medium",
   "Mirror host granted push capability",
   "CWE-269", "T1525",
   "A mirror with 'push' capability can receive pushes intended for upstream.",
   "Limit mirror capabilities to [\"pull\", \"resolve\"].")
_r("ORT-CTD-009", "containerd", "low",
   "docker.io mirrored to third-party host",
   "CWE-441", "T1557",
   "Pulls for docker.io go to another host; content is only as trustworthy "
   "as that mirror.",
   "Prefer an internal pull-through cache with TLS and digest pinning.")
_r("ORT-CTD-010", "containerd", "high",
   "CRI plugin disable_apparmor = true",
   "CWE-250", "T1611",
   "Pods run without AppArmor confinement.",
   "Set disable_apparmor = false.")
_r("ORT-CTD-011", "containerd", "high",
   "containerd gRPC tcp_address exposed",
   "CWE-306", "T1021",
   "containerd's API over TCP gives full control of containers and images.",
   "Remove [grpc] tcp_address or protect with mTLS (tcp_tls_cert/key/ca).")
_r("ORT-CTD-012", "containerd", "medium",
   "containerd config is group/world-readable while holding credentials",
   "CWE-732", "T1552.001",
   "Readable config with auth lets local users steal registry creds.",
   "chmod 0600 /etc/containerd/config.toml.")
_r("ORT-CTD-013", "containerd", "medium",
   "sandbox/pause image not pinned by digest",
   "CWE-494", "T1525",
   "The sandbox image runs in every pod; a mutable tag can be swapped.",
   "Pin sandbox_image by @sha256 digest.")

# ── CRI-O ─────────────────────────────────────────────────────
_r("ORT-CRI-001", "crio", "high",
   "CRI-O insecure_registries configured",
   "CWE-319", "T1557",
   "Listed registries skip TLS verification for every pod image pull.",
   "Remove insecure_registries; configure CA trust instead.")
_r("ORT-CRI-002", "crio", "medium",
   "CRI-O signature_policy file missing",
   "CWE-345", "T1553",
   "signature_policy points to a non-existent file.",
   "Point to an existing, strict policy.json.")
_r("ORT-CRI-003", "crio", "high",
   "CRI-O global_auth_file is group/world-readable",
   "CWE-732", "T1552.001",
   "Readable global auth exposes pull credentials to local users.",
   "chmod 0600 the global_auth_file.")
_r("ORT-CRI-004", "crio", "high",
   "CRI-O seccomp_profile = unconfined",
   "CWE-250", "T1611",
   "Pods run without seccomp by default.",
   "Use the default CRI-O seccomp profile.")
_r("ORT-CRI-005", "crio", "high",
   "CRI-O apparmor_profile = unconfined",
   "CWE-250", "T1611",
   "Pods run without AppArmor by default.",
   "Use apparmor_profile = \"crio-default\".")
_r("ORT-CRI-006", "crio", "high",
   "CRI-O default_capabilities includes SYS_ADMIN/NET_ADMIN",
   "CWE-250", "T1611",
   "Every pod receives dangerous capabilities.",
   "Trim default_capabilities.")
_r("ORT-CRI-007", "crio", "medium",
   "CRI-O pids_limit disabled",
   "CWE-770", "T1499",
   "Unlimited PIDs per container.",
   "Set pids_limit or rely on kubelet podPidsLimit.")
_r("ORT-CRI-008", "crio", "low",
   "CRI-O pause_image not pinned by digest",
   "CWE-494", "T1525",
   "Mutable pause image tag.",
   "Pin pause_image by @sha256 digest.")
_r("ORT-CRI-009", "crio", "medium",
   "CRI-O image_volumes = bind",
   "CWE-668", "T1611",
   "Image-declared VOLUMEs are bind-mounted from host directories.",
   "Use image_volumes = \"mkdir\" or \"ignore\".")
_r("ORT-CRI-010", "crio", "medium",
   "CRI-O selinux = false",
   "CWE-250", "T1611",
   "SELinux separation disabled for pods.",
   "Set selinux = true on SELinux hosts.")
_r("ORT-CRI-011", "crio", "medium",
   "CRI-O crio.conf is group/world-writable",
   "CWE-732", "T1222.002",
   "Local users could weaken pod defaults.",
   "chown root:root; chmod 0644.")
_r("ORT-CRI-012", "crio", "low",
   "CRI-O pull_progress_timeout disabled / default transport changed",
   "CWE-1188", "T1525",
   "Non-default image transport may bypass registry policy.",
   "Leave default_transport = \"docker://\".")

# ── Docker daemon.json ────────────────────────────────────────
_r("ORT-DKR-001", "docker", "high",
   "Docker insecure-registries configured",
   "CWE-319", "T1557",
   "Docker will talk HTTP/unverified TLS to listed registries.",
   "Remove insecure-registries; install the registry CA under /etc/docker/certs.d.")
_r("ORT-DKR-002", "docker", "high",
   "Docker registry-mirrors uses http://",
   "CWE-319", "T1557",
   "Plain-HTTP pull-through mirror.",
   "Use https:// mirrors.")
_r("ORT-DKR-003", "docker", "critical",
   "Docker daemon listens on TCP without TLS",
   "CWE-306", "T1610",
   "An unauthenticated Docker API on tcp:// is host root for anyone reaching it.",
   "Remove tcp hosts or set tlsverify with tlscacert/tlscert/tlskey.")
_r("ORT-DKR-004", "docker", "low",
   "Docker userns-remap not configured",
   "CWE-269", "T1611",
   "Container root maps to host root.",
   "Set \"userns-remap\": \"default\".")
_r("ORT-DKR-005", "docker", "low",
   "Docker no-new-privileges not enabled",
   "CWE-250", "T1548.001",
   "setuid escalation inside containers remains possible.",
   "Set \"no-new-privileges\": true.")
_r("ORT-DKR-006", "docker", "high",
   "Docker seccomp-profile unconfined",
   "CWE-250", "T1611",
   "All containers run without seccomp by default.",
   "Remove the override.")
_r("ORT-DKR-007", "docker", "low",
   "Docker allow-nondistributable-artifacts set",
   "CWE-345", "T1525",
   "Foreign layers are pushed/pulled from listed registries without the usual URL restrictions.",
   "Remove unless strictly needed.")
_r("ORT-DKR-008", "docker", "medium",
   "daemon.json cannot be parsed",
   "CWE-20", "T1562.001",
   "Docker will fail to start; emergency edits tend to weaken config.",
   "Validate with `dockerd --validate`.")
_r("ORT-DKR-009", "docker", "medium",
   "daemon.json is group/world-writable",
   "CWE-732", "T1222.002",
   "Local users can expose the Docker API or add insecure registries.",
   "chown root:root; chmod 0644.")

# ── Auth files ────────────────────────────────────────────────
_r("ORT-AUT-001", "auth", "high",
   "Plaintext base64 basic-auth credential in auth file",
   "CWE-256", "T1552.001",
   "'auth' values are base64(user:password) — trivially reversible.",
   "Use a credential helper (credsStore/credHelpers: secretservice, pass, "
   "ecr-login, gcloud) and `podman logout`/`docker logout` to purge.")
_r("ORT-AUT-002", "auth", "medium",
   "No credsStore / credHelpers configured",
   "CWE-522", "T1552.001",
   "Without a credential helper, logins are written in plaintext.",
   "Configure \"credsStore\": \"secretservice\" or \"pass\".")
_r("ORT-AUT-003", "auth", "high",
   "Auth file is group/world-readable",
   "CWE-732", "T1552.001",
   "Any local user can read registry credentials.",
   "chmod 0600 the auth file (and 0700 its directory).")
_r("ORT-AUT-004", "auth", "high",
   "Identity/registry token stored in auth file",
   "CWE-256", "T1528",
   "identitytoken/registrytoken refresh tokens grant long-lived access.",
   "Use a credential helper; rotate exposed tokens.")
_r("ORT-AUT-005", "auth", "medium",
   "Credentials stored for an http:// registry",
   "CWE-523", "T1040",
   "Credentials are sent in clear to the registry.",
   "Move the registry to HTTPS and rotate the credential.")
_r("ORT-AUT-006", "auth", "low",
   "Auth file cannot be parsed",
   "CWE-20", "T1552.001",
   "Corrupt auth file; tools may rewrite it unexpectedly.",
   "Recreate with `podman login`.")
_r("ORT-AUT-007", "auth", "medium",
   "Weak / default registry password",
   "CWE-521", "T1110.001",
   "Decoded credential uses a trivially guessable password.",
   "Rotate to a strong unique token.")
_r("ORT-AUT-008", "auth", "medium",
   "Wildcard / broad auth scope",
   "CWE-522", "T1552.001",
   "An auth entry for a bare domain (e.g. 'docker.io' vs a namespace) shares "
   "one credential with every repository on that registry.",
   "Use namespace-scoped auth keys (registry/namespace) where supported.")

# ── General ───────────────────────────────────────────────────
_r("ORT-GEN-001", "general", "medium",
   "Trust configuration file not owned by root",
   "CWE-283", "T1222.002",
   "System-wide trust files should be root-owned.",
   "chown root:root the file.")
_r("ORT-GEN-002", "general", "info",
   "No container engine configuration found",
   "CWE-0", "T1525",
   "Nothing to audit under the given root.",
   "Point --root at a filesystem that contains container engine config.")
_r("ORT-GEN-003", "general", "low",
   "File too large / unreadable, skipped",
   "CWE-20", "T1562.001",
   "The file could not be read within limits.",
   "Check permissions or raise max_file_kb.")
