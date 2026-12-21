#!/usr/bin/env python3
"""
Pure-Python detection logic for developer-workstation credential hunting.

Finds cleartext developer tokens and saved access left behind on Windows
workstations: gh CLI ``hosts.yml``, ``.git-credentials``, ``.npmrc``, ``.netrc``,
``.env`` files, cloud CLI credentials (AWS/Azure/gcloud), Kubernetes and Docker
configs, ``.pypirc``, SSH private keys, ``.vault-token``, shell history and
credential-bearing git config URLs. Secret values are always masked in findings.

This file has no third-party dependencies and no NetExec imports, so it can be
unit-tested offline against a local directory (see ``python3 detector.py fixtures/``).

Findings are plain dicts:
    {
        "rule":     stable rule identifier (e.g. "gh_hosts_yml"),
        "severity": "high" | "medium" | "low" | "info",
        "path":     path of the offending file (as given, backslashes normalised),
        "reason":   human readable explanation,
        "line":     1-based line number or None,
        "snippet":  short, truncated excerpt or None,
    }
"""

from __future__ import annotations

import json  # noqa: F401  (kept for callers/tests that parse fixture JSON)
import os
import re
import sys

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Directory names never descended into (noise / huge / third-party).
SKIP_DIR_NAMES = {
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "site-packages",
}

#: Path segments (normalised, forward slashes) skipped inside .git.
SKIP_GIT_SEGMENTS = {
    ".git/objects",
    ".git/lfs",
    ".git/logs",
    ".git/refs",
    ".git/info",
    ".git/branches",
}

#: Files that are never worth inspecting.
SKIP_FILENAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "npm-shrinkwrap.json",
}

#: Extensions skipped by the optional generic token-prefix sweep (binary noise).
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff",
    ".zip", ".7z", ".rar", ".gz", ".tgz", ".bz2", ".xz", ".tar", ".cab", ".zst",
    ".exe", ".dll", ".sys", ".msi", ".so", ".dylib", ".bin", ".class", ".pyc",
    ".pyo", ".o", ".obj", ".lib", ".a",
    ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".mp3", ".wav", ".flac", ".ogg",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".db", ".sqlite", ".sqlite3", ".mdb", ".ldf", ".mdf",
    ".iso", ".vhd", ".vhdx", ".vmdk", ".img",
}

#: Credential-bearing file patterns.
GH_HOSTS_TOKEN_RE = re.compile(r"oauth_token\s*:\s*[\"']?([A-Za-z0-9_\-\.]+)[\"']?")
GIT_CREDENTIALS_RE = re.compile(r"https?://([^:@/\s]+):([^@/\s]+)@([^\s/'\"<>]+)")
NPMRC_TOKEN_RE = re.compile(r"(?:_authToken|_auth)\s*=\s*[\"']?([A-Za-z0-9_\-\.%+/=]{8,})")
NETRC_PASSWORD_RE = re.compile(r"^\s*password\s+(\S+)\s*$", re.MULTILINE)
ENV_GH_TOKEN_RE = re.compile(
    r"^\s*(?:export\s+)?(GITHUB_TOKEN|GH_TOKEN|GITHUB_ENTERPRISE_TOKEN|GH_ENTERPRISE_TOKEN)\s*[=:]\s*[\"']?([A-Za-z0-9_\-\.]{8,})",
    re.MULTILINE,
)
AWS_ACCESS_KEY_RE = re.compile(r"(?mi)^\s*aws_access_key_id\s*=\s*[\"']?([^\s\"'#]+)")
AWS_SECRET_KEY_RE = re.compile(r"(?mi)^\s*aws_secret_access_key\s*=\s*[\"']?([^\s\"'#]+)")
AZURE_FIELD_RE = re.compile(r'"(accessToken|refreshToken|secret)"\s*:\s*"((?:[^"\\]|\\.){6,})"')
GCLOUD_FIELD_RE = re.compile(r'"(client_secret|refresh_token)"\s*:\s*"((?:[^"\\]|\\.){6,})"')
KUBE_TOKEN_RE = re.compile(r"^\s*(?:-\s*)?token\s*:\s*(.+?)\s*$")
KUBE_DATA_RE = re.compile(r"^\s*(?:-\s*)?(client-key-data|client-certificate-data)\s*:\s*(.+?)\s*$")
DOCKER_AUTH_RE = re.compile(r'(?i)"(auth|identitytoken)"\s*:\s*"([^"]{4,})"')
PYPI_PASSWORD_RE = re.compile(r"(?mi)^\s*password\s*=\s*[\"']?([^\s\"'#]+)")
SSH_KEY_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+PRIVATE KEY)-----")
PPK_RE = re.compile(r"(?mi)^PuTTY-User-Key-File-\d+:\s*(\S+)")

#: Token-like strings searched in shell history (label, regex, capture group).
HISTORY_TOKEN_PATTERNS = [
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), 0),
    ("ghp_", re.compile(r"ghp_[A-Za-z0-9]{20,}"), 0),
    ("gho_", re.compile(r"gho_[A-Za-z0-9]{20,}"), 0),
    ("glpat-", re.compile(r"glpat-[A-Za-z0-9_\-]{16,}"), 0),
    ("npm_", re.compile(r"npm_[A-Za-z0-9]{20,}"), 0),
    ("aws_akid", re.compile(r"AKIA[0-9A-Z]{16}"), 0),
    ("bearer", re.compile(r"Bearer\s+([A-Za-z0-9_\-\.]{16,})"), 1),
]

#: Common token prefixes swept by the optional generic ``token_in_file`` rule.
GENERIC_TOKEN_PATTERNS = [
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), 0),
    ("ghp_", re.compile(r"ghp_[A-Za-z0-9]{20,}"), 0),
    ("gho_", re.compile(r"gho_[A-Za-z0-9]{20,}"), 0),
    ("glpat-", re.compile(r"glpat-[A-Za-z0-9_\-]{16,}"), 0),
    ("npm_", re.compile(r"npm_[A-Za-z0-9]{20,}"), 0),
    ("aws_akid", re.compile(r"AKIA[0-9A-Z]{16}"), 0),
    ("slack", re.compile(r"xoxb-[A-Za-z0-9\-]{10,}"), 0),
]

#: Placeholder values that should not be reported as live credentials.
PLACEHOLDER_VALUES = {
    "", "null", "none", "nil", "true", "false", "undefined", "~",
    "changeme", "example", "placeholder", "redacted",
}

MAX_SNIPPET = 160


def mask_secret(secret: str) -> str:
    """Never emit a full credential — show a short prefix plus length."""
    s = str(secret)
    if len(s) <= 6:
        return "***"
    return f"{s[:4]}…({len(s)} chars)"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def normalize_path(path: str) -> str:
    """Normalise Windows backslashes and repeated separators to forward slashes."""
    p = str(path).replace("\\", "/")
    while "//" in p:
        p = p.replace("//", "/")
    return p


def basename(path: str) -> str:
    return normalize_path(path).rstrip("/").rsplit("/", 1)[-1]


def _path_parts(norm: str):
    return [p for p in norm.split("/") if p]


def _snippet(value: str) -> str:
    value = " ".join(str(value).split())
    if len(value) > MAX_SNIPPET:
        return value[:MAX_SNIPPET] + "..."
    return value


def _finding(rule, severity, path, reason, line=None, snippet=None):
    return {
        "rule": rule,
        "severity": severity,
        "path": normalize_path(path),
        "reason": reason,
        "line": line,
        "snippet": _snippet(snippet) if snippet else None,
    }


def _line_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _valid_secret(value: str, min_len: int = 4) -> bool:
    v = str(value).strip()
    if len(v) < min_len:
        return False
    if v.lower() in PLACEHOLDER_VALUES:
        return False
    return True


def decode_bytes(data: bytes) -> str:
    """Decode file bytes, handling UTF-8/UTF-16 BOMs and fallback to latin-1-ish replace."""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16", errors="replace")
        except Exception:
            pass
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    # Heuristic: NUL bytes interleaved -> UTF-16LE (common for Windows files).
    if len(data) >= 4 and data.count(b"\x00") > len(data) // 8:
        try:
            return data.decode("utf-16-le", errors="replace")
        except Exception:
            pass
    return data.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Path classification
# ---------------------------------------------------------------------------

def is_gh_hosts(norm: str) -> bool:
    name = basename(norm)
    return name == "hosts.yml" and (
        "github cli" in norm
        or norm.endswith("gh/hosts.yml")
        or "/.config/gh/" in f"/{norm}"
    )


def is_aws_credentials(norm: str) -> bool:
    parts = _path_parts(norm)
    return bool(parts) and parts[-1] == "credentials" and ".aws" in parts[:-1]


def is_azure_credentials(norm: str) -> bool:
    parts = _path_parts(norm)
    if not parts:
        return False
    name = parts[-1]
    if name == "azureprofile.json":
        return True
    return name in ("accesstokens.json", "msal_token_cache.json") and ".azure" in parts[:-1]


def is_kube_config(norm: str) -> bool:
    parts = _path_parts(norm)
    return bool(parts) and parts[-1] == "config" and ".kube" in parts[:-1]


def is_docker_config(norm: str) -> bool:
    parts = _path_parts(norm)
    return bool(parts) and parts[-1] == "config.json" and ".docker" in parts[:-1]


def is_gitconfig(norm: str) -> bool:
    parts = _path_parts(norm)
    if not parts:
        return False
    if parts[-1] == ".gitconfig":
        return True
    return parts[-1] == "config" and len(parts) >= 2 and parts[-2] == ".git"


def is_ssh_key_file(norm: str) -> bool:
    name = basename(norm)
    if name in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"):
        return True
    return os.path.splitext(name)[1] in (".pem", ".ppk")


def _is_binary_name(name: str) -> bool:
    return os.path.splitext(name)[1] in BINARY_EXTS


def should_inspect(path: str, scan_token_prefixes: bool = False) -> bool:
    """Return True if a file path is a candidate for one of the detection rules."""
    norm = normalize_path(path).lower()
    parts = _path_parts(norm)
    if not parts:
        return False
    name = parts[-1]

    if name in SKIP_FILENAMES:
        return False
    if any(p in SKIP_DIR_NAMES for p in parts[:-1]):
        return False
    if any(seg in norm for seg in SKIP_GIT_SEGMENTS):
        return False

    if (
        is_gh_hosts(norm)
        or is_aws_credentials(norm)
        or is_azure_credentials(norm)
        or is_kube_config(norm)
        or is_docker_config(norm)
        or is_gitconfig(norm)
        or is_ssh_key_file(norm)
    ):
        return True

    if name in (
        ".git-credentials",
        ".npmrc",
        ".netrc",
        "_netrc",
        ".pypirc",
        ".vault-token",
        "consolehost_history.txt",
        ".bash_history",
        ".zsh_history",
        "application_default_credentials.json",
    ):
        return True

    if name == ".env" or name.startswith(".env."):
        return True

    if scan_token_prefixes and not _is_binary_name(name):
        return True
    return False


# ---------------------------------------------------------------------------
# Rule implementations
# ---------------------------------------------------------------------------

def detect_gh_hosts_yml(path: str, text: str):
    """Rule: gh CLI hosts.yml containing a plaintext oauth_token (host or user level)."""
    findings = []
    tokens = [t for t in GH_HOSTS_TOKEN_RE.findall(text) if _valid_secret(t, 8)]
    if tokens:
        uniq = list(dict.fromkeys(tokens))
        masked = ", ".join(mask_secret(t) for t in uniq[:3])
        findings.append(_finding(
            "gh_hosts_yml", "high", path,
            f"GitHub CLI hosts.yml exposes {len(uniq)} plaintext OAuth token(s): {masked}",
        ))
    return findings


def detect_git_credentials(path: str, text: str):
    """Rule: .git-credentials with embedded username:token@host."""
    findings = []
    matches = [m for m in GIT_CREDENTIALS_RE.findall(text) if _valid_secret(m[1], 4)]
    if matches:
        masked = ", ".join(f"{u}:{mask_secret(p)}@{h}" for u, p, h in matches[:3])
        findings.append(_finding(
            "git_credentials", "high", path,
            f"Plaintext git credentials: {masked}",
        ))
    return findings


def detect_npmrc_token(path: str, text: str):
    """Rule: .npmrc with an _authToken / _auth value."""
    findings = []
    tokens = [t for t in NPMRC_TOKEN_RE.findall(text) if _valid_secret(t, 8)]
    if tokens:
        masked = ", ".join(mask_secret(t) for t in list(dict.fromkeys(tokens))[:3])
        findings.append(_finding(
            "npmrc_token", "high", path,
            f"npm registry auth token in .npmrc: {masked}",
        ))
    return findings


def detect_netrc(path: str, text: str):
    """Rule: .netrc / _netrc with plaintext password."""
    findings = []
    passwords = [p for p in NETRC_PASSWORD_RE.findall(text) if _valid_secret(p, 4)]
    if passwords:
        masked = ", ".join(mask_secret(p) for p in list(dict.fromkeys(passwords))[:3])
        findings.append(_finding(
            "netrc_credentials", "high", path,
            f"Plaintext .netrc password(s): {masked}",
        ))
    return findings


def detect_env_gh_token(path: str, text: str):
    """Rule: .env / .env.* containing GITHUB_TOKEN / GH_TOKEN / enterprise variants."""
    findings = []
    matches = [(n, v) for n, v in ENV_GH_TOKEN_RE.findall(text) if _valid_secret(v, 8)]
    if matches:
        names = sorted({m[0] for m in matches})
        masked = ", ".join(f"{n}={mask_secret(v)}" for n, v in matches[:3])
        findings.append(_finding(
            "env_github_token", "high", path,
            f"GitHub token in env file ({', '.join(names)}): {masked}",
        ))
    return findings


def detect_aws_credentials(path: str, text: str):
    """Rule: .aws/credentials with aws_access_key_id + aws_secret_access_key."""
    findings = []
    keys = [k for k in AWS_ACCESS_KEY_RE.findall(text) if _valid_secret(k, 8)]
    secrets = [s for s in AWS_SECRET_KEY_RE.findall(text) if _valid_secret(s, 8)]
    if keys and secrets:
        masked = f"aws_access_key_id={mask_secret(keys[0])}, aws_secret_access_key={mask_secret(secrets[0])}"
        findings.append(_finding(
            "aws_credentials", "high", path,
            f"AWS access key pair in credentials file: {masked}",
        ))
    return findings


def detect_azure_credentials(path: str, text: str):
    """Rule: Azure CLI / MSAL token cache exposing accessToken / refreshToken / secret."""
    findings = []
    matches = [(f, v) for f, v in AZURE_FIELD_RE.findall(text) if _valid_secret(v, 6)]
    if matches:
        fields = sorted({m[0] for m in matches})
        uniq = list(dict.fromkeys(matches))
        masked = ", ".join(f"{f}={mask_secret(v)}" for f, v in uniq[:3])
        findings.append(_finding(
            "azure_credentials", "high", path,
            f"Azure credential material ({', '.join(fields)}): {masked}",
        ))
    return findings


def detect_gcloud_credentials(path: str, text: str):
    """Rule: gcloud application_default_credentials.json with client_secret / refresh_token."""
    findings = []
    matches = [(f, v) for f, v in GCLOUD_FIELD_RE.findall(text) if _valid_secret(v, 6)]
    if matches:
        fields = sorted({m[0] for m in matches})
        uniq = list(dict.fromkeys(matches))
        masked = ", ".join(f"{f}={mask_secret(v)}" for f, v in uniq[:3])
        findings.append(_finding(
            "gcloud_credentials", "high", path,
            f"gcloud application default credentials ({', '.join(fields)}): {masked}",
        ))
    return findings


def detect_kube_config(path: str, text: str):
    """Rule: .kube/config with a bearer token or embedded client key/cert data."""
    findings = []
    tokens = []
    data_fields = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = KUBE_TOKEN_RE.match(raw)
        if m:
            value = m.group(1).strip().strip("\"'")
            if _valid_secret(value, 8):
                tokens.append((idx, value))
            continue
        m = KUBE_DATA_RE.match(raw)
        if m:
            value = m.group(2).strip().strip("\"'")
            if _valid_secret(value, 8):
                data_fields.append((idx, m.group(1), value))
    if tokens or data_fields:
        parts = []
        if tokens:
            parts.append("token=" + ", ".join(mask_secret(v) for _, v in tokens[:3]))
        for _, field, value in data_fields[:3]:
            parts.append(f"{field}={mask_secret(value)}")
        line = min([i for i, _ in tokens] + [i for i, _, _ in data_fields])
        findings.append(_finding(
            "kube_config", "high", path,
            "Kubernetes kubeconfig contains embedded credentials: " + "; ".join(parts),
            line=line,
        ))
    return findings


def detect_docker_config(path: str, text: str):
    """Rule: .docker/config.json with an auth base64 blob or identitytoken."""
    findings = []
    matches = [(f, v) for f, v in DOCKER_AUTH_RE.findall(text) if _valid_secret(v, 4)]
    if matches:
        fields = sorted({m[0].lower() for m in matches})
        uniq = list(dict.fromkeys(matches))
        masked = ", ".join(f"{f.lower()}={mask_secret(v)}" for f, v in uniq[:3])
        findings.append(_finding(
            "docker_config", "high", path,
            f"Docker registry credentials ({', '.join(fields)}): {masked}",
        ))
    return findings


def detect_pypirc(path: str, text: str):
    """Rule: .pypirc with a plaintext password."""
    findings = []
    passwords = [p for p in PYPI_PASSWORD_RE.findall(text) if _valid_secret(p, 4)]
    if passwords:
        masked = ", ".join(mask_secret(p) for p in list(dict.fromkeys(passwords))[:3])
        findings.append(_finding(
            "pypirc_token", "high", path,
            f"PyPI password/token in .pypirc: {masked}",
        ))
    return findings


def detect_ssh_private_key(path: str, text: str):
    """Rule: private key material (PEM/OpenSSH/PuTTY). Reports key type only."""
    findings = []
    m = SSH_KEY_RE.search(text)
    if m:
        key_type = m.group(1).strip()
        line = _line_at(text, m.start())
        findings.append(_finding(
            "ssh_private_key", "high", path,
            f"Private key material present ({key_type}); key content not emitted",
            line=line,
        ))
        return findings
    m = PPK_RE.search(text)
    if m and basename(path).lower().endswith(".ppk"):
        line = _line_at(text, m.start())
        findings.append(_finding(
            "ssh_private_key", "high", path,
            f"PuTTY private key present ({m.group(1)}); key content not emitted",
            line=line,
        ))
    return findings


def detect_vault_token(path: str, text: str):
    """Rule: non-empty .vault-token file."""
    findings = []
    token = text.strip().splitlines()[0].strip() if text.strip() else ""
    if _valid_secret(token, 4):
        findings.append(_finding(
            "vault_token", "high", path,
            f"HashiCorp Vault token in .vault-token: {mask_secret(token)}",
            line=1,
        ))
    return findings


def _find_tokens(text: str, patterns):
    """Return sorted, de-duplicated (line_no, label, secret) matches."""
    hits = []
    for label, rx, grp in patterns:
        for m in rx.finditer(text):
            try:
                secret = m.group(grp)
            except IndexError:
                continue
            if not _valid_secret(secret, 8):
                continue
            hits.append((_line_at(text, m.start()), label, secret))
    hits.sort(key=lambda t: (t[0], t[1]))
    seen = set()
    out = []
    for line_no, label, secret in hits:
        key = (line_no, label, secret)
        if key in seen:
            continue
        seen.add(key)
        out.append((line_no, label, secret))
    return out


def detect_shell_history_token(path: str, text: str):
    """Rule: shell history line containing a token-like string."""
    findings = []
    hits = _find_tokens(text, HISTORY_TOKEN_PATTERNS)
    if hits:
        uniq = []
        seen_secret = set()
        for line_no, label, secret in hits:
            if secret in seen_secret:
                continue
            seen_secret.add(secret)
            uniq.append((line_no, label, secret))
            if len(uniq) >= 5:
                break
        lines = ", ".join(str(h[0]) for h in uniq)
        masked = ", ".join(f"{label}={mask_secret(secret)}" for _, label, secret in uniq[:3])
        findings.append(_finding(
            "shell_history_token", "high", path,
            f"Shell history contains token-like string(s) at line(s) {lines}: {masked}",
            line=uniq[0][0],
        ))
    return findings


def detect_gitconfig_token(path: str, text: str):
    """Rule: .gitconfig / .git/config URL containing user:token@host."""
    findings = []
    matches = [m for m in GIT_CREDENTIALS_RE.findall(text) if _valid_secret(m[1], 4)]
    if matches:
        masked = ", ".join(f"{u}:{mask_secret(p)}@{h}" for u, p, h in matches[:3])
        findings.append(_finding(
            "gitconfig_token", "high", path,
            f"Credential-bearing URL in git config: {masked}",
        ))
    return findings


def detect_token_prefixes(path: str, text: str):
    """Optional low-severity sweep for common token prefixes in arbitrary files."""
    if len(text) > 1024 * 1024:
        return []
    hits = _find_tokens(text, GENERIC_TOKEN_PATTERNS)
    if not hits:
        return []
    uniq = []
    seen_secret = set()
    for line_no, label, secret in hits:
        if secret in seen_secret:
            continue
        seen_secret.add(secret)
        uniq.append((line_no, label, secret))
        if len(uniq) >= 5:
            break
    lines = ", ".join(str(h[0]) for h in uniq)
    masked = ", ".join(f"{label}={mask_secret(secret)}" for _, label, secret in uniq[:3])
    return [_finding(
        "token_in_file", "low", path,
        f"Token-like string(s) at line(s) {lines}: {masked}",
        line=uniq[0][0],
    )]


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

def scan_content(path: str, text: str, scan_token_prefixes: bool = False):
    """Run all applicable rules against already-read file content."""
    findings = []
    norm = normalize_path(path).lower()
    name = basename(norm)
    parts = _path_parts(norm)

    if is_gh_hosts(norm):
        findings.extend(detect_gh_hosts_yml(path, text))
    if name == ".git-credentials":
        findings.extend(detect_git_credentials(path, text))
    if name == ".npmrc":
        findings.extend(detect_npmrc_token(path, text))
    if name in (".netrc", "_netrc"):
        findings.extend(detect_netrc(path, text))
    if name == ".env" or name.startswith(".env."):
        findings.extend(detect_env_gh_token(path, text))
    if is_aws_credentials(norm):
        findings.extend(detect_aws_credentials(path, text))
    if is_azure_credentials(norm):
        findings.extend(detect_azure_credentials(path, text))
    if name == "application_default_credentials.json":
        findings.extend(detect_gcloud_credentials(path, text))
    if is_kube_config(norm):
        findings.extend(detect_kube_config(path, text))
    if is_docker_config(norm):
        findings.extend(detect_docker_config(path, text))
    if name == ".pypirc":
        findings.extend(detect_pypirc(path, text))
    if is_ssh_key_file(norm):
        findings.extend(detect_ssh_private_key(path, text))
    if name == ".vault-token":
        findings.extend(detect_vault_token(path, text))
    if name in ("consolehost_history.txt", ".bash_history", ".zsh_history"):
        findings.extend(detect_shell_history_token(path, text))
    if is_gitconfig(norm):
        findings.extend(detect_gitconfig_token(path, text))

    if scan_token_prefixes and not findings:
        findings.extend(detect_token_prefixes(path, text))
    return findings


def scan_file(path: str, max_size: int = 2 * 1024 * 1024, scan_token_prefixes: bool = False):
    """Read and scan a single local file, respecting ``max_size``."""
    try:
        st = os.stat(path)
    except OSError:
        return []
    if st.st_size > max_size:
        return []
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_size + 1)
    except OSError:
        return []
    if len(data) > max_size:
        return []
    return scan_content(path, decode_bytes(data), scan_token_prefixes=scan_token_prefixes)


def scan_directory(
    root: str,
    max_depth: int = 6,
    max_size: int = 2 * 1024 * 1024,
    max_files: int = 2000,
    scan_token_prefixes: bool = False,
):
    """Walk a local directory and return findings plus scan statistics."""
    findings = []
    stats = {"files_scanned": 0, "files_skipped_size": 0, "files_skipped_cap": 0, "errors": []}
    root = os.path.abspath(root)

    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        depth = 0 if rel_dir == "." else rel_dir.count(os.sep) + 1
        norm_rel = normalize_path(rel_dir).lower()

        # Prune skipped / too-deep directories.
        pruned = []
        for d in sorted(dirnames):
            if d.lower() in SKIP_DIR_NAMES:
                continue
            child_rel = (norm_rel + "/" + d.lower()).lstrip("/")
            if any(seg in child_rel for seg in SKIP_GIT_SEGMENTS):
                continue
            if depth + 1 > max_depth:
                continue
            pruned.append(d)
        dirnames[:] = pruned

        for fname in sorted(filenames):
            rel_path = fname if rel_dir == "." else os.path.join(rel_dir, fname)
            if not should_inspect(rel_path, scan_token_prefixes=scan_token_prefixes):
                continue
            if stats["files_scanned"] >= max_files:
                stats["files_skipped_cap"] += 1
                continue
            full = os.path.join(dirpath, fname)
            try:
                size = os.path.getsize(full)
            except OSError as exc:
                stats["errors"].append(f"{rel_path}: {exc}")
                continue
            if size > max_size:
                stats["files_skipped_size"] += 1
                continue
            stats["files_scanned"] += 1
            findings.extend(scan_file(full, max_size=max_size, scan_token_prefixes=scan_token_prefixes))
    # Normalise displayed paths to be relative to the scanned root.
    for f in findings:
        try:
            f["path"] = normalize_path(os.path.relpath(os.path.join(root, f["path"]), root))
        except Exception:
            pass
    return {"findings": findings, "stats": stats}


# ---------------------------------------------------------------------------
# CLI / self-test
# ---------------------------------------------------------------------------

EXPECTED_MALICIOUS_RULES = {
    "gh_hosts_yml",
    "git_credentials",
    "npmrc_token",
    "netrc_credentials",
    "env_github_token",
    "aws_credentials",
    "azure_credentials",
    "gcloud_credentials",
    "kube_config",
    "docker_config",
    "pypirc_token",
    "ssh_private_key",
    "vault_token",
    "shell_history_token",
    "gitconfig_token",
}


def _print_findings(findings):
    for f in findings:
        line = f" line {f['line']}" if f.get("line") else ""
        print(f"  [{f['severity'].upper():6}] {f['rule']:22} {f['path']}{line}")
        print(f"           {f['reason']}")


def _self_test(root):
    benign_dir = os.path.join(root, "benign")
    malicious_dir = os.path.join(root, "malicious")

    if not os.path.isdir(benign_dir) or not os.path.isdir(malicious_dir):
        print("Not a fixture tree (expected benign/ and malicious/); printing raw scan instead.")
        result = scan_directory(root)
        _print_findings(result["findings"])
        print(f"\nScanned {result['stats']['files_scanned']} files, {len(result['findings'])} finding(s).")
        return 0 if result["findings"] else 1

    mal = scan_directory(malicious_dir)
    ben = scan_directory(benign_dir)

    print("=== malicious/ ===")
    _print_findings(mal["findings"])
    print(f"Scanned {mal['stats']['files_scanned']} files, {len(mal['findings'])} finding(s).\n")

    print("=== benign/ ===")
    _print_findings(ben["findings"])
    print(f"Scanned {ben['stats']['files_scanned']} files, {len(ben['findings'])} finding(s).\n")

    found_rules = {f["rule"] for f in mal["findings"]}
    missing = EXPECTED_MALICIOUS_RULES - found_rules
    benign_hits = ben["findings"]

    ok = True
    if missing:
        print(f"FAIL: missing expected rules in malicious/: {sorted(missing)}")
        ok = False
    if benign_hits:
        print(f"FAIL: benign/ produced {len(benign_hits)} unexpected finding(s)")
        ok = False
    if ok:
        print(f"PASS: all {len(EXPECTED_MALICIOUS_RULES)} expected rules detected; benign/ clean.")
    return 0 if ok else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: detector.py <directory>")
        return 2
    root = argv[0]
    if os.path.basename(os.path.normpath(root)).lower() == "fixtures":
        return _self_test(root)
    result = scan_directory(root)
    _print_findings(result["findings"])
    print(f"\nScanned {result['stats']['files_scanned']} files, {len(result['findings'])} finding(s).")
    return 0 if result["findings"] else 1


if __name__ == "__main__":
    sys.exit(main())
