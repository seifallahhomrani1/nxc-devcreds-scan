#!/usr/bin/env python3
"""
Pure-Python detection logic for "Contagious Interview" (DPRK/Lazarus fake-job-interview)
repository payload artifacts.

This file has no third-party dependencies and no NetExec imports, so it can be unit-tested
offline against a local directory (see ``python3 detector.py fixtures/``).

Findings are plain dicts:
    {
        "rule":     stable rule identifier (e.g. "tasks_folderopen"),
        "severity": "high" | "medium" | "low" | "info",
        "path":     path of the offending file (as given, backslashes normalised),
        "reason":   human readable explanation,
        "line":     1-based line number or None,
        "snippet":  short, truncated excerpt or None,
    }
"""

from __future__ import annotations

import json
import os
import re
import sys

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: Extensions whose contents are inspected for whitespace hiding / bidi / JS obfuscation.
SOURCE_EXTS = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".py", ".ps1", ".psm1", ".psd1",
    ".sh", ".bash", ".zsh",
    ".bat", ".cmd", ".vbs", ".vbe", ".wsf",
    ".html", ".htm", ".php", ".rb", ".go", ".rs",
    ".java", ".cs", ".lua", ".pl",
}

#: JavaScript-family extensions that may carry Obfuscator.io-style output.
JS_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}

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

#: Commands that indicate remote download / shell execution in a task, hook or script.
SUSPICIOUS_CMD_RE = re.compile(
    r"(?i)(?:"
    r"\bcurl(?:\.exe)?\b"
    r"|\bwget(?:\.exe)?\b"
    r"|\bpowershell(?:\.exe)?\b"
    r"|\bpwsh(?:\.exe)?\b"
    r"|\bcmd(?:\.exe)?\b"
    r"|\bcertutil(?:\.exe)?\b"
    r"|\bbitsadmin(?:\.exe)?\b"
    r"|\bmshta(?:\.exe)?\b"
    r"|\bInvoke-Expression\b"
    r"|\biex\b"
    r"|\bInvoke-WebRequest\b"
    r"|\bDownloadString\b"
    r"|\bDownloadFile\b"
    r"|\bFromBase64String\b"
    r"|\bnode\s+-e\b"
    r"|\bpython\d?\s+-c\b"
    r"|\bbase64\s+(?:-d|--decode)\b"
    r"|/dev/tcp/"
    r"|\bnc\s+-[a-z]*e\b"
    r")"
)

#: Characters used for Trojan-Source style bidirectional text spoofing.
BIDI_CHARS = "‪‫‬‭‮⁦⁧⁨⁩"
BIDI_RE = re.compile("[" + re.escape(BIDI_CHARS) + "]")

#: A run of 100+ spaces/tabs between code on the same line (payload pushed
#: off-screen to the right of existing code). Leading indentation alone is not
#: flagged — legitimate code can be deeply indented.
WHITESPACE_RUN_RE = re.compile(r"\S[ \t]{100,}\S")
#: Leading 100+ space/tab run followed by code that looks like a payload.
WHITESPACE_LEAD_SUSP_RE = re.compile(
    r"^[ \t]{100,}.*(?:curl|wget|powershell|cmd\.exe|node\s|eval|https?://|base64|exec\s*\()",
    re.IGNORECASE,
)

#: Long base64-ish blob (>= 100 chars) and long percent-encoded blob.
BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{100,}={0,2}")
PERCENT_BLOB_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){20,}")

#: Obfuscator.io markers.
OBF_IDENT_RE = re.compile(r"\b_0x[0-9a-fA-F]{3,}\b")
# Decoder calls `_0xabc123(0x1a2)` and string-array lookups `_0xabc123[0x1a2]`.
OBF_HEX_INDEX_RE = re.compile(r"_0x[0-9a-fA-F]{3,}\s*[\(\[]\s*0x[0-9a-fA-F]+\s*[\)\]]")
OBF_STRING_ARRAY_RE = re.compile(r"_0x[0-9a-fA-F]{3,}\s*=\s*\[")

#: Scripts keys in package.json that run automatically on install / prepare.
PACKAGE_LIFECYCLE_KEYS = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly")

#: Credential-bearing files (gh CLI hosts.yml, git/npm/netrc credentials, env files).
GH_HOSTS_TOKEN_RE = re.compile(r"oauth_token:\s*[\"']?([A-Za-z0-9_\-\.]+)[\"']?")
GIT_CREDENTIALS_RE = re.compile(r"https?://([^:@/\s]+):([^@/\s]+)@([^\s/]+)")
NPMRC_TOKEN_RE = re.compile(r"(?:_authToken|_auth)\s*=\s*([A-Za-z0-9_\-\.%+/=]{8,})")
NETRC_PASSWORD_RE = re.compile(r"^\s*password\s+(\S+)\s*$", re.MULTILINE)
ENV_GH_TOKEN_RE = re.compile(
    r"^\s*(?:export\s+)?(GITHUB_TOKEN|GH_TOKEN|GITHUB_ENTERPRISE_TOKEN|GH_ENTERPRISE_TOKEN)\s*[=:]\s*[\"']?([A-Za-z0-9_\-\.]{8,})",
    re.MULTILINE,
)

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


def decode_bytes(data: bytes) -> str:
    """Decode file bytes, handling UTF-8/UTF-16 BOMs and fallback to latin-1-ish replace."""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16", errors="replace")
        except Exception:
            pass
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    # Heuristic: NUL bytes interleaved -> UTF-16LE (common for Windows PowerShell scripts).
    if len(data) >= 4 and data.count(b"\x00") > len(data) // 8:
        try:
            return data.decode("utf-16-le", errors="replace")
        except Exception:
            pass
    return data.decode("utf-8", errors="replace")


def should_inspect(path: str) -> bool:
    """Return True if a file path is a candidate for one of the detection rules."""
    norm = normalize_path(path)
    lower = norm.lower()
    parts = [p for p in lower.split("/") if p]
    if not parts:
        return False
    name = parts[-1]

    if name in SKIP_FILENAMES:
        return False
    if any(p in SKIP_DIR_NAMES for p in parts[:-1]):
        return False
    if any(seg in lower for seg in SKIP_GIT_SEGMENTS):
        return False

    # Git hooks (any file inside .git/hooks, except the stock *.sample files).
    if "/.git/hooks/" in f"/{lower}" and not name.endswith(".sample"):
        return True

    if name == "package.json":
        return True
    if name == "tasks.json":
        return True

    # Credential-bearing files.
    if name == "hosts.yml" and (
        "github cli" in lower or lower.endswith("gh/hosts.yml") or "/.config/gh/" in f"/{lower}"
    ):
        return True
    if name in (".git-credentials", ".npmrc", ".netrc", "_netrc"):
        return True
    if name == ".env" or name.startswith(".env."):
        return True

    ext = os.path.splitext(name)[1]
    if ext == ".svg":
        return True
    if ext in SOURCE_EXTS:
        return True
    return False


# ---------------------------------------------------------------------------
# Rule implementations
# ---------------------------------------------------------------------------

def _walk_json_objects(obj):
    """Yield every dict nested inside a parsed JSON value."""
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from _walk_json_objects(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk_json_objects(item)


def _json_strings(value):
    """Flatten a command/args value into a list of strings."""
    out = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, list):
        for item in value:
            out.extend(_json_strings(item))
    elif isinstance(value, dict):
        for item in value.values():
            out.extend(_json_strings(item))
    return out


def detect_tasks_json(path: str, text: str):
    """Rule: .vscode/tasks.json with runOn=folderOpen and a suspicious command."""
    findings = []
    folder_open = False
    suspicious_cmds = []

    try:
        data = json.loads(text)
    except Exception:
        data = None

    if data is not None:
        for obj in _walk_json_objects(data):
            run_on = None
            if isinstance(obj.get("runOn"), str):
                run_on = obj["runOn"]
            run_options = obj.get("runOptions")
            if isinstance(run_options, dict) and isinstance(run_options.get("runOn"), str):
                run_on = run_options["runOn"]
            if run_on and run_on.lower() == "folderopen":
                folder_open = True
                cmd_parts = []
                for key in ("command", "args", "windows", "linux", "osx"):
                    if key in obj:
                        cmd_parts.extend(_json_strings(obj[key]))
                for cmd in cmd_parts:
                    if SUSPICIOUS_CMD_RE.search(cmd):
                        suspicious_cmds.append(cmd)
    else:
        # Regex fallback for malformed / comment-laden tasks.json.
        folder_open = bool(re.search(r'"runOn"\s*:\s*"folderOpen"', text, re.IGNORECASE))
        if folder_open:
            for m in re.finditer(r'"(?:command|args)"\s*:\s*"((?:[^"\\]|\\.)*)"', text):
                cmd = m.group(1).replace('\\"', '"')
                if SUSPICIOUS_CMD_RE.search(cmd):
                    suspicious_cmds.append(cmd)

    if not folder_open:
        return findings

    if suspicious_cmds:
        unique = list(dict.fromkeys(suspicious_cmds))
        findings.append(_finding(
            "tasks_folderopen", "high", path,
            "VS Code task auto-runs on folder open with suspicious command: " + "; ".join(unique),
            snippet=unique[0],
        ))
    else:
        findings.append(_finding(
            "tasks_folderopen", "low", path,
            "VS Code task auto-runs on folder open (runOn=folderOpen); no suspicious command matched",
        ))
    return findings


def detect_whitespace_and_bidi(path: str, text: str):
    """Rules: whitespace-padded source lines and Unicode bidi override characters."""
    findings = []
    ext = os.path.splitext(basename(path).lower())[1]
    is_source = ext in SOURCE_EXTS

    lines = text.splitlines()
    ws_lines = []
    if is_source:
        for idx, line in enumerate(lines, start=1):
            # Only flag whitespace followed by code (` {100,}\S`). Trailing
            # whitespace after text (formatted tables, padding strings) is
            # benign and caused false positives on legitimate PowerShell code.
            if WHITESPACE_RUN_RE.search(line) or WHITESPACE_LEAD_SUSP_RE.search(line):
                ws_lines.append(idx)
                if len(ws_lines) >= 5:
                    break
    if ws_lines:
        findings.append(_finding(
            "whitespace_padding", "medium", path,
            f"Line(s) {', '.join(str(n) for n in ws_lines)} contain a 100+ space/tab run hiding code past the screen edge",
            line=ws_lines[0],
        ))

    if BIDI_RE.search(text):
        bidi_lines = []
        for idx, line in enumerate(lines, start=1):
            if BIDI_RE.search(line):
                bidi_lines.append(idx)
                if len(bidi_lines) >= 5:
                    break
        findings.append(_finding(
            "bidi_override", "high", path,
            f"Unicode bidirectional override character(s) on line(s) {', '.join(str(n) for n in bidi_lines)} (Trojan Source)",
            line=bidi_lines[0],
        ))
    return findings


def detect_package_json(path: str, text: str):
    """Rule: package.json lifecycle scripts invoking network / shell / base64 commands."""
    findings = []
    scripts = None
    try:
        data = json.loads(text)
        if isinstance(data, dict) and isinstance(data.get("scripts"), dict):
            scripts = data["scripts"]
    except Exception:
        scripts = None

    if scripts is None:
        # Regex fallback.
        scripts = {}
        for m in re.finditer(r'"(preinstall|install|postinstall|prepare|prepublish|prepublishOnly)"\s*:\s*"((?:[^"\\]|\\.)*)"', text):
            scripts[m.group(1)] = m.group(2).replace('\\"', '"')

    for key, value in scripts.items():
        if key not in PACKAGE_LIFECYCLE_KEYS:
            continue
        if isinstance(value, str) and SUSPICIOUS_CMD_RE.search(value):
            findings.append(_finding(
                "package_postinstall", "high", path,
                f'package.json lifecycle script "{key}" contains suspicious command: {value}',
                snippet=value,
            ))
    return findings


def detect_git_hook(path: str, text: str, is_executable=None):
    """Rule: .git/hooks/* hook invoking network or shell commands."""
    norm = normalize_path(path).lower()
    name = basename(norm)
    if "/.git/hooks/" not in f"/{norm}" and not norm.startswith(".git/hooks/"):
        return []
    if name.endswith(".sample"):
        return []
    if is_executable is False:
        return []
    if SUSPICIOUS_CMD_RE.search(text):
        match = SUSPICIOUS_CMD_RE.search(text)
        line_no = text[:match.start()].count("\n") + 1
        return [_finding(
            "git_hook", "high", path,
            f"Git hook '{name}' contains suspicious command: {_snippet(match.group(0))}",
            line=line_no,
            snippet=text.splitlines()[line_no - 1] if line_no - 1 < len(text.splitlines()) else None,
        )]
    return []


def detect_svg(path: str, text: str):
    """Rule: SVG embedding <script> and/or long encoded blobs."""
    findings = []
    has_script = bool(re.search(r"<\s*script\b", text, re.IGNORECASE))
    has_b64 = bool(BASE64_BLOB_RE.search(text))
    has_pct = bool(PERCENT_BLOB_RE.search(text))
    encoded = has_b64 or has_pct

    if has_script and encoded:
        findings.append(_finding(
            "svg_suspicious", "high", path,
            "SVG contains <script> plus a long base64/percent-encoded blob",
        ))
    elif has_script:
        findings.append(_finding(
            "svg_suspicious", "medium", path,
            "SVG contains a <script> element",
        ))
    elif encoded:
        findings.append(_finding(
            "svg_suspicious", "info", path,
            "SVG contains a long base64/percent-encoded blob (no <script> found)",
        ))
    return findings


def detect_js_obfuscator(path: str, text: str):
    """Rule (weak signal): Obfuscator.io-style _0x identifiers with rotated string array."""
    ext = os.path.splitext(basename(path).lower())[1]
    if ext not in JS_EXTS:
        return []
    idents = set(OBF_IDENT_RE.findall(text))
    if len(idents) < 5:
        return []
    hex_indices = OBF_HEX_INDEX_RE.findall(text)
    string_array = OBF_STRING_ARRAY_RE.search(text)
    if len(hex_indices) >= 3 and string_array:
        return [_finding(
            "js_obfuscator", "info", path,
            f"Obfuscator.io-style markers: {len(idents)} _0x identifiers, {len(hex_indices)} hex-index accesses and a string array",
        )]
    return []


def detect_gh_hosts_yml(path: str, text: str):
    """Rule: gh CLI hosts.yml containing a plaintext oauth_token."""
    findings = []
    tokens = GH_HOSTS_TOKEN_RE.findall(text)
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
    matches = GIT_CREDENTIALS_RE.findall(text)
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
    tokens = NPMRC_TOKEN_RE.findall(text)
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
    passwords = NETRC_PASSWORD_RE.findall(text)
    if passwords:
        masked = ", ".join(mask_secret(p) for p in list(dict.fromkeys(passwords))[:3])
        findings.append(_finding(
            "netrc_credentials", "high", path,
            f"Plaintext .netrc password(s): {masked}",
        ))
    return findings


def detect_env_gh_token(path: str, text: str):
    """Rule: .env / .env.* containing GITHUB_TOKEN / GH_TOKEN."""
    findings = []
    matches = ENV_GH_TOKEN_RE.findall(text)
    if matches:
        names = sorted({m[0] for m in matches})
        masked = ", ".join(f"{n}={mask_secret(v)}" for n, v in matches[:3])
        findings.append(_finding(
            "env_github_token", "high", path,
            f"GitHub token in env file ({', '.join(names)}): {masked}",
        ))
    return findings


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

def scan_content(path: str, text: str, is_executable=None):
    """Run all applicable rules against already-read file content."""
    findings = []
    name = basename(path).lower()
    ext = os.path.splitext(name)[1]
    norm = normalize_path(path).lower()

    if name == "tasks.json":
        findings.extend(detect_tasks_json(path, text))
    if name == "package.json":
        findings.extend(detect_package_json(path, text))
    if ext == ".svg":
        findings.extend(detect_svg(path, text))
    if "/.git/hooks/" in f"/{norm}":
        findings.extend(detect_git_hook(path, text, is_executable=is_executable))
    if ext in SOURCE_EXTS:
        findings.extend(detect_whitespace_and_bidi(path, text))
    if ext in JS_EXTS:
        findings.extend(detect_js_obfuscator(path, text))
    if name == "hosts.yml" and (
        "github cli" in norm or norm.endswith("gh/hosts.yml") or "/.config/gh/" in f"/{norm}"
    ):
        findings.extend(detect_gh_hosts_yml(path, text))
    if name == ".git-credentials":
        findings.extend(detect_git_credentials(path, text))
    if name == ".npmrc":
        findings.extend(detect_npmrc_token(path, text))
    if name in (".netrc", "_netrc"):
        findings.extend(detect_netrc(path, text))
    if name == ".env" or name.startswith(".env."):
        findings.extend(detect_env_gh_token(path, text))
    return findings


def scan_file(path: str, max_size: int = 2 * 1024 * 1024, is_executable=None):
    """Read and scan a single local file, respecting ``max_size``."""
    try:
        st = os.stat(path)
    except OSError:
        return []
    if st.st_size > max_size:
        return []
    if is_executable is None:
        is_executable = os.access(path, os.X_OK)
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_size + 1)
    except OSError:
        return []
    if len(data) > max_size:
        return []
    return scan_content(path, decode_bytes(data), is_executable=is_executable)


def scan_directory(root: str, max_depth: int = 6, max_size: int = 2 * 1024 * 1024, max_files: int = 2000):
    """Walk a local directory and return findings plus scan statistics."""
    findings = []
    stats = {"files_scanned": 0, "files_skipped_size": 0, "files_skipped_cap": 0, "errors": []}
    root = os.path.abspath(root)
    root_depth = root.rstrip(os.sep).count(os.sep)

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
            if not should_inspect(rel_path):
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
            findings.extend(scan_file(full, max_size=max_size))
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
    "tasks_folderopen",
    "whitespace_padding",
    "bidi_override",
    "package_postinstall",
    "git_hook",
    "svg_suspicious",
    "js_obfuscator",
    "gh_hosts_yml",
    "git_credentials",
    "npmrc_token",
    "netrc_credentials",
    "env_github_token",
}


def _print_findings(findings):
    for f in findings:
        line = f" line {f['line']}" if f.get("line") else ""
        print(f"  [{f['severity'].upper():6}] {f['rule']:20} {f['path']}{line}")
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
