"""
NetExec SMB module: devcreds_scan

Post-exploitation credential hunter for developer workstations. Scans reachable SMB
shares for cleartext tokens and credentials saved by developer tooling: GitHub CLI
hosts.yml, .git-credentials, .npmrc, .netrc, .env files, cloud CLI credentials
(AWS/Azure/gcloud), kubeconfig, Docker config, .pypirc, SSH private keys,
.vault-token, shell history and credential-bearing git config URLs.

The heavy lifting lives in the sibling ``detector.py`` file (pure Python, no
nxc/impacket imports) so the detection rules can be tested offline against the
``fixtures/`` directory.

Install: copy BOTH ``devcreds_scan.py`` and ``detector.py`` into the NetExec user
modules directory (``~/.nxc/modules/`` or ``$NXC_PATH/modules/``).

Usage:
    nxc smb <target> -u <user> -p <pass> -M devcreds_scan
    nxc smb <target> -u <user> -p <pass> -M devcreds_scan -o DEVCREDS_SCAN_PATH='C$\\Users'
    nxc smb <target> -u <user> -p <pass> -M devcreds_scan -o SCAN_ALL_SHARES=True
"""

import importlib.util
import os

from impacket.nmb import NetBIOSError, NetBIOSTimeout
from impacket.smbconnection import SessionError

from nxc.helpers.misc import CATEGORY


def _load_detector():
    """Load detector.py from the same directory as this module (unique module name)."""
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "detector.py")
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    spec = importlib.util.spec_from_file_location("devcreds_detector", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _parse_bool(value, default=False):
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "y", "on")


class _SizeLimitExceeded(Exception):
    pass


class NXCModule:
    name = "devcreds_scan"
    description = (
        "Hunts cleartext developer tokens/credentials on SMB shares "
        "(gh hosts.yml, .git-credentials, .npmrc, .netrc, .env, AWS/Azure/gcloud, "
        "kubeconfig, Docker, .pypirc, SSH keys, .vault-token, shell history, .gitconfig)"
    )
    supported_protocols = ["smb"]
    category = CATEGORY.ENUMERATION

    def __init__(self):
        self.detector = None
        self.roots = []
        self.explicit_roots = False
        self.scan_all_shares = False
        self.scan_token_prefixes = False
        self.max_depth = 6
        self.max_file_size = 2 * 1024 * 1024
        self.max_files = 2000
        # per-run state (reset in on_login)
        self.files_scanned = 0
        self.files_skipped_size = 0
        self.dirs_scanned = 0
        self.errors = 0
        self.findings_count = 0
        self.cap_reached = False

    def options(self, context, module_options):
        """
        DEVCREDS_SCAN_PATH   Comma-separated roots to scan as SHARE or SHARE\\subdir (Default: C$\\Users)
        SCAN_PATH              Alias for DEVCREDS_SCAN_PATH
        SCAN_ALL_SHARES        Also enumerate and scan every readable disk share root (Default: False)
        SCAN_TOKEN_PREFIXES    Also sweep arbitrary text files <=1 MB for common token prefixes (Default: False)
        MAX_DEPTH              Max directory recursion depth below each root (Default: 6)
        MAX_FILE_SIZE          Max file size in bytes to download and inspect (Default: 2097152 / 2 MB)
        MAX_FILES              Max candidate files to inspect per host (Default: 2000)
        """
        try:
            self.detector = _load_detector()
        except Exception as exc:
            context.log.fail(f"devcreds_scan: cannot load detector.py next to the module: {exc}")
            return False

        raw_path = module_options.get("DEVCREDS_SCAN_PATH", module_options.get("SCAN_PATH", "")).strip()
        self.roots = []
        for part in raw_path.split(","):
            part = part.strip().replace("/", "\\").strip("\\")
            if not part:
                continue
            if "\\" in part:
                share, sub = part.split("\\", 1)
            else:
                share, sub = part, ""
            self.roots.append((share.strip(), sub.strip("\\")))
        self.explicit_roots = bool(self.roots)
        self.scan_all_shares = _parse_bool(module_options.get("SCAN_ALL_SHARES"), False)
        self.scan_token_prefixes = _parse_bool(module_options.get("SCAN_TOKEN_PREFIXES"), False)

        try:
            self.max_depth = int(module_options.get("MAX_DEPTH", 6))
            self.max_file_size = int(module_options.get("MAX_FILE_SIZE", 2 * 1024 * 1024))
            self.max_files = int(module_options.get("MAX_FILES", 2000))
        except (TypeError, ValueError) as exc:
            context.log.fail(f"devcreds_scan: invalid numeric option: {exc}")
            return False
        if self.max_depth < 0 or self.max_file_size <= 0 or self.max_files <= 0:
            context.log.fail("devcreds_scan: MAX_DEPTH must be >= 0, MAX_FILE_SIZE and MAX_FILES must be > 0")
            return False

    # ------------------------------------------------------------------ helpers

    def _list_path(self, context, conn, share, folder):
        pattern = f"{folder.rstrip(chr(92))}\\*" if folder else "*"
        try:
            return conn.listPath(share, pattern)
        except (SessionError, NetBIOSTimeout, NetBIOSError) as exc:
            self.errors += 1
            context.log.debug(f"devcreds_scan: listPath failed on {share}\\{folder}: {exc}")
        except Exception as exc:
            self.errors += 1
            context.log.debug(f"devcreds_scan: listPath unexpected error on {share}\\{folder}: {exc}")
        return None

    def _read_remote(self, context, conn, share, remote_path):
        buf = bytearray()

        def _callback(data):
            if len(buf) + len(data) > self.max_file_size:
                raise _SizeLimitExceeded()
            buf.extend(data)

        try:
            conn.getFile(share, remote_path, _callback)
            return bytes(buf)
        except _SizeLimitExceeded:
            self.files_skipped_size += 1
            context.log.debug(f"devcreds_scan: file exceeded MAX_FILE_SIZE, skipped: {share}\\{remote_path}")
        except (SessionError, NetBIOSTimeout, NetBIOSError) as exc:
            self.errors += 1
            context.log.debug(f"devcreds_scan: getFile failed on {share}\\{remote_path}: {exc}")
        except Exception as exc:
            self.errors += 1
            context.log.debug(f"devcreds_scan: getFile unexpected error on {share}\\{remote_path}: {exc}")
        return None

    def _report(self, context, connection, share, remote_path, finding):
        self.findings_count += 1
        target = f"{connection.host}\\{share}\\{remote_path}"
        line = f" line {finding['line']}" if finding.get("line") else ""
        message = f"[{finding['severity'].upper()}] {finding['rule']} {target}{line}: {finding['reason']}"
        severity = finding.get("severity")
        if severity == "high":
            context.log.highlight(message)
        elif severity == "medium":
            context.log.success(message)
        else:
            context.log.display(message)

    # ------------------------------------------------------------------ walker

    def _walk(self, context, connection, share, folder, depth):
        if self.cap_reached:
            return
        conn = connection.conn
        entries = self._list_path(context, conn, share, folder)
        if entries is None:
            return
        self.dirs_scanned += 1
        det = self.detector
        for entry in entries:
            if self.cap_reached:
                return
            try:
                name = entry.get_longname()
            except Exception:
                continue
            if name in (".", ".."):
                continue
            child_rel = f"{folder}\\{name}" if folder else name
            try:
                is_dir = entry.is_directory()
            except Exception:
                is_dir = False

            if is_dir:
                if depth >= self.max_depth:
                    continue
                low_name = name.lower()
                if low_name in det.SKIP_DIR_NAMES:
                    continue
                child_norm = det.normalize_path(child_rel).lower()
                if any(seg in child_norm for seg in det.SKIP_GIT_SEGMENTS):
                    continue
                self._walk(context, connection, share, child_rel, depth + 1)
                continue

            if not det.should_inspect(child_rel, scan_token_prefixes=self.scan_token_prefixes):
                continue
            if self.files_scanned >= self.max_files:
                self.cap_reached = True
                return
            try:
                size = entry.get_filesize()
            except Exception:
                size = None
            if size is not None and size > self.max_file_size:
                self.files_skipped_size += 1
                continue

            self.files_scanned += 1
            data = self._read_remote(context, conn, share, child_rel)
            if data is None:
                continue
            try:
                text = det.decode_bytes(data)
                findings = det.scan_content(
                    child_rel, text, scan_token_prefixes=self.scan_token_prefixes
                )
            except Exception as exc:
                self.errors += 1
                context.log.debug(f"devcreds_scan: detection error on {share}\\{child_rel}: {exc}")
                continue
            for finding in findings:
                self._report(context, connection, share, child_rel, finding)

    # ------------------------------------------------------------------ entry

    def _resolve_roots(self, context, connection):
        """Return list of (share, subdir) roots to scan."""
        if self.explicit_roots:
            return list(self.roots)

        shares = []
        try:
            shares = connection.shares() or []
        except Exception as exc:
            self.errors += 1
            context.log.debug(f"devcreds_scan: share enumeration failed: {exc}")

        readable_disks = []
        for share in shares:
            if not isinstance(share, dict):
                continue
            name = share.get("name", "")
            access = share.get("access") or []
            type_name = (share.get("type_name") or "").upper()
            if "READ" not in access:
                continue
            if name.endswith("$") and name.upper() not in ("C$",):
                continue
            if "IPC" in type_name or "PRINTQ" in type_name:
                continue
            readable_disks.append(name)

        roots = []
        if self.scan_all_shares:
            for name in readable_disks:
                roots.append((name, ""))

        # Default behaviour: walk C$\Users (admin share); fall back to readable disk shares
        # when C$ is not reachable with the current credentials.
        c_dollar_readable = any(isinstance(s, dict) and s.get("name", "").upper() == "C$" and "READ" in (s.get("access") or []) for s in shares)
        if c_dollar_readable or not shares:
            roots.append(("C$", "Users"))
        elif not self.scan_all_shares:
            for name in readable_disks:
                roots.append((name, ""))

        if not roots:
            roots.append(("C$", "Users"))
        return roots

    def on_login(self, context, connection):
        if self.detector is None:
            try:
                self.detector = _load_detector()
            except Exception as exc:
                context.log.fail(f"devcreds_scan: cannot load detector.py: {exc}")
                return

        self.files_scanned = 0
        self.files_skipped_size = 0
        self.dirs_scanned = 0
        self.errors = 0
        self.findings_count = 0
        self.cap_reached = False

        roots = self._resolve_roots(context, connection)
        roots_str = ", ".join(f"{s}\\{p}" if p else s for s, p in roots)
        context.log.display(
            f"devcreds_scan on {connection.host}: roots=[{roots_str}] "
            f"max_depth={self.max_depth} max_file_size={self.max_file_size} "
            f"max_files={self.max_files} scan_token_prefixes={self.scan_token_prefixes}"
        )

        for share, sub in roots:
            if self.cap_reached:
                break
            self._walk(context, connection, share, sub, 0)
            # Default C$\Users may not exist (e.g. non-standard profile layout); try the share root once.
            if not self.explicit_roots and not self.scan_all_shares and share == "C$" and sub == "Users" and self.dirs_scanned == 0:
                self._walk(context, connection, share, "", 0)

        if self.cap_reached:
            context.log.display(f"devcreds_scan: reached MAX_FILES={self.max_files}; remaining files skipped on {connection.host}")
        summary = (
            f"devcreds_scan complete on {connection.host}: {self.files_scanned} file(s) inspected, "
            f"{self.dirs_scanned} dir(s), {self.findings_count} finding(s)"
        )
        if self.files_skipped_size:
            summary += f", {self.files_skipped_size} oversized file(s) skipped"
        if self.errors:
            summary += f", {self.errors} access/timeout error(s)"
        if self.findings_count:
            context.log.highlight(summary)
        else:
            context.log.display(summary + " - no cleartext developer credentials detected")
