# contagious_scan — NetExec SMB module

A [NetExec](https://github.com/Pennyw0rth/NetExec) (`nxc`) SMB module that hunts for
**"Contagious Interview"** (DPRK / Lazarus Group) fake-job-interview repository payload
artifacts on Windows hosts and SMB shares.

The campaign convinces developers to clone and open a "coding challenge" / "interview
repo". Merely opening the folder in VS Code, running `npm install`, or checking out a
branch can execute attacker code. This module looks for the file-level indicators those
repos leave behind, without needing a shell or any host-side agent.

## What it detects

| Rule | Severity | Artifact |
|------|----------|----------|
| `tasks_folderopen` | high / low | `.vscode/tasks.json` with `"runOn": "folderOpen"`. **High** when a task command/arg matches curl, wget, powershell/pwsh, cmd, certutil, bitsadmin, mshta, `iex`, `Invoke-Expression`, `node -e`, `python -c`, `base64 -d`, etc. **Low** when `folderOpen` is present without a suspicious command. |
| `whitespace_padding` | medium | Source files with a run of 100+ spaces/tabs hiding code past the right edge of the screen: code followed by 100+ spaces then more code (`\S[ \t]{100,}\S`), or a leading 100+ space run followed by payload-like code (curl/wget/powershell/eval/http/base64). Plain trailing whitespace and deep indentation are not flagged. |
| `bidi_override` | high | Unicode bidirectional override/isolate characters (U+202A–U+202E, U+2066–U+2069) in source files — "Trojan Source" style code spoofing. |
| `package_postinstall` | high | `package.json` lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`, `prepublish`, `prepublishOnly`) containing curl/wget/powershell/node -e/base64/shell commands. |
| `git_hook` | high | Files under `.git/hooks/` (excluding stock `*.sample` files) containing network or shell commands (pre-commit, post-checkout, post-merge, etc.). |
| `svg_suspicious` | high / medium / info | `.svg` files with `<script>` plus a long base64 or percent-encoded blob (**high**), `<script>` alone (**medium**), or an encoded blob alone (**info**). |
| `js_obfuscator` | info | Obfuscator.io-style markers in JS/TS: many `_0x…` identifiers, hex-indexed decoder calls/lookups and a string array. Weak signal only. |
| `gh_hosts_yml` | high | GitHub CLI `hosts.yml` (`%AppData%\GitHub CLI\hosts.yml` on Windows, `~/.config/gh/hosts.yml` on WSL/Linux) containing a plaintext `oauth_token:` — the 1Password-style token-theft target. Token is masked in output. |
| `git_credentials` | high | `.git-credentials` with embedded `https://user:token@host` credentials. |
| `npmrc_token` | high | `.npmrc` with `_authToken=` / `_auth=` registry token. |
| `netrc_credentials` | high | `.netrc` / `_netrc` with plaintext `password`. |
| `env_github_token` | high | `.env` / `.env.*` with `GITHUB_TOKEN=` / `GH_TOKEN=` / `GITHUB_ENTERPRISE_TOKEN=`. |

## Files

- `contagious_scan.py` — the NetExec module (SMB walker, share enumeration, reporting).
- `detector.py` — pure-Python detection functions (no nxc/impacket imports), shared with the module.
- `fixtures/benign/` — clean samples that must produce zero findings.
- `fixtures/malicious/` — one synthetic sample per rule (all URLs use `example.invalid`; contents are harmless markers, not working payloads).

## Install

Copy **both** files into the NetExec user modules directory:

```bash
cp contagious_scan.py detector.py ~/.nxc/modules/
```

`$NXC_PATH/modules/` is used instead if `NXC_PATH` is set. No restart or reinstall needed —
NetExec discovers the module on the next run.

Verify:

```bash
nxc smb --list-modules | grep contagious_scan
nxc smb -M contagious_scan --options
```

## Usage

```bash
# Default: enumerate shares and walk C$\Users (admin share) with the current credentials
nxc smb <TARGET_IP> -u Administrator -p '<PASSWORD>' -M contagious_scan

# Scan a specific share / subfolder (comma-separated roots allowed)
nxc smb <TARGET_IP> -u Administrator -p '<PASSWORD>' -M contagious_scan \
    -o CONTAGIOUS_SCAN_PATH='C$\Users'

nxc smb <TARGET_IP> -u user -p '<PASSWORD>' -M contagious_scan \
    -o CONTAGIOUS_SCAN_PATH='Projects,C$\Users\jsmith\Desktop'

# Also scan every readable disk share root (e.g. a dev/Projects share)
nxc smb <TARGET_IP> -u user -p '<PASSWORD>' -M contagious_scan -o SCAN_ALL_SHARES=True

# Tune limits
nxc smb <TARGET_IP> -u user -p '<PASSWORD>' -M contagious_scan \
    -o MAX_DEPTH=6 MAX_FILE_SIZE=5242880 MAX_FILES=5000
```

Works from any authenticated login (`on_login`), not only admin — it only needs read
access to the shares. It is read-only: files are listed and downloaded into memory for
inspection, never written or modified.

### Options

| Option | Default | Description |
|--------|---------|-------------|
| `CONTAGIOUS_SCAN_PATH` / `SCAN_PATH` | `C$\Users` | Comma-separated roots as `SHARE` or `SHARE\subdir`. When unset, walks `C$\Users` if `C$` is readable, otherwise falls back to readable disk shares. |
| `SCAN_ALL_SHARES` | `False` | Also scan the root of every readable non-admin disk share. |
| `MAX_DEPTH` | `6` | Max directory recursion depth below each root. |
| `MAX_FILE_SIZE` | `2097152` (2 MB) | Files larger than this are skipped (checked before and during download). |
| `MAX_FILES` | `2000` | Max candidate files inspected per host. |

Skipped automatically: `node_modules`, `__pycache__`, `.venv`, `venv`, `site-packages`,
`.git/objects`, `.git/lfs`, `.git/logs`, `.git/refs`, lockfiles (`package-lock.json`,
`yarn.lock`, …) and `*.sample` git hooks. Access-denied, timeouts and other SMB errors
are caught per directory/file and counted in the final summary; they never abort the scan.

### Output

Each finding is printed with severity, rule id, UNC-style path (`host\share\path`),
line number where applicable, and the reason:

```
[+] [MEDIUM] whitespace_padding <TARGET_IP>\C$\Users\jsmith\repo\src\index.js line 42: ...
[!] [HIGH] tasks_folderopen <TARGET_IP>\C$\Users\jsmith\repo\.vscode\tasks.json: ...
[*] [INFO] js_obfuscator <TARGET_IP>\C$\Users\jsmith\repo\src\bundle.js: ...
```

A per-host summary line reports files inspected, findings, oversized files skipped and
error count.

## Offline testing

`detector.py` has no NetExec/impacket dependency and can be run standalone:

```bash
python3 detector.py fixtures/
```

It scans `fixtures/malicious/` and `fixtures/benign/`, prints the findings and checks that
all 7 expected rules fire on the malicious samples and zero findings occur on the benign
ones (exit code 0 = PASS). Any other directory can be scanned with
`python3 detector.py /path/to/dir`.

## Detection rationale

- **VS Code auto-run tasks** — `tasks.json` with `runOn: folderOpen` executes a shell
  command the moment the victim opens the cloned folder in VS Code, no click required.
  Contagious Interview repos are reported to use this to fetch stage-2 payloads
  (BeaverTail / InvisibleFerret / related loaders).
- **Whitespace hiding** — padding a malicious line with 100+ spaces pushes it off-screen
  in editors and diff views. Humans reviewing the "challenge" miss it; the interpreter
  does not.
- **Bidi overrides** — Unicode controls (U+202A–U+202E, U+2066–U+2069) reorder displayed
  source text so code looks like a comment or string. This is the Trojan Source class of
  attacks and is rarely legitimate in application source.
- **npm lifecycle scripts** — `npm install` runs `preinstall`/`install`/`postinstall`/
  `prepare` automatically. Fake challenge repos are reported to abuse them for base64
  loaders, `node -e`, curl/wget and PowerShell.
- **Git hooks** — a committed `.git/hooks/*` file executes on commit, checkout, merge or
  push depending on the hook name; attackers pair it with a checkout or branch-switch
  instruction in the fake task description.
- **SVG script blobs** — SVG is an HTML/XML document and can carry `<script>`; long
  base64/percent blobs indicate an embedded encoded stage.
- **Obfuscator.io markers** — string-array rotation with `_0x…` identifiers and hex
  indices is the default output of obfuscator.io, commonly used to wrap the loader in the
  npm packages. This is a weak heuristic and is only reported as `info`.

## Limitations

- **No execution / behavioral analysis** — the module only inspects static file content.
  A repo that fetches its payload through a benign-looking script or native binary is not
  caught.
- **SMB has no Unix execute bit** — `.git/hooks/*` files are treated as candidate hooks
  regardless of permissions (only `*.sample` is excluded). Expect benign hooks to be
  inspected; they only flag if their content matches the suspicious command regex.
- **Heuristics can false-positive** — legitimate VS Code tasks with `folderOpen`, minified
  or base64-heavy SVGs, and heavily obfuscated (but benign) JS bundles can produce
  medium/low/info findings. Triage each finding.
- **Bounded coverage** — depth (4), size (2 MB) and file count (2000) caps mean very deep
  or very large repositories can be partially scanned; raise them via options if needed.
- **Only scans text/source files** — binaries, archives (zip/7z) and Office documents are
  not unpacked.
- **Encrypted/UTF-16 files** — UTF-8, UTF-8 BOM and UTF-16 BOM/LE are handled; exotic
  encodings fall back to UTF-8 with replacement characters.
- **Not exhaustive for all variants** — the rule set covers the common reported artifacts
  (tasks.json, whitespace/bidi, npm lifecycle, git hooks, SVG, obfuscator.io) but new
  lure techniques may not match.

## References

- Palo Alto Networks Unit 42 — "Contagious Interview: DPRK Threat Actors Lure Software
  Developers with Fake Job Interviews" (Nov 2023) and follow-ups on BeaverTail /
  InvisibleFerret and npm supply-chain abuse: <https://unit42.paloaltonetworks.com/>
- Google Threat Intelligence / Mandiant reporting on UNC5267 ("Contagious Interview")
  fake-recruiter campaigns: <https://cloud.google.com/blog/topics/threat-intelligence>
- Socket and Checkmarx research on malicious npm packages using `postinstall` hooks,
  `tasks.json` `folderOpen`, and obfuscated loaders: <https://socket.dev/blog> ,
  <https://checkmarx.com/blog/>
- Trojan Source — bidirectional Unicode attacks on source code (CVE-2021-42574):
  <https://trojansource.codes/>
- Obfuscator.io — JavaScript obfuscator whose `_0x…` string-array pattern is matched by
  the `js_obfuscator` info rule: <https://obfuscator.io/>
