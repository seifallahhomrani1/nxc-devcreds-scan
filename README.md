# devcreds_scan — NetExec SMB post-exploitation credential hunter

Post-exploitation hunter for cleartext developer tokens and "saved access" on
Windows workstations, driven over SMB.

Getting SMB access is the start, not the finish. The fastest path from a
workstation to source control, CI, cloud and registries is the cleartext
credentials developers leave on disk — GitHub CLI `hosts.yml`,
`.git-credentials`, `.npmrc`, `.netrc`, `.env`, cloud CLI credential files,
kubeconfig, Docker auth, `.pypirc`, SSH private keys, `.vault-token`, shell
history and credential-bearing git config URLs. This module walks reachable SMB
shares in one pass, finds those files, masks every secret value and prints
report-ready findings — no manual share-by-share grinding.

## What it detects

All rules are HIGH severity and mask secret values in output (first 4 characters
plus length). Key material is never printed.

| Rule | Artifact |
|------|----------|
| `gh_hosts_yml` | GitHub CLI `hosts.yml` (`%AppData%\GitHub CLI\hosts.yml` on Windows, `~/.config/gh/hosts.yml` on WSL/Linux) containing a plaintext `oauth_token:` (host-level or nested `users:` entry). |
| `git_credentials` | `.git-credentials` with embedded `https://user:token@host` credentials. |
| `npmrc_token` | `.npmrc` with an `_authToken=` / `_auth=` registry token. |
| `netrc_credentials` | `.netrc` / `_netrc` with a plaintext `password`. |
| `env_github_token` | `.env` / `.env.*` with `GITHUB_TOKEN=`, `GH_TOKEN=`, `GITHUB_ENTERPRISE_TOKEN=` or `GH_ENTERPRISE_TOKEN=`. |
| `aws_credentials` | `.aws/credentials` with both `aws_access_key_id` and `aws_secret_access_key`. |
| `azure_credentials` | `.azure/accessTokens.json`, `.azure/azureProfile.json`, `azureProfile.json` or `msal_token_cache.json` exposing `accessToken` / `refreshToken` / `secret` fields. |
| `gcloud_credentials` | `application_default_credentials.json` with `client_secret` / `refresh_token`. |
| `kube_config` | `.kube/config` containing a `token:` or embedded `client-key-data:` / `client-certificate-data:`. |
| `docker_config` | `.docker/config.json` with a base64 `"auth"` blob or `"identitytoken"`. |
| `pypirc_token` | `.pypirc` with a `password =` value. |
| `ssh_private_key` | `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`, `*.pem` or `*.ppk` containing private key material (`BEGIN ... PRIVATE KEY`, or PuTTY key header). Reports path and key type only. |
| `vault_token` | Non-empty `.vault-token` file. |
| `shell_history_token` | `ConsoleHost_history.txt`, `.bash_history` or `.zsh_history` lines containing token-like strings (`ghp_`, `gho_`, `github_pat_`, `glpat-`, `npm_`, `AKIA[0-9A-Z]{16}`, `Bearer <token>`). |
| `gitconfig_token` | `.gitconfig` / `.git/config` URL containing `https://user:token@host`. |
| `token_in_file` (optional, low) | Opt-in sweep (`SCAN_TOKEN_PREFIXES=True`) of other text files up to 1 MB for common token prefixes (`ghp_`, `gho_`, `github_pat_`, `glpat-`, `npm_`, `AKIA…`, `xoxb-` Slack). Off by default to keep runs fast and high-signal. |

> Note: on Windows the gh token normally lives in Windows Credential Manager, not
> `hosts.yml`. `hosts.yml` carries `oauth_token:` when `gh auth login --insecure-storage`
> was used, when no keyring was available (containers, WSL, CI), or when the login
> predates gh 2.24. The module reads what is reachable over SMB — the plain-text file.

## Install

NetExec 1.5.x module API (`class NXCModule`). Copy **both** files into the user
modules directory (`~/.nxc/modules/` or `$NXC_PATH/modules/`):

```bash
cp devcreds_scan.py detector.py ~/.nxc/modules/
nxc smb --list-modules | grep devcreds_scan
```

## Usage

```bash
# default: walk C$\Users (falls back to readable disk shares if C$ is not accessible)
nxc smb <TARGET_IP> -u Administrator -p '<PASSWORD>' -M devcreds_scan

# explicit root(s)
nxc smb <TARGET_IP> -u Administrator -p '<PASSWORD>' -M devcreds_scan \
  -o DEVCREDS_SCAN_PATH='C$\Users'

# scan every readable disk share root too
nxc smb <TARGET_IP> -u Administrator -p '<PASSWORD>' -M devcreds_scan \
  -o SCAN_ALL_SHARES=True

# also sweep other text files for common token prefixes (slower, noisier)
nxc smb <TARGET_IP> -u Administrator -p '<PASSWORD>' -M devcreds_scan \
  -o SCAN_TOKEN_PREFIXES=True
```

### Options (`-o KEY=VALUE`)

| Option | Default | Description |
|--------|---------|-------------|
| `DEVCREDS_SCAN_PATH` / `SCAN_PATH` | `C$\Users` | Comma-separated roots as `SHARE` or `SHARE\subdir`. |
| `SCAN_ALL_SHARES` | `False` | Also scan the root of every readable non-admin disk share. |
| `SCAN_TOKEN_PREFIXES` | `False` | Opt-in generic token-prefix sweep over arbitrary text files (<= 1 MB). |
| `MAX_DEPTH` | `6` | Max directory recursion depth below each root. |
| `MAX_FILE_SIZE` | `2097152` (2 MB) | Files larger than this are skipped. |
| `MAX_FILES` | `2000` | Max candidate files inspected per host. |

### Example output

```
[!] [HIGH] gh_hosts_yml       <TARGET_IP>\C$\Users\jsmith\AppData\Roaming\GitHub CLI\hosts.yml: GitHub CLI hosts.yml exposes 1 plaintext OAuth token(s): gho_…(36 chars)
[!] [HIGH] git_credentials    <TARGET_IP>\C$\Users\jsmith\.git-credentials: Plaintext git credentials: jsmith:ghp_…(40 chars)@github.com
[!] [HIGH] npmrc_token        <TARGET_IP>\C$\Users\jsmith\.npmrc: npm registry auth token in .npmrc: npm_…(36 chars)
[!] [HIGH] aws_credentials    <TARGET_IP>\C$\Users\jsmith\.aws\credentials: AWS access key pair in credentials file: aws_access_key_id=AKIA…(20 chars), aws_secret_access_key=wJal…(40 chars)
[!] [HIGH] ssh_private_key    <TARGET_IP>\C$\Users\jsmith\.ssh\id_rsa line 1: Private key material present (OPENSSH PRIVATE KEY); key content not emitted
[!] [HIGH] shell_history_token <TARGET_IP>\C$\Users\jsmith\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt line 12: Shell history contains token-like string(s) at line(s) 12: ghp_=ghp_…(40 chars)
```

Secrets are never printed in full — only a 4-char prefix and length.

## Offline detector + fixtures

`detector.py` is stdlib-only and can be run without NetExec:

```bash
python3 detector.py fixtures/        # self-test: malicious/ hits all rules, benign/ clean
python3 detector.py /path/to/dir     # scan a local directory
```

`fixtures/` contains benign and malicious samples for every rule (dummy
`FIXTURE` values, `example.invalid` hosts) so the detection logic can be
unit-tested offline.

## Limitations

- Windows Credential Manager / macOS Keychain / Secret Service are not readable
  over SMB — only plain-text files on disk are found.
- Plain-text inspection only: encrypted stores, DPAPI blobs, browser profiles
  and archives are not parsed.
- Files > 2 MB, beyond depth 6, or past 2000 candidate files per host are
  skipped (tunable via options). `SCAN_TOKEN_PREFIXES` is off by default and
  applies a 1 MB per-file limit.
- The generic `token_in_file` rule is low severity and best-effort; use it for
  coverage, not as the primary signal.

## Background

Inspired by the 1Password breach (Nov 2026), where a stolen GitHub CLI OAuth
token was abused against GitHub's API — a reminder that developer workstations
hold cleartext tokens worth hunting after initial access.
