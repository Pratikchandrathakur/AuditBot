# AuditBot

[![PyPI version](https://img.shields.io/pypi/v/auditbot.svg)](https://pypi.org/project/auditbot/)
[![Python](https://img.shields.io/badge/python-%3E%3D3.10-blue.svg)](https://pypi.org/project/auditbot/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Bulletproof Codebase & AI-Agent Guardrails + Live URL Security Auditor**

AuditBot is a local-first, pluggable security platform that protects production codebases from accidental secret leaks by **both humans and AI coding agents**, while also auditing live URLs/domains for exposed secrets, misconfigurations, TLS/header gaps, and open ports.

---

## Why AuditBot?

Traditional Git pre-commit hooks run **too late** in the AI coding era: by the time `git commit` executes, an AI assistant or developer may have already read `.env`, pasted an API key into a prompt, or uploaded credentials through a tool/script.

AuditBot enforces a **unified security policy** across every layer:
1. **AI-Agent Boundary (`auditbot mcp` & `auditbot guard`):** Intercepts file reads, edits, and outbound uploads, blocking protected files and automatically redacting inline secrets (`[REDACTED:RULE_ID]`).
2. **Developer & Git Boundary (`auditbot init` & `auditbot scan`):** Installs `pre-commit` / `pre-push` hooks, `.cursorignore`, and `.aiignore` in one command.
3. **CI/CD Gate & SARIF Reporting:** Runs in GitHub Actions / GitLab CI with `--fail-on` severity gates and **SARIF 2.1.0** output.
4. **Live URL Exposure Auditing (`auditbot url`):** Verifies that production URLs do not expose `.env`, `.git`, diagnostics endpoints, hardcoded JS bundle secrets, weak TLS/headers, or risky open ports.

---

## Core Capabilities

### 1. 3-Stage Secret Detection Engine
* **Stage 1 — Provider & Structural Signatures:** Detects AWS Access Keys (`AKIA`/`ASIA`) & Secret Keys, GitHub PATs (`ghp_`, `github_pat_`), Stripe live keys, OpenAI keys, Anthropic keys, Google/Firebase API keys, Slack tokens, Private Keys (`BEGIN ... PRIVATE KEY`), Database URIs with embedded passwords, JWTs, and hardcoded credential assignments. Raw secrets are always masked (e.g., `AKIA...M3K2`) in reports.
* **Stage 2 — Shannon Entropy & Context Scoring:** Flags high-entropy tokens (`>= 4.3` bits/char) appearing in immediate secret-assignment context while avoiding minified JS/CSS code false positives.
* **Stage 3 — False-Positive Suppression:** Supports `.auditbot.yaml` allowlists, UUID/hex-digest filtering, inline `# auditbot:ignore` pragmas, and `.auditbot-baseline.json` fingerprinting.

### 2. AI-Agent Guardrails (MCP Server & CLI)
* **MCP Guardrail Server (`auditbot mcp`):** Standards-compliant JSON-RPC 2.0 stdio server exposing 4 tools for AI coding agents:
  * `guard_read_file` — Blocks access to files matching `protected_paths` and redacts any inline secrets in allowed files.
  * `guard_check_edit` — Validates proposed edits before writing so neither humans nor AI can introduce secrets or modify protected files.
  * `guard_check_upload` — Scans outbound payloads before external API/upload calls.
  * `guard_redact_text` — Sanitizes logs or text snippets before sending them to an LLM or third-party service.
* **CLI Guard (`auditbot guard`):** Scriptable `--file` and `--stdin` checks with `--redact` mode for CI scripts and local hooks.

### 3. URL-First Exposure Scanner (`auditbot url`)
* **TLS & Security Headers:** Checks TLS protocol version and certificate expiration, cleartext HTTP, missing `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, dangerous CORS (`*` + `Access-Control-Allow-Credentials: true`), and `Server` / `X-Powered-By` disclosures.
* **Sensitive Endpoint Probing:** Safely checks for accidentally exposed `/.env`, `/.git/HEAD`, `/.git/config`, `/swagger.json`, `/openapi.json`, `/actuator/env`, `/phpinfo.php`, and `/server-status` (filtering out SPA HTML fallback pages).
* **HTML & JavaScript Bundle Scanning:** Fetches referenced `<script src="...">` bundles and runs the 3-stage secret engine across frontend code.
* **Concurrent Async Port Scanner:** Scans common service & database ports (`21`, `22`, `80`, `443`, `3306`, `5432`, `6379`, `8080`, `8443`, `9200`, `27017`, etc.) using `asyncio`.

### 4. Built-In AWS Cloud Auditor (`auditbot aws`)
* **S3 Buckets:** Checks Public Access Block (`AWS-S3-001`), default SSE encryption (`AWS-S3-002`), and public ACL grants (`AWS-S3-003`).
* **IAM:** Checks Root Account MFA (`AWS-IAM-001`), IAM User MFA (`AWS-IAM-002`), stale active access keys > 90 days (`AWS-IAM-003`), and over-privileged `*:*` policies (`AWS-IAM-004`).
* **EC2 Security Groups:** Flags internet-exposed (`0.0.0.0/0` / `::/0`) sensitive ports (`22`, `3389`, `3306`, `5432`, `6379`, `27017`).

### 5. Server Hardening Playbooks & Plugin
* `auditbot audit-sshd <path>` audits OpenSSH `sshd_config` files against production hardening baselines (`PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `X11Forwarding`).
* Includes full Linux/Windows hardening guides, firewall playbooks, maintenance scripts, and SSH configs in `docs/`, `configs/`, and `scripts/`.

---

## Repository Structure

```text
AuditBot/
├── pyproject.toml                  # Package metadata, dependencies, `auditbot` CLI entry point
├── .auditbot.yaml                  # Security policy (protected_paths, ignore_paths, thresholds)
├── .auditbot-baseline.json         # Baselined finding fingerprints (never stores raw secrets)
├── src/auditbot/
│   ├── cli.py                      # Click CLI (`scan`, `url`, `init`, `guard`, `mcp`, `audit-sshd`)
│   ├── models.py                   # Finding, Severity, ScanResult, GuardrailDecision
│   ├── policy.py                   # Policy loader, glob matcher (!negation), baseline manager
│   ├── scanner/
│   │   ├── patterns.py             # Stage 1 provider regexes & secret masking
│   │   ├── entropy.py              # Stage 2/3 Shannon entropy, context & allowlist filters
│   │   └── codebase.py             # Directory, file, and git-staged secret scanner
│   ├── guardrails/
│   │   ├── hooks.py                # `auditbot init` installer, redaction & guardrail checks
│   │   └── mcp_server.py           # JSON-RPC 2.0 MCP stdio guardrail server
│   ├── url_scanner/
│   │   ├── tls_headers.py          # TLS certificate & HTTP security header analyzer
│   │   ├── exposure.py             # Sensitive path probing & JS/HTML secret extraction
│   │   ├── ports.py                # Async TCP port scanner
│   │   └── runner.py               # URL scan orchestrator
│   ├── plugins/
│   │   └── hardening.py            # OpenSSH `sshd_config` hardening auditor
│   └── reporting/
│       ├── terminal.py             # Rich terminal summary & table renderer
│       ├── json_sarif.py           # JSON & SARIF 2.1.0 serializers
│       └── html_md.py              # Standalone HTML & Markdown report generators
├── tests/                          # Pytest unit & integration test suite
├── configs/                        # Baseline & production-hardened SSH server configs
├── docs/                           # Linux/Windows firewall, SSH, TLS, and Git hook guides
└── scripts/                        # Automated Linux server maintenance & backup scripts
```

---

## Installation

**Requirements:** Python `>= 3.10`

### From PyPI (recommended)

AuditBot is published on PyPI: [pypi.org/project/auditbot](https://pypi.org/project/auditbot/)

```bash
pip install auditbot
```

Upgrade to the latest release:

```bash
pip install --upgrade auditbot
```

Or install it as an isolated CLI tool with [pipx](https://pipx.pypa.io/):

```bash
pipx install auditbot
```

### From source

```bash
git clone https://github.com/Pratikchandrathakur/AuditBot.git
cd AuditBot
pip install -e .
```

For development (adds `pytest`):

```bash
pip install -e ".[dev]"
```

AWS auditing (`auditbot aws`) works out of the box: `boto3` is installed as a core dependency.

Verify installation:

```bash
auditbot --version
auditbot --help
```

---

## CLI Usage

### 1. Plug AuditBot Into Any Repository (`init`)

```bash
auditbot init .
```

This configures:
* `.auditbot.yaml` (if not already present)
* `.git/hooks/pre-commit` & `.git/hooks/pre-push` (or `.githooks/` if not yet a git repo)
* `.cursorignore` & `.aiignore`
* `.github/workflows/auditbot.yml` (CI gate with SARIF upload to GitHub Security)

Optional flags: `--no-git`, `--no-ai`, `--no-ci`.

### 2. Scan a Codebase or Staged Git Diff (`scan`)

```bash
# Full repository scan
auditbot scan . --fail-on high

# Fast pre-commit scan (only staged git files)
auditbot scan . --staged --fail-on high

# Export SARIF 2.1.0, JSON, HTML, or Markdown reports
auditbot scan . --format sarif --output auditbot.sarif
auditbot scan . --format html --output report.html
auditbot scan . --format md --output report.md
auditbot scan . --format json

# Save accepted findings to .auditbot-baseline.json
auditbot scan . --write-baseline

# Ignore baseline during audit
auditbot scan . --no-baseline
```

### 3. Scan a Live URL or Domain (`url`)

```bash
# Full passive + exposure + TLS/headers + async port scan
auditbot url https://example.com

# Skip TCP port scanning
auditbot url https://example.com --no-ports

# Output JSON or SARIF report
auditbot url https://example.com --format json --output url-report.json
```

### 4. Guard Files & Payloads (`guard`)

```bash
# Check if a file is allowed by policy and free of secrets (exits non-zero if blocked)
auditbot guard --file path/to/file.py

# Check or redact text from stdin before passing to an external API/LLM
cat app.log | auditbot guard --stdin --redact
```

### 5. Run the MCP Guardrail Server (`mcp`)

Start the stdio MCP server for AI coding agents:

```bash
auditbot mcp .
```

Example `.mcp.json` configuration for MCP-compatible clients:

```json
{
  "mcpServers": {
    "auditbot-guardrail": {
      "command": "auditbot",
      "args": ["mcp", "."]
    }
  }
}
```

### 6. Audit AWS Cloud Posture (`aws`)

```bash
auditbot aws --region us-east-1
auditbot aws --profile production --format sarif --output aws.sarif --fail-on high
```

### 7. Audit OpenSSH Configuration (`audit-sshd`)

```bash
auditbot audit-sshd configs/prod_ready_sshd/ssh_config
```

---

## Policy Configuration (`.auditbot.yaml`)

AuditBot loads `.auditbot.yaml` from the target repository root (or falls back to built-in defaults):

```yaml
version: 1
fail_on: high

# Files blocked from being read, edited, committed, or uploaded
protected_paths:
  - ".env"
  - ".env.*"
  - "!.env.example"
  - "*.pem"
  - "*.key"
  - "*credentials*.json"

# Paths skipped during directory scans
ignore_paths:
  - ".git/**"
  - "node_modules/**"
  - ".venv/**"
  - "__pycache__/**"

scanner:
  entropy_threshold: 4.3
  min_token_length: 20
  max_file_size_kb: 1024
  baseline_file: ".auditbot-baseline.json"
  allowlist_patterns:
    - "EXAMPLE"
    - "DUMMY"
    - "REDACTED"

url_scanner:
  timeout_seconds: 6.0
  scan_ports: true
  max_js_files: 12
```

To suppress an intentional false positive on a single line, append `# auditbot:ignore`.

---

## Testing

Run the full test suite:

```bash
pytest -v
```

---

## Benchmarks & Tool Comparison

Verified head-to-head on **OWASP Juice Shop** (`1,498` files):

| Tool | Scan Time | Total Findings | Notes |
|---|---|---|---|
| **AuditBot (`v1.0.0`)** | `11.4s` (`11,395 ms`) | **`197`** | Protected key files (`POL-FILE-001`: 2), private keys (`3`), hardcoded/unquoted secrets (`174`), JWTs (`10`), context-aware entropy (`8`) |
| **Gitleaks (`8.30.1`)** | **`1.5s` (`1,519 ms`)** | `75` | `generic-api-key` (`60`), `jwt` (`12`), `private-key` (`3`); no filename-level `.key` blocking or password rules |
| **Semgrep (`1.189.0`, `p/secrets`)** | `11.9s` (`11,946 ms`) | `1` | Community `p/secrets` ruleset only |
| **detect-secrets (`1.5.0`, `--all-files`)** | `47.1s` (`47,100 ms`) | `2,175` | Heavy false-positive noise from unscoped entropy/hashes |
| **Bandit (`1.9.4`)** | — | Python only | Skips JS/TS/YAML; reported **0** medium/high issues on `src/auditbot/` |

Additional verified runs:
* **Clean Production Repo (`pallets/click`, 178 files + 20 commits):** `0` findings (**0 false positives**).
* **Live Production URL (`https://cyberalertnepal.com`):** Detected missing HSTS/CSP, insecure `NEXT_LOCALE` cookie flags (`HttpOnly`, `Secure`, `SameSite`), and open edge ports in `8.16s` with `0` false positives.

See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for full details.

---

## Roadmap

* [x] **v1.0:** 3-stage secret engine, `.auditbot.yaml` & baseline, `auditbot init` (Git hooks + AI ignores + CI SARIF), MCP Guardrail Server, URL exposure/TLS/header/JS/port scanner, built-in AWS S3/IAM/EC2 CIS auditor (`auditbot aws`), Rich/JSON/SARIF/HTML/MD reports, SSH hardening plugin.
* [x] **v1.1:** Parallel multi-threaded directory scanning, 43+ provider signatures (Docker Hub, Doppler, PlanetScale, Vault, Figma, Notion, Sentry, Resend, Cloudflare, Vercel, etc.), async DNS SPF/DMARC security checks, and automated PyPI release workflow.
* [ ] **v1.2:** Optional live credential validity verification (active vs. revoked) and server-side GitHub App PR gate.
* [ ] **v2.0:** Self-hosted enterprise dashboard, org-wide policy distribution, and audit logs.
