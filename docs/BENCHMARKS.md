# AuditBot Benchmark & Validation Results

This document records verified real-world test runs of **AuditBot** across clean production repositories, an intentionally vulnerable benchmark repository, and a live production URL.

---

## 1. Clean Production Repository (`pallets/click`)
* **Target:** `https://github.com/pallets/click.git` (`--depth 20`)
* **Codebase Scan (`auditbot scan`):**
  * **Items Scanned:** `178` files
  * **Duration:** `1442.7 ms`
  * **Findings:** `CRITICAL: 0 | HIGH: 0 | MEDIUM: 0 | LOW: 0 | INFO: 0` (**0 false positives**)
* **Git History Scan (`auditbot scan --history --max-commits 20`):**
  * **Items Scanned:** `20` commits
  * **Duration:** `682.4 ms`
  * **Findings:** `CRITICAL: 0 | HIGH: 0 | MEDIUM: 0 | LOW: 0 | INFO: 0` (**0 false positives**)

---

## 2. Vulnerable Benchmark Repository (`OWASP Juice Shop`)
* **Target:** `https://github.com/juice-shop/juice-shop.git` (`--depth 5`)
* **Codebase Scan (`auditbot scan`):**
  * **Items Scanned:** `1,498` files
  * **Duration:** `14,241.6 ms` (~14.2s)
  * **Findings:** **`CRITICAL: 5` | `HIGH: 195` | `MEDIUM: 10` | `LOW: 0` | `INFO: 0`**
* **Key Detections:**
  * `POL-FILE-001` (`CRITICAL`): Protected key files (`ctf.key`, `encryptionkeys/premium.key`)
  * `SEC-PRIVKEY-001` (`CRITICAL`): Exposed private keys in `lib/insecurity…`, `terraform/…`, `infrastructure/…`
  * `SEC-GENERIC-001` & `SEC-ENTROPY-001` (`HIGH`): Hardcoded passwords, secrets, and high-entropy tokens
  * `SEC-JWT-001` (`MEDIUM`): Hardcoded JSON Web Tokens across frontend and test suites

---

## 3. Live Production URL (`https://cyberalertnepal.com`)
* **Scan (`auditbot url https://cyberalertnepal.com`):**
  * **Duration:** `8,163.4 ms`
  * **Findings:** `CRITICAL: 0 | HIGH: 0 | MEDIUM: 4 | LOW: 5 | INFO: 1`
  * **Detected Issues:**
    * `HDR-HSTS-001` (`MEDIUM`): Missing `Strict-Transport-Security` header
    * `HDR-CSP-001` (`MEDIUM`): Missing `Content-Security-Policy` header
    * `HDR-COOKIE-001` / `HDR-COOKIE-002` (`MEDIUM`): `NEXT_LOCALE` cookie missing `HttpOnly` & `Secure` flags
    * `HDR-COOKIE-003` (`LOW`): `NEXT_LOCALE` cookie missing `SameSite` attribute
    * `PORT-80`, `443`, `8080`, `8443` (`LOW`): Open Cloudflare edge TCP ports
    * `HDR-INFO-001` (`INFO`): `server: cloudflare` header
  * **Clean Checks:** Valid TLS certificate, 0 exposed `/.env` / `/.git` / `.js.map` source maps, and 0 leaked keys across HTML/JS bundles.

---

## 4. Assessment: Strengths vs. Remaining Gaps

* **Where AuditBot Excels Today:**
  * Unified protection across **AI agents (MCP)**, **Git hooks/history**, **live URLs**, and **AWS (S3/IAM/EC2)** in one fast, local-first CLI.
  * Strong signal-to-noise ratio (`0` false positives on `pallets/click` and `cyberalertnepal.com` minified JS; `210` real detections on `OWASP Juice Shop`).
* **Remaining Roadmap for Commercial Readiness:**
  * Expand provider signatures from 27 rules to 100+ providers.
  * Add optional live credential validity verification (active vs. revoked).
  * Add DNS/email security checks (SPF, DMARC, dangling CNAMEs) to `auditbot url`.
  * Build a server-side GitHub App PR gate + central enterprise policy/audit dashboard.
