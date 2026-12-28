# Veracode Red Hat Maven SCA

> **Language:** English | [Español](README.es.md)

Veracode SCA Upload & Scan often flags CVEs on **Red Hat Maven JARs** (`*.redhat-*`, Quarkus, Apache Camel, JBoss EAP, Keycloak/RHBK, AMQ, Data Grid) because it matches them to upstream versions without Red Hat's backported fixes.

`script.py` checks each finding against **Red Hat CSAF VEX** and **OSV.dev**, writes an Excel-ready CSV report and a reviewable JSON plan, and can post comments, propose mitigations, or approve them in Veracode.

> Community tool, not officially supported by Veracode.

### Safety Guarantees

- **Read-only by default:** Running `script.py` without `--mode` never writes to Veracode.
- **Exact JAR evidence only:** Auto-mitigates only proven Red Hat backports (`RH_BACKPORT_FIXED`), upstream version mismatches (`RH_MISCATALOGED_VERSION_FIXED`), or explicit `--rules`. Product-level "not affected" claims are reported for manual review and never mitigated.
- **Never overrides people:** Never modifies `REJECTED` findings and only approves proposals created by this tool (`[RH-VEX-AUTO]`).
- **Two-step review:** Generate a plan first, inspect the CSV/JSON (set `"skip": true` on any item to exclude it), and execute with `--from-plan`.

---

## Quick Start (3 Steps)

### 1. Install (Python 3.9+)

```bash
pip install --no-deps -r requirements.txt
```

*(`--no-deps` skips `httpie`, an unused dependency of `veracode-api-signing`; `requirements.txt` includes every required package.)*

### 2. Configure Veracode Credentials

Create `~/.veracode/credentials` (`%USERPROFILE%\.veracode\credentials` on Windows):

```ini
[default]
veracode_api_key_id = YOUR_API_KEY_ID
veracode_api_key_secret = YOUR_API_KEY_SECRET
```

Or export environment variables instead:

```bash
# Linux / macOS
export VERACODE_API_KEY_ID="YOUR_API_KEY_ID"
export VERACODE_API_KEY_SECRET="YOUR_API_KEY_SECRET"
```

```powershell
# Windows PowerShell
$env:VERACODE_API_KEY_ID = "YOUR_API_KEY_ID"
$env:VERACODE_API_KEY_SECRET = "YOUR_API_KEY_SECRET"
```

### 3. Run a Read-Only Audit

```bash
# Option 1: Check a single application (by name or GUID)
python script.py --app "My App" --include-non-matched --output audit.csv --excel-bom

# Option 2: Check a list of applications (one app name or GUID per line in apps.txt)
python script.py --apps-file apps.txt --include-non-matched --output audit.csv --excel-bom

# Option 3: Check all applications in your Veracode account
python script.py --output audit.csv --excel-bom
```

Each run writes three files without modifying Veracode:

| Output File | What to Do With It |
|---|---|
| `audit.csv` | Open in Excel. Check `Matched`, `Classification`, `Evidence Source`, and `Decision Summary`. |
| `audit_plan.json` | Review planned actions before writing. Set `"skip": true` on any item you want to exclude. |
| `audit_reconciliation.csv` | Verify per-app scan status (`OK`, `NO_SCAN`, `FAILED`) and detected Red Hat product streams. |

---

## Apply Mitigations or Comments (Pick One Workflow)

After reviewing `audit.csv` and `audit_plan.json`, choose the workflow that matches your team's Veracode roles:

### Workflow A: Two-Person Review (`propose` then `approve`)

Best when one person proposes mitigations (`Reviewer` / `Security Lead`) and a second person approves them (`Mitigation Approver`):

```bash
# 1. Reviewer proposes False Positive (FP) mitigations from the reviewed plan
python script.py --mode propose --from-plan audit_plan.json --output propose.csv

# 2. Approver previews pending approvals (read-only, writes nothing)
python script.py --mode approve --dry-run --apps-file apps.txt --output approve_preview.csv

# 3. Approver applies the reviewed approvals
python script.py --mode approve --from-plan approve_preview_plan.json --output approve.csv
```

### Workflow B: Single-Step Propose and Approve

Use when your API credentials have both `Results API` and `Mitigation API` permissions:

```bash
python script.py --mode propose-and-approve --from-plan audit_plan.json --output mitigated.csv
```

### Workflow C: Evidence Comments Only (No Mitigation)

Posts VEX/OSV evidence notes to matching findings without changing their mitigation state:

```bash
python script.py --mode comment --from-plan audit_plan.json --output comments.csv
```

> **Pilot tip:** On your first run against a large portfolio, add `--max-apps 5` during read-only discovery and `--max-mutations 3` on your first write command.

---

## Prerequisites & Veracode Roles

- **Scan type:** Veracode **SCA Upload & Scan** only (`scan_type=SCA&sca_scan_mode=UPLOAD`). Agent-based SCA findings are ignored, and sandbox-only findings are reported as `SANDBOX_ONLY` (Veracode applies SCA mitigations at the application policy level).
- **Network access:** `api.veracode.{com,eu,us}`, `security.access.redhat.com`, and `api.osv.dev` (`HTTPS_PROXY`, `NO_PROXY`, and `--ca-cert` are supported).

| Mode | Required Veracode API Role (UI Role Equivalent) |
|---|---|
| `dry-run`, `comment`, `propose` | `Results API` (`Reviewer` or `Security Lead`) |
| `approve` | `Mitigation API` (`Mitigation Approver`) |
| `propose-and-approve` | Both `Results API` and `Mitigation API` |

---

## Reading the `Classification` Column

| Classification | Auto-Mitigated? | Plain Meaning |
|---|---|---|
| `RH_BACKPORT_FIXED` | **Yes** | Red Hat CSAF VEX confirms this build (or an earlier build on the same upstream branch) fixes the CVE. |
| `RH_MISCATALOGED_VERSION_FIXED` | **Yes** | Veracode matched the Red Hat JAR to an older vulnerable upstream version, while the JAR's real upstream version is already fixed per OSV. |
| `RULE_OVERRIDE` | **Yes** | Matched an enabled rule in your custom `--rules` file. |
| `RH_OLDER_BUILD` | No | Vulnerable build: Red Hat fixed this CVE in a newer build (`RH Fixed Version` shows the upgrade target). |
| `CONFLICT_AFFECTED_IN_VEX` | No | Red Hat VEX marks this build or product stream as `known_affected` or `under_investigation`. Do not mitigate. |
| `RH_PRODUCT_NOT_AFFECTED` | No | Red Hat says its own product stream is not affected (`vulnerable_code_not_present`). Review manually for your application. |
| `RH_FIXED_OTHER_BUILD` | No | A later fixed build exists, either only in legacy `/vex/` data or while another Red Hat product still lists the library as affected. Review manually. |
| `NOT_MATCHED` | No | No Red Hat/OSV mitigation evidence applies (non-Red Hat upstream JARs always land here unless matched by `--rules`). |
| `EVIDENCE_UNAVAILABLE` | No | Could not reach Red Hat or OSV (network error, timeout, or `--offline` cache miss). Always reported; run exits `1`. |
| `EVALUATION_ERROR` | No | Unexpected error evaluating this finding. Always reported; run exits `1`. |

---

## Most Common Flags

| Flag | Example | What It Does |
|---|---|---|
| `--app` | `--app "Billing API"` or `--app 3fa85f64-...` | Target one or more applications by name or GUID (comma-separated, auto-detected). |
| `--apps-file` | `--apps-file apps.txt` | Read app names or GUIDs from a file (one per line, `#` comments allowed). |
| `--mode` | `--mode propose` | `dry-run` (default), `comment`, `propose`, `approve`, or `propose-and-approve`. |
| `--dry-run` | `--mode approve --dry-run` | Preview what any write mode would do (`WOULD_APPROVE`, `WOULD_FP`, etc.) without writing. |
| `--from-plan` | `--from-plan audit_plan.json` | Execute only reviewed items from a plan JSON (re-validating live findings before writing). |
| `--mitigation-action` | `--mitigation-action BYENV` | Mitigation type for propose/approve: `FP` (default), `BYENV`, `BYDESIGN`, `ACCEPTRISK`. |
| `--include-non-matched` | `--include-non-matched` | Include non-mitigated findings in the CSV report (useful for full app audits). |
| `--violates-policy` | `--violates-policy` | Only evaluate findings that violate policy. |
| `--severity-gte` | `--severity-gte 4` | Filter by minimum severity (`0` Info to `5` Very High; `4` = High+). |
| `--output` / `--excel-bom` | `--output audit.csv --excel-bom` | Set CSV output path and add a UTF-8 BOM so Excel opens accents and symbols cleanly. |
| `--cpe-prefix` | `--cpe-prefix cpe:/a:redhat:quarkus:3.20` | Pin an app's Red Hat product stream when SBOM access is unavailable (repeatable). |
| `--max-apps` / `--max-mutations` | `--max-apps 5 --max-mutations 3` | Limit how many apps or write POSTs run in a single execution. |
| `--ca-cert` | `--ca-cert corp-root-ca.pem` | Custom PEM CA bundle for corporate TLS inspection proxies (e.g. Zscaler). |

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Veracode credentials not found` | Set `VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET` or create `~/.veracode/credentials`. |
| `401` / `403` at startup or when writing | Check API roles in [Prerequisites & Veracode Roles](#prerequisites--veracode-roles). On `401`, check your computer clock (HMAC signatures expire after a few minutes). |
| Many `EVIDENCE_UNAVAILABLE` rows | Red Hat or OSV could not be reached. Check proxy settings / `--ca-cert` and re-run (errors are never cached). |
| No product detected on a Quarkus/EAP app | Enable SBOM API access, or pin the stream with `--cpe-prefix cpe:/a:redhat:quarkus:3.20`. |
| `PROPOSED_BY_OTHER` during `approve` | Another user proposed that mitigation; review and approve it in the Veracode UI if appropriate. |
| `FAILED_UNKNOWN` | Connection dropped after sending a POST. Check the finding in Veracode before re-running. |

---

<details>
<summary><strong>Full CLI Reference (All Flags)</strong></summary>

### Modes & Writes

| Flag | Default | Effect |
|---|---|---|
| `--mode MODE` | `dry-run` | `dry-run`, `comment`, `propose`, `approve`, `propose-and-approve`. |
| `--dry-run` | off | Preview any `--mode` (`WOULD_COMMENT`, `WOULD_FP`, `WOULD_APPROVE`, `WOULD_FP+APPROVE`) without writing to Veracode. |
| `--from-plan FILE` | - | Execute `--mode` on a reviewed `*_plan.json`. |
| `--mitigation-action ACTION` | `FP` | `FP`, `BYENV`, `BYDESIGN`, `ACCEPTRISK`. |
| `--max-mutations N` | - | Cap on POST requests in one run (`propose-and-approve` sends 2 POSTs per finding, minimum `2`). |
| `--force` | off | Redo `ALREADY_*` skips in `dry-run` / `comment` / `propose`. Never overrides `REJECTED`, `PROPOSED_BY_OTHER`, or `ANNOTATIONS_FETCH_FAILED`. |
| `--comment-prefix TEXT` | `""` | Custom text placed after `[RH-VEX-AUTO]` (e.g. a Jira/ServiceNow ticket ID). |

### Scope & Filtering

| Flag | Default | Effect |
|---|---|---|
| `--app APPS` | - | Comma-separated application names or GUIDs (auto-detected). |
| `--app-name NAMES` | - | Comma-separated exact application profile names, case-insensitive. |
| `--app-guid GUID` | - | Single application GUID. |
| `--apps-file FILE` | - | One application name or GUID per line (UTF-8 or UTF-16 with BOM). Missing apps are listed and the run exits `1`. |
| `--max-apps N` | - | Limit the number of applications processed. |
| `--include-sandbox` | off | Also inspect sandbox findings (never written; marked `SANDBOX_ONLY`). |
| `--include-closed` | off | Include `CLOSED` findings. |
| `--violates-policy` | off | Only evaluate findings that violate policy. |
| `--severity-gte {0..5}` | - | Minimum severity (`0` Info to `5` Very High). |
| `--cve CVES` | - | Comma-separated CVE IDs (e.g. `CVE-2024-2700,CVE-2025-55163`). |
| `--redhat-jars-only` | off | Skip non-Red Hat JARs (they are `NOT_MATCHED` anyway unless a `--rules` override matches). |
| `--no-sbom` | off | Skip reading the application CycloneDX SBOM for product stream detection. |
| `--require-quarkus-app` | off | Only act on applications containing at least one Quarkus JAR. |
| `--include-non-matched` | off | Add non-mitigated rows to the CSV (`EVIDENCE_UNAVAILABLE` and `EVALUATION_ERROR` are always included). |

*Note:* `--app`, `--app-name`, `--app-guid`, and `--apps-file` are mutually exclusive; blank values exit `2`. Use `--apps-file` if an application name contains a comma.

### Evidence, Output & Connection

| Flag | Default | Effect |
|---|---|---|
| `--rules FILE` | - | Custom JSON overrides and `maven_group_overrides` (see [rules.example.json](rules.example.json)). Invalid JSON, keys, regexes, or CPEs exit `2`. |
| `--cpe-prefix CPE` | auto | Pin product streams, e.g. `cpe:/a:redhat:quarkus:3.20` (repeatable). Major-only CPEs like `quarkus:3` only block or report conflicts. |
| `--no-legacy-vex` | off | Read only `/vex-feed/` documents and disable `/vex/` fallback. |
| `--cache-dir DIR` | per-user | Cache directory for VEX/OSV data and `commented_ledger.json` (`%LOCALAPPDATA%\veracode-rh-maven-sca` on Windows, `$XDG_CACHE_HOME` or `~/.cache/veracode-rh-maven-sca` elsewhere). |
| `--cache-ttl SECONDS` | `86400` | OSV cache TTL (`0` = never expire). VEX documents are revalidated via ETag/Last-Modified each run; 404s are cached for 6 hours. |
| `--offline` | off | Use cached data and `--rules` only; uncached findings become `EVIDENCE_UNAVAILABLE`. |
| `--output FILE` | `veracode_redhat_sca_report.csv` | Primary CSV report path. |
| `--plan-json FILE` | `<output>_plan.json` | Action plan path (with `--from-plan`, defaults to `<output>_<mode>_executed_plan.json`). |
| `--excel-bom` | off | Prepend UTF-8 BOM for Microsoft Excel. |
| `--raw-cells` | off | Disable spreadsheet formula neutralization (`=`, `+`, `-`, `@`). |
| `--profile NAME` | `default` | Profile section in `~/.veracode/credentials`. |
| `--api-base URL` | auto | Override Veracode API base URL (otherwise inferred from API key ID prefix, or `VERACODE_API_BASE`). |
| `--rate-limit RPS` | `3.5` | Maximum Veracode API requests per second across workers. |
| `--max-workers N` | `6` | Concurrent applications processed (`>= 1`). |
| `--page-size N` | `500` | Veracode API page size (`1` to `500`). |
| `--ca-cert FILE` | - | PEM CA bundle for TLS inspection proxies. |
| `--version` | - | Print version and exit. |

</details>

<details>
<summary><strong>Technical Reference (Architecture, Write Guards, Red Hat Feed Changes, Exit Codes & Security)</strong></summary>

### Architecture & Request Flow

```mermaid
flowchart LR
  A["Veracode APIs<br/>Findings v2 + SBOM<br/>+ SCA Annotations"] --> B["Parse JARs +<br/>detect Red Hat<br/>product streams"]
  B --> C["Evidence<br/>Red Hat CSAF VEX<br/>+ OSV.dev"]
  C --> D["Dry run<br/>CSV + plan.json<br/>+ reconciliation CSV"]
  D --> E["Review plan.json"]
  E --> F["--from-plan<br/>comment / propose / approve"]
```

1. **Authentication:** Resolves env vars (`VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET` or `VERACODE_API_ID` / `VERACODE_API_KEY`) or `~/.veracode/credentials`, infers region (`api.veracode.com`, `.eu`, `.us`), and verifies identity via `GET /api/authn/v2/principal` (with `/api/authn/v2/users/self` fallback).
2. **Per-app reads:** Fetches existing annotations (`/srcclr/v3/applications/{guid}/sca_annotations`), CycloneDX SBOM (`/srcclr/sbom/v1/targets/{guid}/cyclonedx?type=application`) for product stream detection, and SCA Upload findings (`/appsec/v2/applications/{guid}/findings?scan_type=SCA&sca_scan_mode=UPLOAD`). If annotations or SBOM fail with an API error, writes are blocked for that app (`ANNOTATIONS_FETCH_FAILED` / `SBOM_FETCH_FAILED`).
3. **JAR & stream matching:** Extracts Red Hat build suffixes (`.redhat-N`, `-redhat-N`, `.SP1-redhat-N`, `.fuse-X-redhat-N`, `.jbossorg-N`, `.eap-X`) and preserves trailing Maven classifiers (`-linux-x86_64`, `-osx-aarch64`, `-jdk17`, `-uber`). Matches exact `artifactId`, `groupId` (when known), PURL type (`jar` or absent), classifier, and canonical Red Hat product stream (`camel_quarkus` aliases `apache_camel_quarkus`; `camel_spring_boot` aliases `apache_camel_spring_boot`; a minor-pinned app like `quarkus:3.20` also satisfies a major-wide `quarkus:3` VEX entry, while `quarkus:3.20` never matches `quarkus:3.15`).
4. **Red Hat VEX feed drift handling (since 2026-12-15):** Red Hat removed many middleware streams (Quarkus, EAP, Camel, Fuse, AMQ, Data Grid, RHBK) from `/vex-feed/` while keeping them in `/vex/`. When `/vex-feed/` has no match or omits the app's middleware stream, the tool consults `/vex/` for exact `fixed` builds and `known_affected` / `under_investigation` blockers (`CONFLICT_AFFECTED_IN_VEX`), never uses legacy `known_not_affected` manifests, and never mitigates a *later* build from legacy-only data (`RH_FIXED_OTHER_BUILD`).
5. **Caching & rate limits:** VEX documents are stored as compact Maven indexes, revalidated via `ETag`/`Last-Modified` on every run, with 6-hour negative caching for `404`s. OSV queries use `POST /v1/querybatch` with `/v1/query` fallback. Each evidence host is capped at 5 req/s, honors `Retry-After`, and cools down after consecutive failures.

### Write Skip Rules

| Situation | `dry-run` / `comment` / `propose` | `approve` / `propose-and-approve` | Overridden by `--force`? |
|---|---|---|---|
| Already accepted | `ALREADY_ACCEPTED` | `ALREADY_ACCEPTED` | Only in `dry-run` / `comment` / `propose` |
| Already proposed | `ALREADY_PROPOSED` (`propose`, `dry-run`) | Approved only if proposed by this tool (`[RH-VEX-AUTO]`) | Only in `propose` / `dry-run` |
| Not proposed yet | - | `NOT_PROPOSED` (`approve`); `propose-and-approve` proposes first | - |
| Already commented (local ledger) | `ALREADY_COMMENTED` (`comment`) | - | Yes |
| Rejected by an approver | `REJECTED_BY_APPROVER` | `REJECTED_BY_APPROVER` | **No** |
| Proposed by someone else / different reason | - | `PROPOSED_BY_OTHER` / `PROPOSED_REASON_MISMATCH` | **No** |
| Annotations fetch failed | `ANNOTATIONS_FETCH_FAILED` | `ANNOTATIONS_FETCH_FAILED` | **No** |
| Finding exists only in a sandbox | `SANDBOX_ONLY` | `SANDBOX_ONLY` | **No** |

`--from-plan` executes only items with a planned action, no `skip_reason`, and `"skip": false` (boolean). Each item is re-verified live (`FINDING_GONE`, `EVIDENCE_CHANGED`) and its comment is regenerated from current evidence. Write POSTs are never retried on 5xx/timeouts (to prevent duplicate annotations) and stop after 5 consecutive POST failures (`NOT_ATTEMPTED`).

### Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Completed cleanly: all targeted apps were read, evaluated, and (if in a write mode) updated. |
| `1` | Needs attention: auth/API error, missing requested app, failed SBOM/annotations fetch, `EVIDENCE_UNAVAILABLE` / `EVALUATION_ERROR` rows, failed write, or `--from-plan` filters matching nothing. Outputs are still written. |
| `2` | Invalid CLI usage or input file (checked before making any API call; nothing written to Veracode). |
| `130` | Interrupted (`Ctrl+C` or `SIGTERM`). Partial outputs are written atomically. |

### Limitations & Security

- Only Red Hat builds (`*.redhat-*`, etc.) are evaluated against VEX/OSV; upstream bundled JARs require an explicit `--rules` override.
- Later Red Hat builds on the same upstream branch are assumed to retain earlier backports (`MEDIUM` confidence) when active `/vex-feed/` coverage exists and no product reports the library affected.
- Standalone `--mode comment` tracks commented findings in `<cache_dir>/commented_ledger.json`; share `--cache-dir` across machines or use `propose` (tracked directly by Veracode).
- Credentials are never written to CSVs, plans, or cache files. GUIDs, CVE IDs, and OSV IDs are strictly validated before URL construction, TLS verification is always enforced, CSV formulas are neutralized by default, and output files are written atomically (writing a timestamped sibling copy if a file is locked open in Excel).

</details>
