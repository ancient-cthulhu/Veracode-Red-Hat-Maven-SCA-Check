# Veracode Red Hat Maven SCA

> **Language:** English | [Español](README.es.md)

`script.py` enriches and streamlines triage of **Veracode SCA Upload & Scan** findings on **Red Hat enterprise Maven distributions** (Red Hat build of Quarkus, Apache Camel, JBoss EAP, Keycloak/RHBK, AMQ Streams/Broker, Data Grid, and related runtimes). In one idempotent pass per application it cross-references SCA Upload & Scan findings against **Red Hat CSAF VEX**, **Red Hat Security Data API (Hydra)**, **GitHub Advisories**, **OSV.dev**, and optional curated JSON rules, producing an auditable read-only `dry-run` report and structured action plan, and optionally posting vendor evidence comments or mitigation workflows via the official Veracode SCA Annotations REST API.

> Community tool, not officially supported by Veracode.

-----

## Before You Run: Critical Caveats

Read these before your first write run (`--mode comment` / `propose` / `approve`), as they prevent unintended scope or permission errors:

1. **SCA Upload & Scan only:** This tool targets **SCA Upload & Scan** findings (`component_id` + `cve_name`) via `/srcclr/v3/applications/{appGuid}/sca_annotations`. SCA Agent-Based findings are automatically skipped.
2. **Annotations are application-scoped:** Veracode SCA Upload & Scan annotations apply at the **Application Profile** level per `(component_id, cve_name)`. Passing `--include-sandbox` inspects sandbox findings too, and mutations are deduplicated per `(app_guid, component_id, cve_name)`.
3. **Use the two-phase `--from-plan` workflow for reviewed rollouts:** Run `--mode dry-run` first, review the CSV and `*_plan.json` (add `"skip": true` or delete any entry you want to exclude), and then execute `--mode comment` / `propose` / `approve` with `--from-plan` so Veracode receives **only** the reviewed items.
4. **Separate roles for proposing vs. approving mitigations:** `--mode comment` and `--mode propose` require `Results API` (or UI `Reviewer` / `Security Lead`). `--mode approve` and `--mode propose-and-approve` require `Mitigation API` (or UI `Mitigation Approver`).
5. **SBOM auto-detection vs. `--cpe-prefix`:** By default the tool calls Veracode's CycloneDX SBOM API (`GET /srcclr/sbom/v1/targets/{appGuid}/cyclonedx?type=application&vulnerability=false`) to detect Red Hat product CPEs even when framework JARs have zero CVEs. If your API account lacks SBOM access (HTTP 403/404), it falls back to findings-based detection; pass `--cpe-prefix` (e.g. `--cpe-prefix cpe:/a:redhat:quarkus:3`) when you want to pin product streams explicitly.
6. **Affected components are never auto-mitigated:** If Red Hat CSAF VEX or Security Data API lists the matching artifact or stream as `known_affected` / `Affected` / `Fix deferred` / `Will not fix` (without an applicable `fixed` version), the finding is flagged as `CONFLICT_AFFECTED_IN_VEX` and skipped.
7. **Standalone comment idempotency uses a local ledger:** Veracode's `GET /sca_annotations` returns `proposed`, `approved`, and `rejected` buckets. To avoid duplicate standalone comments on unmitigated findings, `--mode comment` also tracks posted `(app_guid, component_id, cve_name)` tuples in `<cache_dir>/commented_ledger.json`. Keep `--cache-dir` persistent across runs (or pass `--force` to override).
8. **GitHub Advisories rate limit:** Unauthenticated calls to `api.github.com/advisories` (used only when a miscataloged JAR's Maven `groupId` isn't already known from paths or VEX) are limited to 60 req/hr. Set `GITHUB_TOKEN` for 5,000 req/hr on large first-time runs; responses are cached per CVE.
9. **Pilot with `--max-apps` and `--max-mutations` first:** Always validate your credentials and comment formatting on a small scope (e.g. `--max-apps 5` in dry-run, then `--max-mutations 3` in `--mode comment`) before running across a full portfolio.

-----

## Requirements

|Requirement|Needed for|
|---|---|
|Python 3.9+|Always|
|`requests`, `veracode-api-signing`|Always|
|Veracode API credentials (`Results API` or `Reviewer`/`Security Lead`)|`dry-run`, `comment`, `propose`|
|Veracode `Mitigation API` or `Mitigation Approver` role|`approve`, `propose-and-approve`|
|Outbound HTTPS to `api.veracode.{com,eu,us}`|Always|
|Outbound HTTPS to `security.access.redhat.com`, `access.redhat.com`, `api.osv.dev`, `api.github.com`|Live evidence checks (not needed with `--offline` + local cache / `--rules`)|
|`GITHUB_TOKEN` *(optional)*|Raising GitHub Advisories API quota from 60 to 5,000 req/hr|

```bash
pip install --no-deps -r requirements.txt
```

`--no-deps` avoids pulling `httpie` from `veracode-api-signing`, which this tool does not use.

-----

## Quick Start

1. **Configure credentials** (either `~/.veracode/credentials` or environment variables):

   ```bash
   export VERACODE_API_KEY_ID="your_api_id"
   export VERACODE_API_KEY_SECRET="your_api_secret"
   # Optional: raises GitHub Advisories quota on large first-time runs
   export GITHUB_TOKEN="ghp_..."
   ```

2. **Dry run (read-only):** Evaluates findings and writes `rh_audit.csv`, `rh_audit_plan.json`, and `rh_audit_reconciliation.csv` without modifying Veracode. Scope by `--apps-file` (one app name or GUID per line, `#` comments allowed) or `--max-apps`:

   ```bash
   python script.py \
     --apps-file apps.txt \
     --include-non-matched \
     --output rh_audit.csv \
     --excel-bom
   ```

3. **Review `rh_audit.csv` and `rh_audit_plan.json`:** Inspect the `Classification`, `Veracode Version` vs. `Real Artifact Version`, `VEX URL`, `RHSA URL`, `OSV Vuln ID`, and `Comment Text` columns. To exclude any entry before writing, delete it from `rh_audit_plan.json` or set `"skip": true`.

4. **Pilot comments on the reviewed plan (`--max-mutations 3`):**

   ```bash
   python script.py \
     --mode comment \
     --from-plan rh_audit_plan.json \
     --max-mutations 3 \
     --output rh_comment_pilot.csv
   ```

5. **Propose mitigations (`FP` by default) on the reviewed plan:**

   ```bash
   python script.py \
     --mode propose \
     --mitigation-action FP \
     --from-plan rh_audit_plan.json \
     --output rh_propose_out.csv
   ```

6. **Approve proposed mitigations** *(requires `Mitigation Approver` / `Mitigation API`)*:

   ```bash
   python script.py \
     --mode approve \
     --from-plan rh_audit_plan.json \
     --output rh_approve_out.csv
   ```

> **Unattended scheduled runs?** All modes also run live without `--from-plan` (including `--mode propose-and-approve` for two-step `FP` → `APPROVE` execution).

-----

## How It Works (Execution Order)

```mermaid
flowchart LR
  A["Veracode APIs<br/>Findings v2 + SBOM v1<br/>+ SCA Annotations"] --> B["Parse JARs +<br/>Detect Red Hat CPEs"]
  B --> C["Cross-Check Evidence<br/>Red Hat CSAF VEX / Hydra<br/>+ OSV.dev / GHSA"]
  C --> D["Dry Run Output<br/>CSV + plan.json<br/>+ Reconciliation CSV"]
  D --> E["Review plan.json<br/>edit or skip entries"]
  E --> F["Execute --from-plan<br/>comment / propose / approve<br/>via SCA Annotations API"]
  C -.-> G["Guardrail: known_affected<br/>CONFLICT_AFFECTED_IN_VEX<br/>skipped for manual review"]
```

1. **Startup validation:** Resolves Veracode credentials, auto-detects the region (`api.veracode.com`, `api.veracode.eu`, or `api.veracode.us`) from the API ID prefix, and verifies connectivity via `GET /healthcheck/status`.
2. **Application & inventory fetch (per app):**
   - Reads existing SCA annotations via `GET /srcclr/v3/applications/{appGuid}/sca_annotations?annotation_type=VULNERABILITY`. If this call fails on a write mode (without `--force`), writes for that app are skipped (`ANNOTATIONS_FETCH_FAILED`) so the tool never mutates blind.
   - Reads CycloneDX SBOM via `GET /srcclr/sbom/v1/targets/{appGuid}/cyclonedx?type=application&vulnerability=false` (unless `--no-sbom`) to detect Red Hat product CPEs across all dependencies.
   - Reads SCA Upload & Scan findings via `GET /appsec/v2/applications/{appGuid}/findings?scan_type=SCA` (plus sandboxes if `--include-sandbox`).
3. **Artifact parsing:** Extracts `groupId`, `artifactId`, real build version, and upstream version from Red Hat JARs (`*.redhat-*`, `*.rhelN-redhat-*`, `*.jbossorg-*`, `*.fuse-*`, `*.eap-*`) and bundled upstream JARs inside Red Hat apps (unless `--redhat-jars-only`).
4. **Evidence verification (single-flight disk-cached):**
   - Curated `--rules` overrides (`RULE_OVERRIDE`)
   - Red Hat CSAF VEX (`fixed` on same upstream line + RHSA → `RH_BACKPORT_FIXED` / `RH_MISCATALOGED_VERSION_FIXED`; `known_not_affected` + justification flag → `RH_VEX_NOT_AFFECTED`)
   - Red Hat Security Data API fallback when no CSAF VEX exists (`RH_HYDRA_NOT_AFFECTED`)
   - Bidirectional upstream version reconciliation via GitHub Advisories + OSV.dev (`RH_MISCATALOGED_VERSION_FIXED`), also enriching VEX `fixed` matches with OSV confirmation when available
5. **Mutation pass (write modes only):** Deduplicates per `(app_guid, component_id, cve_name)`, respects `--max-mutations`, submits `POST /srcclr/v3/applications/{appGuid}/sca_annotations`, and records standalone `COMMENT` writes in `commented_ledger.json`.
6. **Atomic reporting:** Writes the CSV report, JSON action plan (never overwriting `--from-plan`), and reconciliation CSV atomically.

-----

## Credentials & Roles

Credentials are read from environment variables first, then `~/.veracode/credentials` (`[default]` or `--profile`):

```ini
# Linux/macOS: ~/.veracode/credentials   Windows: C:\Users\<user>\.veracode\credentials
[default]
veracode_api_key_id = YOUR_API_KEY_ID
veracode_api_key_secret = YOUR_API_KEY_SECRET
```

|Variable|Used for|
|---|---|
|`VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET`|Veracode HMAC authentication (`VERACODE_API_ID` / `VERACODE_API_KEY` also accepted)|
|`VERACODE_API_BASE`|Optional override for Veracode REST API base URL (auto-detected from API ID by default)|
|`GITHUB_TOKEN`|Optional token for higher GitHub Advisories API rate limit (5,000 req/hr vs. 60 req/hr)|

|Mode|Veracode APIs Called|Minimum Role (API Account / UI User)|
|---|---|---|
|`dry-run`|Findings v2, SBOM v1 *(optional)*, `GET sca_annotations`|`Results API` / `Reviewer` or `Security Lead`|
|`comment`|`POST sca_annotations` (`action=COMMENT`)|`Results API` / `Reviewer` or `Security Lead`|
|`propose`|`POST sca_annotations` (`action=FP\|BYENV\|BYDESIGN\|ACCEPTRISK`)|`Results API` / `Reviewer` or `Security Lead`|
|`approve` / `propose-and-approve`|`POST sca_annotations` (`action=APPROVE`)|`Mitigation API` / `Mitigation Approver`|

-----

## Command-Line Reference

### Modes & Mutations

|Flag|Default|Description|
|---|---|---|
|`--mode MODE`|`dry-run`|`dry-run`, `comment`, `propose`, `approve`, or `propose-and-approve`.|
|`--from-plan FILE`|-|Execute `--mode` strictly against a reviewed `*_plan.json`. Never overwrites the input file.|
|`--mitigation-action ACTION`|`FP`|Mitigation category for `propose` / `propose-and-approve`: `FP`, `BYENV`, `BYDESIGN`, `ACCEPTRISK`.|
|`--max-mutations N`|-|Cap total Veracode write mutations applied in a single run.|
|`--force`|False|Ignore idempotency checks (`ALREADY_COMMENTED`, `ALREADY_PROPOSED`, `ALREADY_ACCEPTED`).|
|`--comment-prefix TEXT`|`""`|Optional prefix prepended to posted Veracode comments (after `[RH-VEX-AUTO]`).|

### Scope & Filtering

|Flag|Default|Description|
|---|---|---|
|`--app-name NAMES`|-|Comma-separated exact application names (case-insensitive; mutually exclusive with `--app-guid` and `--apps-file`).|
|`--app-guid GUID`|-|Single Veracode application GUID (mutually exclusive with `--app-name` and `--apps-file`).|
|`--apps-file FILE`|-|File with one Veracode application GUID or exact name per line (`#` comments and blank lines ignored; works with both live runs and `--from-plan`).|
|`--max-apps N`|-|Limit total applications processed.|
|`--include-sandbox`|False|Also inspect sandbox SCA findings (mutations deduplicated per app).|
|`--include-closed`|False|Include `CLOSED` findings in evaluation.|
|`--violates-policy`|False|Evaluate only findings failing policy (client-side filter).|
|`--severity-gte {0..5}`|-|Minimum severity (`0`=Info .. `5`=Very High).|
|`--cve CVES`|-|Comma-separated CVE IDs to restrict evaluation.|
|`--redhat-jars-only`|False|Evaluate only Red Hat-suffixed JARs (skip bundled upstream JARs).|
|`--no-sbom`|False|Disable Veracode CycloneDX SBOM lookup for Red Hat product auto-detection.|
|`--require-quarkus-app`|False|Only plan/apply actions on apps containing at least one Quarkus artifact.|
|`--include-non-matched`|False|Include evaluated findings without a match in the CSV output.|

### Evidence, Output & Connection

|Flag|Default|Description|
|---|---|---|
|`--rules FILE`|-|Optional JSON rulebook / overrides file (see [rules.example.json](rules.example.json)).|
|`--cpe-prefix CPE`|-|Repeatable. Pin Red Hat CPE prefix(es) in CSAF VEX / Hydra instead of per-app auto-detection.|
|`--cache-dir DIR`|`.cache/veracode_redhat_sca`|Directory for cached VEX, Hydra, GitHub Advisory, OSV responses, and `commented_ledger.json`.|
|`--cache-ttl SECONDS`|`86400`|Cache TTL in seconds (`0` = never expire).|
|`--offline`|False|Disable outbound calls to Red Hat, GitHub, and OSV (cache + `--rules` only).|
|`--output FILE`|`veracode_redhat_sca_report.csv`|Primary CSV report path.|
|`--plan-json FILE`|`<output_stem>_plan.json`|Custom JSON action plan path.|
|`--excel-bom`|False|Write UTF-8 BOM on CSV files for Excel.|
|`--raw-cells`|False|Write CSV cells verbatim (disables spreadsheet formula neutralization).|
|`--profile NAME`|`default`|Section name in `~/.veracode/credentials`.|
|`--api-base URL`|Auto|Override Veracode REST API base URL.|
|`--rate-limit RPS`|`3.5`|Max Veracode API requests per second (shared token bucket across workers).|
|`--max-workers N`|`6`|Concurrent worker threads across applications.|
|`--page-size N`|`500`|Veracode pagination page size (`1`–`500`).|
|`--ca-cert FILE`|-|Custom CA bundle (`.pem`) for corporate SSL inspection (e.g. Zscaler).|

-----

## Classifications & Safety Guardrails

|Classification|Matched?|Meaning|
|---|---|---|
|`RH_VEX_NOT_AFFECTED`|Yes|Red Hat CSAF VEX marks the exact artifact or detected product component as `known_not_affected` (captures justification flag such as `vulnerable_code_not_present`).|
|`RH_BACKPORT_FIXED`|Yes|Red Hat CSAF VEX marks the Red Hat build as `fixed` on the same upstream line (`real_version >= fixed_version`), capturing the RHSA URL.|
|`RH_HYDRA_NOT_AFFECTED`|Yes|Red Hat Security Data API (`package_state`) marks the detected product component as `Not affected` when no CSAF VEX document exists.|
|`RH_MISCATALOGED_VERSION_FIXED`|Yes|JAR upstream version differs from the matched upstream version; confirmed fixed by Red Hat CSAF VEX (RHSA) and/or OSV.dev (matched version affected, actual upstream version unaffected).|
|`RULE_OVERRIDE`|Yes|Matched an enabled entry in `--rules`.|
|`CONFLICT_AFFECTED_IN_VEX`|No|Red Hat CSAF VEX or Security Data API marks the component/stream as affected (`known_affected` / `Affected` / `Fix deferred` / `Will not fix`). Never auto-mitigated.|
|`NOT_MATCHED`|No|No authoritative Red Hat VEX, Hydra, OSV, or rule match found.|

**Built-in guardrails:**
- **No cross-branch `fixed` extrapolation:** A VEX `fixed` entry on `3.8.4.redhat-00002` never mitigates `3.9.1.redhat-00001`.
- **Exact match only for bundled upstream JARs:** Non-Red-Hat JARs bundled in a Red Hat app never match unversioned stream-level VEX entries.
- **No blind writes:** Failed `GET sca_annotations` blocks mutations for that app (`ANNOTATIONS_FETCH_FAILED`).

-----

## Output Files & Exit Codes

CSV cells starting with `=`, `+`, `-`, `@`, tab, CR, or LF are prefixed with `'` unless `--raw-cells` is passed. All files are written atomically.

|File|Content|
|---|---|
|`<output>.csv`|Per-finding evaluation, version comparison, VEX/RHSA/OSV evidence URLs, planned action, execution status, and comment text.|
|`<output>_plan.json`|Structured JSON plan compatible with `--from-plan` (never overwrites the input plan when running `--from-plan`).|
|`<output>_reconciliation.csv`|Expected vs. retrieved finding counts, detected Red Hat products, and fetch status (`OK`, `NO_SCAN`, `MISMATCH`, `FAILED`) per app/context.|
|`<cache_dir>/commented_ledger.json`|Local idempotency ledger of `(app_guid, component_id, cve_name)` tuples already commented by `--mode comment`.|

|Exit Code|Meaning|
|---|---|
|`0`|Complete: all API fetches and mutations succeeded.|
|`1`|Incomplete: authentication/permission error, context fetch failure, or failed mutation (inspect `*_reconciliation.csv` and `Execution Detail`).|
|`2`|Invalid arguments, unreadable `--rules` / `--from-plan`, or invalid output path.|
|`130`|Interrupted (`Ctrl+C`); queued apps cancelled cleanly.|

-----

## Troubleshooting

|Symptom|Fix|
|---|---|
|`Veracode credentials not found`|Set `VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET` or configure `~/.veracode/credentials`.|
|`HTTP 401` / `HTTP 403` on `POST .../sca_annotations`|Verify API account roles: `Results API` for `comment`/`propose`; `Mitigation API` (or UI `Mitigation Approver`) for `approve`.|
|0 matches on a Quarkus app whose only CVEs are in Netty|Ensure SBOM access is available (do not pass `--no-sbom`), or pin the stream explicitly with `--cpe-prefix cpe:/a:redhat:quarkus:3`.|
|Missing `groupId` / slow OSV lookups on unknown libraries|Export `GITHUB_TOKEN` to raise GitHub Advisories quota to 5,000 req/hr, or add `maven_group_overrides` in `--rules`.|
|Corporate proxy / Zscaler SSL error|Pass `--ca-cert /path/to/corporate-bundle.pem`.|
|Standalone `--mode comment` re-commenting across machines|Share or persist `--cache-dir` (which holds `commented_ledger.json`), or move findings to `--mode propose` where Veracode tracks status natively.|

-----

## Security Notes

- Default mode is read-only (`--dry-run`); Veracode is never modified unless an explicit write `--mode` is passed.
- Credentials are read from `~/.veracode/credentials` or environment variables and never written to reports, plans, or cache files.
- All HTTP calls use per-thread sessions, shared rate limiting, `Retry-After` handling, and fail-fast authentication errors (`401`/`403` are never retried).
- CSV outputs neutralize spreadsheet formulas by default and use atomic temp-file replacement.

-----

## Running Tests

```bash
python -m unittest discover -s tests -v
```
