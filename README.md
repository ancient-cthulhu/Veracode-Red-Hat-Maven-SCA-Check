# Veracode Red Hat Maven SCA

> **Language:** English | [Español](README.es.md)

`script.py` triages **Veracode SCA Upload & Scan** findings on **Red Hat Maven builds** (Red Hat build of Quarkus, Apache Camel, JBoss EAP, Keycloak/RHBK, AMQ, Data Grid and related runtimes). For each finding on a `*.redhat-*` JAR it checks the **Red Hat CSAF VEX feed** and **OSV.dev**, writes a read-only report and a reviewable action plan, and can post evidence comments or mitigations through the Veracode SCA Annotations REST API.

> Community tool, not officially supported by Veracode.

- **Mitigates only on evidence about the exact JAR.** A Red Hat `fixed` build at or below the JAR's build on the same upstream line, or OSV showing Veracode matched a different upstream version. Red Hat "not affected" statements describe Red Hat's own products, so they are reported for review and never mitigated.
- **Never overrides people.** It approves only proposals it made itself (`[RH-VEX-AUTO]` marker and the same reason). It never touches a rejected finding, and `--force` doesn't change either rule.
- **Two-phase writes.** A `dry-run` plan shows exactly what a write run would do. `--from-plan` executes only the reviewed items and re-checks each one live before writing.
- **Failures are visible.** One failing app, an evidence outage or a failed write is reported per row, outputs are still written, and the run exits `1`.

-----

## Before You Run

1. **SCA Upload & Scan only.** Findings are read with `scan_type=SCA&sca_scan_mode=UPLOAD`. Agent-based findings are skipped.
2. **Annotations are application-level** per `(component_id, cve_name)`. With `--include-sandbox`, findings that exist only in a sandbox are reported but never written (`SANDBOX_ONLY`); Veracode doesn't support SCA mitigation in sandboxes.
3. **Review before writing.** Run `--mode dry-run`, review the CSV and `*_plan.json` (set `"skip": true` to exclude an item), then run the write mode with `--from-plan`.
4. **Roles.** Reading, `comment` and `propose` need `Results API` (UI: `Reviewer` / `Security Lead`). `approve` needs `Mitigation API` (UI: `Mitigation Approver`). `propose-and-approve` needs both.
5. **Product detection.** The tool reads the app's CycloneDX SBOM to find the Red Hat product and minor version (e.g. `cpe:/a:redhat:quarkus:3.20`), even when the framework JARs have no CVEs. Without SBOM access (HTTP 403/404) it falls back to the findings; `--cpe-prefix` pins the stream.
6. **Pilot first.** Try `--max-apps 5` in dry-run, then `--max-mutations 3` in a write mode.

-----

## Install

```bash
pip install --no-deps -r requirements.txt
```

Python 3.9+. `--no-deps` skips `httpie`, which `veracode-api-signing` declares but this tool doesn't use; `requirements.txt` lists every package actually needed.

Network: `api.veracode.{com,eu,us}`, `security.access.redhat.com`, and `api.osv.dev` (OSV is only called for a Red Hat build whose Veracode version differs from its upstream version).

-----

## Quick Start

```bash
# Credentials: ~/.veracode/credentials or environment variables
export VERACODE_API_KEY_ID="your_api_id"
export VERACODE_API_KEY_SECRET="your_api_secret"

# 1. Read-only run: writes rh_audit.csv, rh_audit_plan.json, rh_audit_reconciliation.csv
python script.py --apps-file apps.txt --include-non-matched --output rh_audit.csv --excel-bom

# 2. Pilot comments on the reviewed plan
python script.py --mode comment --from-plan rh_audit_plan.json --max-mutations 3 --output rh_comment_pilot.csv

# 3. Propose FP mitigations on the reviewed plan
python script.py --mode propose --mitigation-action FP --from-plan rh_audit_plan.json --output rh_propose.csv

# 4. Preview approvals read-only before approving (Mitigation Approver)
python script.py --mode approve --dry-run --output rh_approve_preview.csv

# 5. Approve the tool's own proposals from the reviewed plan
python script.py --mode approve --from-plan rh_approve_preview_plan.json --output rh_approve.csv
```

`apps.txt` has one application name or GUID per line (`#` comments allowed; UTF-8 or UTF-16 with BOM). All modes also run live without `--from-plan`, including `propose-and-approve` (FP, then APPROVE).

-----

## How It Works

```mermaid
flowchart LR
  A["Veracode APIs<br/>Findings v2 + SBOM<br/>+ SCA Annotations"] --> B["Parse JARs +<br/>detect Red Hat<br/>product streams"]
  B --> C["Evidence<br/>Red Hat CSAF VEX feed<br/>+ OSV.dev"]
  C --> D["Dry run<br/>CSV + plan.json<br/>+ reconciliation CSV"]
  D --> E["Review plan.json"]
  E --> F["--from-plan<br/>comment / propose / approve"]
```

1. **Startup:** resolves credentials, picks the region from the API ID prefix (as `veracode-api-signing` does), and checks the credentials with `GET /api/authn/v2/principal`.
2. **Per application:**
   - `GET /srcclr/v3/applications/{guid}/sca_annotations`: existing proposals, approvals and rejections. If this fails, the app gets no writes (`ANNOTATIONS_FETCH_FAILED`), with or without `--force`.
   - `GET /srcclr/sbom/v1/targets/{guid}/cyclonedx?type=application`: Red Hat product streams (unless `--no-sbom`).
   - `GET /appsec/v2/applications/{guid}/findings?scan_type=SCA&sca_scan_mode=UPLOAD` (plus sandboxes with `--include-sandbox`).
3. **JAR parsing:** splits the Red Hat suffix from the end of the version (`.redhat-N`, `-redhat-N`, `.SP1-redhat-N`, `.fuse-X-redhat-N`, `.jbossorg-N`, `.eap-X`) and preserves any trailing Maven classifier (such as `-linux-x86_64`, `-osx-aarch64`, `-jdk17` or `-uber`). The groupId comes from the component path, `maven_group_overrides`, the VEX document or OSV.
4. **Evidence:** see [Classifications](#classifications). VEX documents are cached as compact Maven indexes and revalidated each run with ETag/Last-Modified; a 404 is remembered for 6 hours. Errors are never cached. Each Red Hat / OSV host gets at most 5 requests/s, `Retry-After` is honoured (up to 60 s; longer pauses that host), and after 5 failures in a row a host is paused for 60 s (doubling, max 600 s) and then retried.
5. **Writes:** `POST /srcclr/v3/applications/{guid}/sca_annotations`, deduplicated per `(app, component, CVE)`. POSTs are not retried after a 5xx or timeout (a retry could duplicate the write); they are retried only on 429 and connection errors. Writes never follow redirects. If the SBOM read fails (5xx, HTML, bad shape), the app gets no writes (`SBOM_FETCH_FAILED`).
6. **Outputs:** CSV, plan and reconciliation CSV are written atomically, also after failures, Ctrl-C and SIGTERM, and also when the run stops before any app (credentials, connectivity, application list): the reconciliation CSV then has one `FAILED` / `INTERRUPTED` row.

-----

## Classifications

| Classification | Mitigated? | Meaning |
|---|---|---|
| `RH_BACKPORT_FIXED` | Yes | Red Hat VEX lists this exact build as `fixed` (confidence HIGH). A later build of the same upstream version and build family also counts if the VEX feed still lists the library and no Red Hat product lists it as affected, or if the fix is in the app's own product minor version (confidence MEDIUM). |
| `RH_MISCATALOGED_VERSION_FIXED` | Yes | Red Hat build only. Veracode's version is affected per OSV, the JAR's real upstream version isn't, and Red Hat didn't have to ship a newer build of that upstream version. |
| `RULE_OVERRIDE` | Yes | An enabled entry in `--rules`. |
| `RH_PRODUCT_NOT_AFFECTED` | No | Red Hat says the app's product minor version isn't affected (`vulnerable_code_not_present`). It's a statement about Red Hat's product, not your use of the JAR: review it. |
| `RH_FIXED_OTHER_BUILD` | No | A later build of the same upstream version exists, but another product still lists the library as affected, or the fixed build is only in the legacy `/vex/` data. |
| `RH_OLDER_BUILD` | No | Red Hat fixed this upstream version in a later build; `RH Fixed Version` is the upgrade target. |
| `CONFLICT_AFFECTED_IN_VEX` | No | Red Hat lists the library as `known_affected` / `under_investigation` for the app's product (in the feed, or in the legacy `/vex/` document when the feed no longer lists it). |
| `EVIDENCE_UNAVAILABLE` | No | Red Hat or OSV failed (5xx, timeout, 403/429, invalid JSON, or `--offline` with nothing cached). Always reported; the run exits `1`. |
| `EVALUATION_ERROR` | No | Unexpected error for this finding. Always reported; the run exits `1`. |
| `NOT_MATCHED` | No | No usable evidence. Non-Red Hat JARs always end here unless a rule matches: Veracode's hash-based version beats a file name. |

**Evidence sources:** the GA Red Hat VEX feed `security.access.redhat.com/data/csaf/v2/vex-feed/{year}/cve-YYYY-NNNN.json`. When the feed has no match, the deprecated `/vex/` documents are read for `fixed` and `known_affected` / `under_investigation` entries; their `known_not_affected` product manifests are never used. `--no-legacy-vex` turns this off. For OSV, the CVE record's GHSA aliases give the Maven package, and `POST /v1/querybatch` (with `/v1/query` fallback) compares versions.

**Red Hat feed changes (since 2026-12-15):** Red Hat is removing middleware products (EAP, Quarkus, Camel, Fuse, AMQ, Data Grid, RH-SSO/RHBK and others) from `/vex-feed/`; middleware-only documents are deleted. The legacy `/vex/` documents still have them. So the tool:
- never mitigates a later build from legacy-only data (`RH_FIXED_OTHER_BUILD`);
- reports legacy `known_affected` / `under_investigation` statements as `CONFLICT_AFFECTED_IN_VEX`;
- finds the groupId for OSV from the legacy document, then the CVE's OSV advisories, then `maven_group_overrides` and the shipped `rh_maven_sca/data/redhat_group_map.json` (artifactIds with exactly one groupId in Red Hat's legacy data; your overrides win). A wrong group gives no OSV match, never a mitigation.

**Matching rules:** artifactId must be equal, groupId must be equal when both are known, purl `type` must be `jar` (or absent), and classifiers must match. Products are compared by canonical Red Hat product name (`camel_quarkus` and `apache_camel_quarkus` map together, as do `camel_spring_boot` and `apache_camel_spring_boot`) and minor version (`quarkus:3.20` is not `quarkus:3.15`, while a `quarkus:3.20` app also satisfies a major-wide `quarkus:3` VEX entry; `apache_camel` is not `apache_camel_quarkus`). In `--rules`, optional `group_id` and `cpe` fields restrict an override to matching artifacts and detected/pinned product streams.

-----

## Write Rules

| Situation | `dry-run` / `comment` / `propose` | `approve` / `propose-and-approve` | Overridden by `--force`? |
|---|---|---|---|
| Finding already accepted | `ALREADY_ACCEPTED` | `ALREADY_ACCEPTED` | Only in `dry-run` / `comment` / `propose` |
| Already proposed | `ALREADY_PROPOSED` (`propose`, `dry-run`) | Approved only if it is this tool's proposal | Only in `propose` / `dry-run` |
| Not proposed yet | - | `NOT_PROPOSED` (`approve`); `propose-and-approve` proposes first | - |
| Already commented (ledger) | `ALREADY_COMMENTED` (`comment`) | - | Yes |
| Rejected by an approver | `REJECTED_BY_APPROVER` | `REJECTED_BY_APPROVER` | **No** |
| Proposal by someone else / other reason | - | `PROPOSED_BY_OTHER` / `PROPOSED_REASON_MISMATCH` | **No** |
| Annotations fetch failed | `ANNOTATIONS_FETCH_FAILED` | `ANNOTATIONS_FETCH_FAILED` | **No** |
| Finding only in a sandbox | `SANDBOX_ONLY` | `SANDBOX_ONLY` | **No** |

`--from-plan` runs only items with a planned action, no `skip_reason` and `"skip": false`. `skip` must be a JSON boolean, otherwise the run exits `2` before any request. The plan records its `--mitigation-action` and filters; using a different action exits `2`. Each item is re-checked live (`FINDING_GONE`, `EVIDENCE_CHANGED`), and the comment is regenerated from current evidence, so edits to the plan's comment text are ignored.

`--max-mutations` counts POSTs (`propose-and-approve` uses 2 per finding, so it needs at least 2). The write pass stops after 5 failed POSTs in a row; the remaining rows are `NOT_ATTEMPTED`. A POST that fails after it was sent, or gets a 3xx or non-JSON 2xx reply, is `FAILED_UNKNOWN`: it may have been applied, so check Veracode before re-running. A successful POST shows Veracode's result in `Execution Detail`, e.g. `FP:state_changed=True,status=PROPOSED`.

Annotation history is read newest-first. A proposal counts as the tool's own only if it is the latest proposal and carries the `[RH-VEX-AUTO]` marker; if the order can't be told from the timestamps, every candidate proposal must carry the marker. Findings without a CVE (`SRCCLR-SID-*`) are never annotated.

-----

## Credentials

Environment variables first, then `~/.veracode/credentials` (`[default]` or `--profile`):

```ini
[default]
veracode_api_key_id = YOUR_API_KEY_ID
veracode_api_key_secret = YOUR_API_KEY_SECRET
```

| Variable | Use |
|---|---|
| `VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET` | HMAC credentials (`VERACODE_API_ID` / `VERACODE_API_KEY` also accepted). |
| `VERACODE_API_BASE` | Overrides the API base URL (default: from the API ID prefix; an unknown prefix exits `2`). |

-----

## Command-Line Reference

### Modes & Writes

| Flag | Default | Effect |
|---|---|---|
| `--mode MODE` | `dry-run` | `dry-run`, `comment`, `propose`, `approve`, `propose-and-approve`. |
| `--dry-run` | off | Preview any `--mode` (`WOULD_COMMENT`, `WOULD_FP`, `WOULD_APPROVE`, `WOULD_FP+APPROVE`) without writing to Veracode. |
| `--from-plan FILE` | - | Execute `--mode` on a reviewed `*_plan.json` (see [Write Rules](#write-rules)). |
| `--mitigation-action ACTION` | `FP` | `FP`, `BYENV`, `BYDESIGN`, `ACCEPTRISK`. |
| `--max-mutations N` | - | Cap on POST requests in one run. |
| `--force` | off | Redo `ALREADY_*` skips in `dry-run` / `comment` / `propose`. Doesn't override the rules marked **No** above. |
| `--comment-prefix TEXT` | `""` | Text after the `[RH-VEX-AUTO]` marker (e.g. a ticket ID). |

### Scope

| Flag | Default | Effect |
|---|---|---|
| `--app-name NAMES` | - | Comma-separated exact names, case-insensitive. |
| `--app-guid GUID` | - | One application GUID. |
| `--apps-file FILE` | - | One name or GUID per line. Missing apps are listed and the run exits `1`. |
| `--max-apps N` | - | Limit the number of applications. |
| `--include-sandbox` | off | Also read sandbox findings (never written). |
| `--include-closed` | off | Include `CLOSED` findings. |
| `--violates-policy` | off | Only findings that violate policy. |
| `--severity-gte {0..5}` | - | Minimum severity (`0` Info to `5` Very High). |
| `--cve CVES` | - | Comma-separated CVE IDs. |
| `--redhat-jars-only` | off | Skip non-Red Hat JARs (they are `NOT_MATCHED` anyway unless a rule matches). |
| `--no-sbom` | off | Don't read the SBOM for product detection. |
| `--require-quarkus-app` | off | Only act on apps that contain a Quarkus JAR. |
| `--include-non-matched` | off | Add non-mitigated rows to the CSV (`EVIDENCE_UNAVAILABLE` / `EVALUATION_ERROR` are always included). |

`--app-name`, `--app-guid` and `--apps-file` are mutually exclusive; blank values exit `2`. Use `--apps-file` for names that contain commas.

### Evidence, Output & Connection

| Flag | Default | Effect |
|---|---|---|
| `--rules FILE` | - | Curated overrides and `maven_group_overrides` ([rules.example.json](rules.example.json)). Invalid JSON, keys, regexes or CPEs exit `2`. |
| `--cpe-prefix CPE` | auto | Pin product streams, e.g. `cpe:/a:redhat:quarkus:3.20` (repeatable). A major-only CPE such as `quarkus:3` only blocks or reports conflicts. |
| `--no-legacy-vex` | off | Read only the `/vex-feed/` documents. |
| `--cache-dir DIR` | per-user | VEX/OSV cache and `commented_ledger.json`. Default `%LOCALAPPDATA%\veracode-rh-maven-sca` (Windows), `$XDG_CACHE_HOME` or `~/.cache/veracode-rh-maven-sca`. |
| `--cache-ttl SECONDS` | `86400` | OSV cache TTL (`0` = never expire). VEX documents are revalidated every run; a 404 is remembered for 6 hours. |
| `--offline` | off | Cache and `--rules` only; anything not cached is `EVIDENCE_UNAVAILABLE`. |
| `--output FILE` | `veracode_redhat_sca_report.csv` | CSV report. |
| `--plan-json FILE` | `<output>_plan.json` | Plan path (with `--from-plan`: `<output>_<mode>_executed_plan.json`). |
| `--excel-bom` | off | UTF-8 BOM for Excel. |
| `--raw-cells` | off | Don't neutralize spreadsheet formulas. |
| `--profile NAME` | `default` | Section in `~/.veracode/credentials`. |
| `--api-base URL` | auto | Veracode API base URL. |
| `--rate-limit RPS` | `3.5` | Veracode requests per second, shared by all workers (finite, > 0). |
| `--max-workers N` | `6` | Applications processed concurrently (≥ 1). |
| `--page-size N` | `500` | Veracode page size (1 to 500). |
| `--ca-cert FILE` | - | CA bundle for TLS inspection proxies (e.g. Zscaler). |

The output, plan, reconciliation and `--from-plan` paths must all differ (otherwise exit `2`).

-----

## Outputs & Exit Codes

| File | Content |
|---|---|
| `<output>.csv` | One row per finding: versions, classification, confidence, evidence source, plain-text decision summary, VEX/RHSA/OSV evidence, existing annotation status, planned action, skip reason, execution status, comment. |
| `<output>_plan.json` | Plan for `--from-plan`, with run `status`, mitigation action and filters. |
| `<output>_reconciliation.csv` | Per app/context: expected vs. retrieved findings, detected products, status `OK`, `NO_SCAN`, `MISMATCH`, `DEGRADED` (evidence unavailable), `FAILED`, `NOT_PROCESSED`. |
| `<cache_dir>/commented_ledger.json` | Findings already commented by `--mode comment`. Locked while updated, so runs can share one cache dir. A corrupt ledger exits `2` in comment mode. |

`--rules`, `--from-plan`, `--apps-file`, ledger and credentials files may be UTF-8 with BOM or UTF-16. JSON must be standard: `NaN`, `Infinity` and very deep nesting exit `2`.

CSV cells starting with `=`, `+`, `-`, `@`, tab, CR or LF get a leading `'` unless `--raw-cells` is set. If an output file is locked (e.g. open in Excel), the tool says so and writes a timestamped copy next to it.

| Exit | Meaning |
|---|---|
| `0` | Everything was read, evaluated and written. |
| `1` | Something needs attention: auth error, failed app or context, failed SBOM read, `EVIDENCE_UNAVAILABLE` / `EVALUATION_ERROR` rows, failed or unknown write, a requested app not found, or `--from-plan` app filters that match no plan item. Outputs are still written; check the reconciliation CSV and `Execution Detail`. |
| `2` | Checked before any request: invalid arguments (e.g. a `--cve` not shaped `CVE-YYYY-NNNN`, an `--app-guid` that isn't a GUID, a non-https `--api-base` other than localhost), unreadable `--rules` / `--from-plan` / ledger, a plan item without a valid app GUID, component ID or CVE, a missing or non-PEM CA bundle, an unusable `--cache-dir`, or an output path that is an input file or too long. Nothing was written to Veracode. |
| `130` | Interrupted (Ctrl+C or SIGTERM). Partial outputs are written. |

-----

## Limitations

- Only Red Hat builds are evaluated against Red Hat and OSV evidence. Bundled upstream JARs need a `--rules` override.
- A later Red Hat build of the same upstream version is assumed to keep earlier backports (confidence MEDIUM). Red Hat VEX only lists the builds it shipped.
- Product detection relies on Red Hat JARs or the SBOM. A product whose JARs Veracode doesn't report falls back to "no product", which blocks stream-level decisions.
- Standalone comments are tracked in a local ledger. Share `--cache-dir` between machines, or use `propose`, which Veracode tracks itself.
- Since 2026-12-15 Red Hat publishes fewer middleware builds in `/vex-feed/`. Exact fixed builds that were only in the feed can no longer be confirmed, so fewer findings are mitigated than before (on the test corpus, 7 % fewer with the feed of 2026-12-19, none wrong).
- `redhat_group_map.json` is a snapshot of Red Hat's legacy data. New artifacts are missing until it is rebuilt; add them to `maven_group_overrides`.

-----

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Veracode credentials not found` | Set `VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET` or `~/.veracode/credentials`. |
| `401` / `403` at startup or on `POST /srcclr/v3/applications/{guid}/sca_annotations` | Check the roles in [Before You Run](#before-you-run). On `401`, also check the computer clock: HMAC signatures expire, and the message shows the measured skew. |
| Many `EVIDENCE_UNAVAILABLE` rows | Red Hat or OSV unreachable: check the proxy / `--ca-cert`, then re-run (errors aren't cached). |
| No product detected on a Quarkus app | Allow SBOM access, or pass `--cpe-prefix cpe:/a:redhat:quarkus:3.20`. |
| `PROPOSED_BY_OTHER` on approve | Someone else proposed that mitigation; approve it in the Veracode UI if you agree. |
| `FAILED_UNKNOWN` | The POST may have been applied; check the finding in Veracode before re-running. |

-----

## Security Notes

- `--mode dry-run` is the default and never writes to Veracode.
- Credentials are never written to reports, plans or cache files.
- `401`/`403` responses are never retried; `Retry-After` is honoured.
- Application GUIDs, CVE IDs and OSV IDs are validated before they go into a URL. `HTTPS_PROXY` / `NO_PROXY` are honoured for all hosts; TLS verification is never turned off.
- Spreadsheet formulas are neutralized and files are replaced atomically.
