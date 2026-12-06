from __future__ import annotations

import csv
import datetime as dt
import json
import os
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

from .evidence import EvidenceDecision, EvidenceResolver
from .parser import (
    ParsedArtifact,
    detect_app_redhat_products,
    parse_maven_artifact,
)
from .veracode_client import VeracodeApiError, VeracodeAuthError, VeracodeClient

COMMENT_MARKER = "[RH-VEX-AUTO]"
MAX_COMMENT_LENGTH = 1800

SEVERITY_LABEL: dict[int, str] = {
    5: "Very High",
    4: "High",
    3: "Medium",
    2: "Low",
    1: "Very Low",
    0: "Informational",
}

REPORT_FIELDNAMES: list[str] = [
    "Application Name",
    "Application GUID",
    "Context",
    "Detected Red Hat Products",
    "Artifact Type",
    "Component ID",
    "Component Filename",
    "Resolved Maven GAV",
    "CVE",
    "Severity",
    "Violates Policy",
    "Finding Status",
    "Finding Resolution",
    "Veracode Version",
    "Real Artifact Version",
    "Upstream Version",
    "Classification",
    "Confidence",
    "Matched",
    "VEX Status",
    "VEX Justification",
    "VEX CPE",
    "VEX URL",
    "RHSA URL",
    "RH Fixed Version",
    "OSV Vuln ID",
    "OSV Fixed Version",
    "Override Rule ID",
    "Existing Annotation Status",
    "Existing Annotation Reason",
    "Planned Action",
    "Skip Reason",
    "Execution Status",
    "Execution Detail",
    "Comment Text",
]

RECON_FIELDNAMES: list[str] = [
    "Application Name",
    "Application GUID",
    "Context",
    "Detected Red Hat Products",
    "Expected Findings",
    "Retrieved Findings",
    "Evaluated Findings",
    "Red Hat JAR Findings",
    "Matched Findings",
    "Status",
    "Detail",
]


@dataclass
class RunConfig:
    mode: str = "dry-run"
    mitigation_action: str = "FP"
    include_sandbox: bool = False
    include_closed: bool = False
    violates_policy_only: bool = False
    severity_gte: Optional[int] = None
    cve_filter: frozenset[str] = frozenset()
    require_quarkus_app: bool = False
    redhat_jars_only: bool = False
    use_sbom: bool = True
    include_non_matched: bool = False
    force: bool = False
    max_mutations: Optional[int] = None
    max_workers: int = 6
    page_size: int = 500
    comment_prefix: str = ""
    excel_bom: bool = False
    raw_cells: bool = False
    ledger_path: Optional[Path] = None


@dataclass
class ExistingAnnotationState:
    status: str = ""
    reason: str = ""
    latest_comment: str = ""
    has_auto_comment: bool = False


@dataclass
class EvaluatedFindingRow:
    app_name: str
    app_guid: str
    context_name: str
    detected_rh_products: str
    artifact_type: str
    component_id: str
    component_filename: str
    resolved_maven_gav: str
    cve_name: str
    severity_num: int
    severity_label: str
    violates_policy: bool
    finding_status: str
    finding_resolution: str
    veracode_version: str
    real_artifact_version: str
    upstream_version: str
    classification: str
    confidence: str
    matched: bool
    vex_status: str
    vex_justification: str
    vex_cpe: str
    vex_url: str
    rhsa_url: str
    rh_fixed_version: str
    osv_vuln_id: str
    osv_fixed_version: str
    override_id: str
    existing_annotation_status: str
    existing_annotation_reason: str
    planned_action: str
    skip_reason: str
    execution_status: str
    execution_detail: str
    comment_text: str


@dataclass
class ReconciliationRow:
    app_name: str
    app_guid: str
    context_name: str
    detected_rh_products: str
    expected_findings: int
    retrieved_findings: int
    evaluated_findings: int
    redhat_jar_findings: int
    matched_findings: int
    status: str
    detail: str


@dataclass
class RunSummary:
    apps_processed: int = 0
    contexts_processed: int = 0
    total_sca_findings: int = 0
    evaluated_findings: int = 0
    redhat_jar_findings: int = 0
    matched_findings: int = 0
    planned_mutations: int = 0
    applied_mutations: int = 0
    skipped_findings: int = 0
    failed_mutations: int = 0
    context_failures: int = 0
    complete: bool = True


class CommentLedger:
    def __init__(self, path: Optional[Path]) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._keys: set[str] = set()
        if self.path and self.path.is_file():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    self._keys = {str(x) for x in raw}
            except (OSError, json.JSONDecodeError):
                self._keys = set()

    @staticmethod
    def _encode(app_guid: str, component_id: str, cve_name: str) -> str:
        return f"{app_guid}|{component_id}|{cve_name.upper()}"

    def has_commented(self, app_guid: str, component_id: str, cve_name: str) -> bool:
        with self._lock:
            return self._encode(app_guid, component_id, cve_name) in self._keys

    def record_commented(self, app_guid: str, component_id: str, cve_name: str) -> None:
        with self._lock:
            self._keys.add(self._encode(app_guid, component_id, cve_name))
            snapshot = sorted(self._keys)
        if self.path is not None:
            atomic_write_json(self.path, snapshot)


def _extract_component_paths(details: dict[str, Any]) -> list[str]:
    raw_paths = details.get("component_path(s)") or details.get("component_paths") or []
    paths: list[str] = []
    if isinstance(raw_paths, list):
        for item in raw_paths:
            if isinstance(item, dict) and item.get("path"):
                paths.append(str(item["path"]))
            elif isinstance(item, str):
                paths.append(item)
    return paths


def _is_agent_sca_finding(details: dict[str, Any]) -> bool:
    if not details.get("component_id"):
        return True
    metadata = str(details.get("metadata") or "").upper()
    return "AGENT" in metadata and "UPLOAD" not in metadata


def _safe_severity(details: dict[str, Any]) -> int:
    raw = details.get("severity")
    if raw is None:
        raw = (details.get("cve") or {}).get("severity")
    try:
        return int(float(raw))
    except (TypeError, ValueError):
        return 0


def _finding_has_auto_comment(finding: dict[str, Any]) -> bool:
    annotations = finding.get("annotations") or []
    if not isinstance(annotations, list):
        return False
    return any(COMMENT_MARKER in str(ann.get("comment") or "") for ann in annotations if isinstance(ann, dict))


def build_annotation_index(
    annotations_payload: dict[str, list[dict[str, Any]]],
) -> dict[tuple[str, str], ExistingAnnotationState]:
    index: dict[tuple[str, str], ExistingAnnotationState] = {}
    bucket_priority = (
        ("rejected_annotations", "REJECTED"),
        ("proposed_annotations", "PROPOSED"),
        ("approved_annotations", "ACCEPTED"),
    )
    for bucket_key, default_status in bucket_priority:
        for item in annotations_payload.get(bucket_key) or []:
            comp = item.get("component") or {}
            vuln = item.get("vulnerability") or {}
            comp_id = str(comp.get("id") or "").strip()
            cve_name = str(vuln.get("cve_name") or "").strip().upper()
            if not comp_id or not cve_name:
                continue
            status = str(item.get("annotation_status") or default_status).upper()
            reason = str(item.get("annotation_reason") or "")
            latest_comment = str(item.get("latest_comment") or "")
            history = item.get("history") or []
            comments = [latest_comment] + [str(h.get("comment") or "") for h in history]
            has_marker = any(COMMENT_MARKER in c for c in comments)
            existing = index.get((comp_id, cve_name))
            if existing is not None:
                has_marker = has_marker or existing.has_auto_comment
            index[(comp_id, cve_name)] = ExistingAnnotationState(
                status=status,
                reason=reason,
                latest_comment=latest_comment,
                has_auto_comment=has_marker,
            )
    return index


def build_evidence_comment(
    parsed: ParsedArtifact,
    veracode_version: str,
    cve_name: str,
    decision: EvidenceDecision,
    prefix: str = "",
) -> str:
    parts: list[str] = [COMMENT_MARKER]
    if prefix:
        parts.append(prefix.strip())
    parts.append(f"Category={decision.classification}.")
    build_label = "Red Hat build" if parsed.is_redhat_build else "Bundled JAR"
    parts.append(
        f"Artifact={parsed.raw_filename} ({build_label}={parsed.real_version}, "
        f"upstream={parsed.upstream_version}; Veracode cataloged={veracode_version or 'unknown'})."
    )
    parts.append(decision.reason_summary.rstrip(".") + ".")
    refs: list[str] = []
    if decision.vex_cpe:
        refs.append(f"CPE={decision.vex_cpe}")
    if decision.vex_justification:
        refs.append(f"VEX_Justification={decision.vex_justification}")
    if decision.rh_fixed_version:
        refs.append(f"RH_Fixed={decision.rh_fixed_version}")
    if decision.rhsa_url:
        refs.append(f"RHSA={decision.rhsa_url}")
    if decision.vex_url:
        refs.append(f"VEX={decision.vex_url}")
    if decision.osv_vuln_id:
        osv_ref = f"OSV={decision.osv_vuln_id}"
        if decision.osv_fixed_version:
            osv_ref += f" (fixed>={decision.osv_fixed_version})"
        refs.append(osv_ref)
    if decision.override_id:
        refs.append(f"Rule={decision.override_id}")
    if refs:
        parts.append("Evidence: " + "; ".join(refs) + ".")
    parts.append(f"CVE={cve_name.upper()}.")
    text = " ".join(parts)
    if len(text) > MAX_COMMENT_LENGTH:
        text = text[: MAX_COMMENT_LENGTH - 3] + "..."
    return text


def plan_action_for_finding(
    mode: str,
    mitigation_action: str,
    decision: EvidenceDecision,
    existing: ExistingAnnotationState,
    finding_resolution_status: str,
    force: bool,
    quarkus_app_detected: bool,
    require_quarkus_app: bool,
    commented_in_ledger: bool = False,
) -> tuple[str, str]:
    if not decision.matched:
        return "NONE", decision.classification

    if require_quarkus_app and not quarkus_app_detected:
        return "NONE", "NO_QUARKUS_ARTIFACT_IN_APP"

    res_status = finding_resolution_status.upper()
    already_accepted = existing.status == "ACCEPTED" or res_status == "APPROVED"
    already_proposed = existing.status == "PROPOSED" or res_status == "PROPOSED"
    already_commented = existing.has_auto_comment or commented_in_ledger

    if mode == "dry-run":
        if already_accepted and not force:
            return "NONE", "ALREADY_ACCEPTED"
        return f"WOULD_{mitigation_action}", ""

    if mode == "comment":
        if already_accepted and not force:
            return "NONE", "ALREADY_ACCEPTED"
        if already_commented and not force:
            return "NONE", "ALREADY_COMMENTED"
        return "COMMENT", ""

    if mode == "propose":
        if already_accepted and not force:
            return "NONE", "ALREADY_ACCEPTED"
        if already_proposed and not force:
            return "NONE", "ALREADY_PROPOSED"
        return mitigation_action, ""

    if mode == "approve":
        if already_accepted and not force:
            return "NONE", "ALREADY_ACCEPTED"
        if not already_proposed and not force:
            return "NONE", "NOT_PROPOSED"
        return "APPROVE", ""

    if mode == "propose-and-approve":
        if already_accepted and not force:
            return "NONE", "ALREADY_ACCEPTED"
        if already_proposed:
            return "APPROVE", ""
        return f"{mitigation_action}+APPROVE", ""

    return "NONE", f"UNSUPPORTED_MODE_{mode}"


def neutralize_csv_cell(value: Any, raw_cells: bool = False) -> str:
    text = "" if value is None else str(value)
    if raw_cells or not text:
        return text
    stripped = text.lstrip(" ")
    if text[0] in ("\t", "\r", "\n") or (stripped and stripped[0] in ("=", "+", "-", "@")):
        return "'" + text
    return text


def atomic_write_csv(
    path: Path,
    fieldnames: list[str],
    rows: Iterable[dict[str, Any]],
    excel_bom: bool = False,
    raw_cells: bool = False,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoding = "utf-8-sig" if excel_bom else "utf-8"
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            for row in rows:
                writer.writerow(
                    {k: neutralize_csv_cell(row.get(k, ""), raw_cells=raw_cells) for k in fieldnames}
                )
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def row_to_csv_dict(row: EvaluatedFindingRow) -> dict[str, Any]:
    return {
        "Application Name": row.app_name,
        "Application GUID": row.app_guid,
        "Context": row.context_name,
        "Detected Red Hat Products": row.detected_rh_products,
        "Artifact Type": row.artifact_type,
        "Component ID": row.component_id,
        "Component Filename": row.component_filename,
        "Resolved Maven GAV": row.resolved_maven_gav,
        "CVE": row.cve_name,
        "Severity": row.severity_label,
        "Violates Policy": "YES" if row.violates_policy else "NO",
        "Finding Status": row.finding_status,
        "Finding Resolution": row.finding_resolution,
        "Veracode Version": row.veracode_version,
        "Real Artifact Version": row.real_artifact_version,
        "Upstream Version": row.upstream_version,
        "Classification": row.classification,
        "Confidence": row.confidence,
        "Matched": "YES" if row.matched else "NO",
        "VEX Status": row.vex_status,
        "VEX Justification": row.vex_justification,
        "VEX CPE": row.vex_cpe,
        "VEX URL": row.vex_url,
        "RHSA URL": row.rhsa_url,
        "RH Fixed Version": row.rh_fixed_version,
        "OSV Vuln ID": row.osv_vuln_id,
        "OSV Fixed Version": row.osv_fixed_version,
        "Override Rule ID": row.override_id,
        "Existing Annotation Status": row.existing_annotation_status,
        "Existing Annotation Reason": row.existing_annotation_reason,
        "Planned Action": row.planned_action,
        "Skip Reason": row.skip_reason,
        "Execution Status": row.execution_status,
        "Execution Detail": row.execution_detail,
        "Comment Text": row.comment_text,
    }


def recon_to_csv_dict(row: ReconciliationRow) -> dict[str, Any]:
    return {
        "Application Name": row.app_name,
        "Application GUID": row.app_guid,
        "Context": row.context_name,
        "Detected Red Hat Products": row.detected_rh_products,
        "Expected Findings": row.expected_findings,
        "Retrieved Findings": row.retrieved_findings,
        "Evaluated Findings": row.evaluated_findings,
        "Red Hat JAR Findings": row.redhat_jar_findings,
        "Matched Findings": row.matched_findings,
        "Status": row.status,
        "Detail": row.detail,
    }


class RedHatMavenScaTriager:
    def __init__(
        self,
        veracode_client: VeracodeClient,
        evidence_resolver: EvidenceResolver,
        config: RunConfig,
    ) -> None:
        self.veracode = veracode_client
        self.evidence = evidence_resolver
        self.config = config
        self.ledger = CommentLedger(config.ledger_path)

    def _process_application(
        self,
        app: dict[str, Any],
    ) -> tuple[list[EvaluatedFindingRow], list[ReconciliationRow], int]:
        app_guid = str(app["guid"])
        app_name = str(((app.get("profile") or {}).get("name")) or app_guid)
        contexts: list[tuple[Optional[str], str]] = [(None, "POLICY")]
        recon_rows: list[ReconciliationRow] = []

        if self.config.include_sandbox:
            try:
                sandboxes = self.veracode.list_sandboxes(app_guid, page_size=self.config.page_size)
                for sb in sandboxes:
                    sb_guid = sb.get("guid")
                    sb_name = str(sb.get("name") or sb_guid)
                    if sb_guid:
                        contexts.append((str(sb_guid), f"SANDBOX:{sb_name}"))
            except VeracodeAuthError:
                raise
            except VeracodeApiError as exc:
                recon_rows.append(
                    ReconciliationRow(
                        app_name=app_name,
                        app_guid=app_guid,
                        context_name="SANDBOX_LIST",
                        detected_rh_products="",
                        expected_findings=0,
                        retrieved_findings=0,
                        evaluated_findings=0,
                        redhat_jar_findings=0,
                        matched_findings=0,
                        status="FAILED",
                        detail=str(exc),
                    )
                )

        annotations_index: dict[tuple[str, str], ExistingAnnotationState] = {}
        annotations_fetch_failed = False
        try:
            raw_annotations = self.veracode.get_sca_annotations(app_guid)
            annotations_index = build_annotation_index(raw_annotations)
        except VeracodeAuthError:
            raise
        except VeracodeApiError as exc:
            annotations_fetch_failed = True
            recon_rows.append(
                ReconciliationRow(
                    app_name=app_name,
                    app_guid=app_guid,
                    context_name="SCA_ANNOTATIONS_FETCH",
                    detected_rh_products="",
                    expected_findings=0,
                    retrieved_findings=0,
                    evaluated_findings=0,
                    redhat_jar_findings=0,
                    matched_findings=0,
                    status="FAILED",
                    detail=str(exc),
                )
            )

        sbom_cyclonedx: Optional[dict[str, Any]] = None
        if self.config.use_sbom and hasattr(self.veracode, "get_application_sbom_cyclonedx"):
            try:
                sbom_cyclonedx = self.veracode.get_application_sbom_cyclonedx(app_guid)
            except VeracodeApiError:
                sbom_cyclonedx = None

        context_findings: list[tuple[str, list[dict[str, Any]], int, bool]] = []
        all_app_findings: list[dict[str, Any]] = []
        total_sca = 0

        for sb_guid, ctx_name in contexts:
            try:
                findings, expected, saw_404 = self.veracode.list_sca_findings(
                    app_guid=app_guid,
                    sandbox_guid=sb_guid,
                    severity_gte=self.config.severity_gte,
                    page_size=self.config.page_size,
                )
            except VeracodeAuthError:
                raise
            except VeracodeApiError as exc:
                recon_rows.append(
                    ReconciliationRow(
                        app_name=app_name,
                        app_guid=app_guid,
                        context_name=ctx_name,
                        detected_rh_products="",
                        expected_findings=0,
                        retrieved_findings=0,
                        evaluated_findings=0,
                        redhat_jar_findings=0,
                        matched_findings=0,
                        status="FAILED",
                        detail=str(exc),
                    )
                )
                continue

            total_sca += len(findings)
            all_app_findings.extend(findings)
            context_findings.append((ctx_name, findings, expected, saw_404))

        detected_cpes, has_rh_artifacts, quarkus_detected = detect_app_redhat_products(
            all_app_findings,
            sbom_cyclonedx=sbom_cyclonedx,
        )
        detected_cpes_label = ", ".join(detected_cpes)
        evaluate_bundled = (not self.config.redhat_jars_only) and (
            has_rh_artifacts or bool(self.evidence.rules.cpe_prefixes)
        )

        evaluated_rows: list[EvaluatedFindingRow] = []

        for ctx_name, findings, expected, saw_404 in context_findings:
            evaluated_count = 0
            rh_count = 0
            matched_count = 0

            for finding in findings:
                details = finding.get("finding_details") or {}
                if _is_agent_sca_finding(details):
                    continue

                fstatus = finding.get("finding_status") or {}
                status_str = str(fstatus.get("status") or "").upper()
                if not self.config.include_closed and status_str == "CLOSED":
                    continue

                violates_policy = bool(finding.get("violates_policy"))
                if self.config.violates_policy_only and not violates_policy:
                    continue

                cve_obj = details.get("cve") or {}
                cve_name = str(cve_obj.get("name") or "").strip().upper()
                if not cve_name.startswith("CVE-"):
                    continue
                if self.config.cve_filter and cve_name not in self.config.cve_filter:
                    continue

                component_filename = str(details.get("component_filename") or "")
                component_paths = _extract_component_paths(details)
                parsed = parse_maven_artifact(
                    component_filename=component_filename,
                    component_paths=component_paths,
                    group_overrides=self.evidence.rules.maven_group_overrides,
                )
                if parsed is None:
                    continue
                if not parsed.is_redhat_build and not evaluate_bundled:
                    continue

                evaluated_count += 1
                if parsed.is_redhat_build:
                    rh_count += 1

                component_id = str(details.get("component_id") or "").strip()
                veracode_version = str(details.get("version") or "").strip()
                resolution_str = str(fstatus.get("resolution") or "").upper()
                resolution_status_str = str(fstatus.get("resolution_status") or "").upper()
                sev_num = _safe_severity(details)
                sev_label = SEVERITY_LABEL.get(sev_num, str(sev_num))

                decision = self.evidence.evaluate(
                    cve_name=cve_name,
                    veracode_version=veracode_version,
                    parsed=parsed,
                    app_cpe_prefixes=detected_cpes,
                )
                if decision.matched:
                    matched_count += 1

                if not decision.matched and not self.config.include_non_matched:
                    continue

                existing = annotations_index.get(
                    (component_id, cve_name),
                    ExistingAnnotationState(),
                )
                if _finding_has_auto_comment(finding) and not existing.has_auto_comment:
                    existing = ExistingAnnotationState(
                        status=existing.status,
                        reason=existing.reason,
                        latest_comment=existing.latest_comment,
                        has_auto_comment=True,
                    )

                if annotations_fetch_failed and self.config.mode != "dry-run" and not self.config.force:
                    planned_action, skip_reason = "NONE", "ANNOTATIONS_FETCH_FAILED"
                else:
                    planned_action, skip_reason = plan_action_for_finding(
                        mode=self.config.mode,
                        mitigation_action=self.config.mitigation_action,
                        decision=decision,
                        existing=existing,
                        finding_resolution_status=resolution_status_str,
                        force=self.config.force,
                        quarkus_app_detected=quarkus_detected,
                        require_quarkus_app=self.config.require_quarkus_app,
                        commented_in_ledger=self.ledger.has_commented(app_guid, component_id, cve_name),
                    )
                comment_text = (
                    build_evidence_comment(
                        parsed=parsed,
                        veracode_version=veracode_version,
                        cve_name=cve_name,
                        decision=decision,
                        prefix=self.config.comment_prefix,
                    )
                    if decision.matched
                    else ""
                )

                evaluated_rows.append(
                    EvaluatedFindingRow(
                        app_name=app_name,
                        app_guid=app_guid,
                        context_name=ctx_name,
                        detected_rh_products=detected_cpes_label,
                        artifact_type="REDHAT_BUILD" if parsed.is_redhat_build else "BUNDLED_UPSTREAM",
                        component_id=component_id,
                        component_filename=parsed.raw_filename,
                        resolved_maven_gav=decision.resolved_maven_gav,
                        cve_name=cve_name,
                        severity_num=sev_num,
                        severity_label=sev_label,
                        violates_policy=violates_policy,
                        finding_status=status_str,
                        finding_resolution=resolution_str,
                        veracode_version=veracode_version,
                        real_artifact_version=parsed.real_version,
                        upstream_version=parsed.upstream_version,
                        classification=decision.classification,
                        confidence=decision.confidence,
                        matched=decision.matched,
                        vex_status=decision.vex_status,
                        vex_justification=decision.vex_justification,
                        vex_cpe=decision.vex_cpe,
                        vex_url=decision.vex_url,
                        rhsa_url=decision.rhsa_url,
                        rh_fixed_version=decision.rh_fixed_version,
                        osv_vuln_id=decision.osv_vuln_id,
                        osv_fixed_version=decision.osv_fixed_version,
                        override_id=decision.override_id,
                        existing_annotation_status=existing.status,
                        existing_annotation_reason=existing.reason,
                        planned_action=planned_action,
                        skip_reason=skip_reason,
                        execution_status="DRY_RUN" if self.config.mode == "dry-run" else "PENDING",
                        execution_detail="",
                        comment_text=comment_text,
                    )
                )

            if saw_404:
                recon_status = "NO_SCAN"
                recon_detail = "No SCA scan results in context (HTTP 404)"
            elif expected != len(findings):
                recon_status = "MISMATCH"
                recon_detail = f"Expected {expected} findings, retrieved {len(findings)}"
            else:
                recon_status = "OK"
                recon_detail = ""

            recon_rows.append(
                ReconciliationRow(
                    app_name=app_name,
                    app_guid=app_guid,
                    context_name=ctx_name,
                    detected_rh_products=detected_cpes_label,
                    expected_findings=expected,
                    retrieved_findings=len(findings),
                    evaluated_findings=evaluated_count,
                    redhat_jar_findings=rh_count,
                    matched_findings=matched_count,
                    status=recon_status,
                    detail=recon_detail,
                )
            )

        return evaluated_rows, recon_rows, total_sca

    def _apply_mutations(self, rows: list[EvaluatedFindingRow]) -> tuple[int, int, int]:
        if self.config.mode == "dry-run":
            for row in rows:
                row.execution_status = "DRY_RUN" if row.planned_action != "NONE" else "SKIPPED"
            return 0, 0, 0

        applied = 0
        failed = 0
        skipped_by_cap = 0
        mutated_keys: set[tuple[str, str, str]] = set()

        for row in rows:
            if row.planned_action == "NONE":
                row.execution_status = "SKIPPED"
                row.execution_detail = row.skip_reason
                continue

            dedup_key = (row.app_guid, row.component_id, row.cve_name)
            if dedup_key in mutated_keys:
                row.execution_status = "DEDUP_ALREADY_APPLIED"
                row.execution_detail = "Same (app, component_id, cve) already mutated in this run"
                continue

            if self.config.max_mutations is not None and applied >= self.config.max_mutations:
                row.execution_status = "SKIPPED_MAX_MUTATIONS"
                row.execution_detail = f"Reached --max-mutations={self.config.max_mutations}"
                skipped_by_cap += 1
                continue

            steps = (
                row.planned_action.split("+")
                if "+" in row.planned_action
                else [row.planned_action]
            )
            target = [{"component_id": row.component_id, "cve_name": row.cve_name}]
            step_results: list[str] = []

            try:
                for step_action in steps:
                    resp = self.veracode.create_sca_annotations(
                        app_guid=row.app_guid,
                        action=step_action,
                        comment=row.comment_text,
                        targets=target,
                    )
                    changed = resp.get("state_changed")
                    step_results.append(f"{step_action}:state_changed={changed}")
                    if step_action == "COMMENT":
                        self.ledger.record_commented(row.app_guid, row.component_id, row.cve_name)
                mutated_keys.add(dedup_key)
                row.execution_status = "APPLIED"
                row.execution_detail = "; ".join(step_results)
                applied += 1
            except VeracodeAuthError:
                raise
            except VeracodeApiError as exc:
                row.execution_status = "FAILED"
                row.execution_detail = "; ".join(step_results + [f"FAILED:{exc}"])
                failed += 1

        return applied, failed, skipped_by_cap

    def _write_outputs(
        self,
        summary: RunSummary,
        all_rows: list[EvaluatedFindingRow],
        all_recon: list[ReconciliationRow],
        output_csv: Path,
        plan_json: Optional[Path] = None,
        recon_csv: Optional[Path] = None,
    ) -> None:
        atomic_write_csv(
            path=output_csv,
            fieldnames=REPORT_FIELDNAMES,
            rows=(row_to_csv_dict(r) for r in all_rows),
            excel_bom=self.config.excel_bom,
            raw_cells=self.config.raw_cells,
        )

        effective_recon = recon_csv or output_csv.with_name(f"{output_csv.stem}_reconciliation.csv")
        atomic_write_csv(
            path=effective_recon,
            fieldnames=RECON_FIELDNAMES,
            rows=(recon_to_csv_dict(r) for r in all_recon),
            excel_bom=self.config.excel_bom,
            raw_cells=self.config.raw_cells,
        )

        effective_plan = plan_json or output_csv.with_name(f"{output_csv.stem}_plan.json")
        plan_payload = {
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "mode": self.config.mode,
            "mitigation_action": self.config.mitigation_action,
            "summary": asdict(summary),
            "actions": [
                {
                    "app_name": r.app_name,
                    "app_guid": r.app_guid,
                    "context": r.context_name,
                    "detected_rh_products": r.detected_rh_products,
                    "artifact_type": r.artifact_type,
                    "component_id": r.component_id,
                    "component_filename": r.component_filename,
                    "resolved_maven_gav": r.resolved_maven_gav,
                    "cve_name": r.cve_name,
                    "severity_num": r.severity_num,
                    "severity_label": r.severity_label,
                    "violates_policy": r.violates_policy,
                    "finding_status": r.finding_status,
                    "finding_resolution": r.finding_resolution,
                    "veracode_version": r.veracode_version,
                    "real_artifact_version": r.real_artifact_version,
                    "upstream_version": r.upstream_version,
                    "classification": r.classification,
                    "confidence": r.confidence,
                    "matched": r.matched,
                    "planned_action": r.planned_action,
                    "skip_reason": r.skip_reason,
                    "execution_status": r.execution_status,
                    "execution_detail": r.execution_detail,
                    "comment": r.comment_text,
                    "evidence": {
                        "vex_status": r.vex_status,
                        "vex_justification": r.vex_justification,
                        "vex_cpe": r.vex_cpe,
                        "vex_url": r.vex_url,
                        "rhsa_url": r.rhsa_url,
                        "rh_fixed_version": r.rh_fixed_version,
                        "osv_vuln_id": r.osv_vuln_id,
                        "osv_fixed_version": r.osv_fixed_version,
                        "override_id": r.override_id,
                    },
                }
                for r in all_rows
            ],
        }
        atomic_write_json(effective_plan, plan_payload)

    def run_from_plan(
        self,
        input_plan_path: Path,
        output_csv: Path,
        plan_json: Optional[Path] = None,
        recon_csv: Optional[Path] = None,
        app_guid_filter: Optional[str] = None,
        app_guids_filter: Optional[frozenset[str]] = None,
        app_names_filter: Optional[frozenset[str]] = None,
    ) -> tuple[RunSummary, list[EvaluatedFindingRow], list[ReconciliationRow]]:
        raw_plan = json.loads(input_plan_path.read_text(encoding="utf-8"))
        if not isinstance(raw_plan, dict) or not isinstance(raw_plan.get("actions"), list):
            raise ValueError(f"Invalid plan JSON structure in {input_plan_path}")
        raw_actions = raw_plan["actions"]

        has_app_filter = bool(app_guid_filter or app_guids_filter or app_names_filter)
        filtered_items: list[dict[str, Any]] = []
        for item in raw_actions:
            if not isinstance(item, dict) or item.get("skip") is True:
                continue
            app_guid = str(item.get("app_guid") or "").strip()
            app_name = str(item.get("app_name") or app_guid).strip()
            if has_app_filter:
                guid_match = (
                    (app_guid_filter is not None and app_guid.lower() == app_guid_filter.lower())
                    or (app_guids_filter is not None and app_guid.lower() in app_guids_filter)
                )
                name_match = app_names_filter is not None and app_name.lower() in app_names_filter
                if not (guid_match or name_match):
                    continue
            filtered_items.append(item)

        app_guids = sorted({str(a.get("app_guid") or "").strip() for a in filtered_items if a.get("app_guid")})
        annotations_by_app: dict[str, dict[tuple[str, str], ExistingAnnotationState]] = {}
        failed_annotation_apps: set[str] = set()
        recon_rows: list[ReconciliationRow] = []

        for app_guid in app_guids:
            app_label = next(
                (str(a.get("app_name") or app_guid) for a in filtered_items if str(a.get("app_guid") or "").strip() == app_guid),
                app_guid,
            )
            try:
                raw_ann = self.veracode.get_sca_annotations(app_guid)
                annotations_by_app[app_guid] = build_annotation_index(raw_ann)
                recon_rows.append(
                    ReconciliationRow(
                        app_name=app_label,
                        app_guid=app_guid,
                        context_name="PLAN_ANNOTATIONS_FETCH",
                        detected_rh_products="",
                        expected_findings=0,
                        retrieved_findings=0,
                        evaluated_findings=0,
                        redhat_jar_findings=0,
                        matched_findings=0,
                        status="OK",
                        detail="",
                    )
                )
            except VeracodeAuthError:
                raise
            except VeracodeApiError as exc:
                annotations_by_app[app_guid] = {}
                failed_annotation_apps.add(app_guid)
                recon_rows.append(
                    ReconciliationRow(
                        app_name=app_label,
                        app_guid=app_guid,
                        context_name="PLAN_ANNOTATIONS_FETCH",
                        detected_rh_products="",
                        expected_findings=0,
                        retrieved_findings=0,
                        evaluated_findings=0,
                        redhat_jar_findings=0,
                        matched_findings=0,
                        status="FAILED",
                        detail=str(exc),
                    )
                )

        rows: list[EvaluatedFindingRow] = []
        for item in filtered_items:
            app_guid = str(item.get("app_guid") or "").strip()
            component_id = str(item.get("component_id") or "").strip()
            cve_name = str(item.get("cve_name") or "").strip().upper()
            if not app_guid or not component_id or not cve_name:
                continue
            if self.config.cve_filter and cve_name not in self.config.cve_filter:
                continue

            matched = bool(item.get("matched", True)) and bool(item.get("comment"))
            if not matched:
                continue

            ev = item.get("evidence") or {}
            decision = EvidenceDecision(
                matched=True,
                classification=str(item.get("classification") or "PLAN_ITEM"),
                confidence=str(item.get("confidence") or "HIGH"),
                reason_summary="",
                vex_status=str(ev.get("vex_status") or ""),
                vex_justification=str(ev.get("vex_justification") or ""),
                vex_cpe=str(ev.get("vex_cpe") or ""),
                vex_url=str(ev.get("vex_url") or ""),
                rhsa_url=str(ev.get("rhsa_url") or ""),
                rh_fixed_version=str(ev.get("rh_fixed_version") or ""),
                osv_vuln_id=str(ev.get("osv_vuln_id") or ""),
                osv_fixed_version=str(ev.get("osv_fixed_version") or ""),
                resolved_maven_gav=str(item.get("resolved_maven_gav") or ""),
                override_id=str(ev.get("override_id") or ""),
            )
            existing = annotations_by_app.get(app_guid, {}).get(
                (component_id, cve_name),
                ExistingAnnotationState(),
            )
            if app_guid in failed_annotation_apps and self.config.mode != "dry-run" and not self.config.force:
                planned_action, skip_reason = "NONE", "ANNOTATIONS_FETCH_FAILED"
            else:
                planned_action, skip_reason = plan_action_for_finding(
                    mode=self.config.mode,
                    mitigation_action=self.config.mitigation_action,
                    decision=decision,
                    existing=existing,
                    finding_resolution_status="",
                    force=self.config.force,
                    quarkus_app_detected=True,
                    require_quarkus_app=False,
                    commented_in_ledger=self.ledger.has_commented(app_guid, component_id, cve_name),
                )
            rows.append(
                EvaluatedFindingRow(
                    app_name=str(item.get("app_name") or app_guid),
                    app_guid=app_guid,
                    context_name=str(item.get("context") or "POLICY"),
                    detected_rh_products=str(item.get("detected_rh_products") or ""),
                    artifact_type=str(item.get("artifact_type") or "REDHAT_BUILD"),
                    component_id=component_id,
                    component_filename=str(item.get("component_filename") or ""),
                    resolved_maven_gav=decision.resolved_maven_gav,
                    cve_name=cve_name,
                    severity_num=int(item.get("severity_num") or 0),
                    severity_label=str(item.get("severity_label") or ""),
                    violates_policy=bool(item.get("violates_policy")),
                    finding_status=str(item.get("finding_status") or "OPEN"),
                    finding_resolution=str(item.get("finding_resolution") or ""),
                    veracode_version=str(item.get("veracode_version") or ""),
                    real_artifact_version=str(item.get("real_artifact_version") or ""),
                    upstream_version=str(item.get("upstream_version") or ""),
                    classification=decision.classification,
                    confidence=decision.confidence,
                    matched=True,
                    vex_status=decision.vex_status,
                    vex_justification=decision.vex_justification,
                    vex_cpe=decision.vex_cpe,
                    vex_url=decision.vex_url,
                    rhsa_url=decision.rhsa_url,
                    rh_fixed_version=decision.rh_fixed_version,
                    osv_vuln_id=decision.osv_vuln_id,
                    osv_fixed_version=decision.osv_fixed_version,
                    override_id=decision.override_id,
                    existing_annotation_status=existing.status,
                    existing_annotation_reason=existing.reason,
                    planned_action=planned_action,
                    skip_reason=skip_reason,
                    execution_status="DRY_RUN" if self.config.mode == "dry-run" else "PENDING",
                    execution_detail="",
                    comment_text=str(item.get("comment") or ""),
                )
            )

        applied, failed, _ = self._apply_mutations(rows)
        summary = RunSummary(
            apps_processed=len(app_guids),
            contexts_processed=len(recon_rows),
            total_sca_findings=len(rows),
            evaluated_findings=len(rows),
            redhat_jar_findings=sum(1 for r in rows if r.artifact_type == "REDHAT_BUILD"),
            matched_findings=len(rows),
            planned_mutations=sum(1 for r in rows if r.planned_action != "NONE"),
            applied_mutations=applied,
            skipped_findings=sum(1 for r in rows if r.planned_action == "NONE"),
            failed_mutations=failed,
            context_failures=sum(1 for r in recon_rows if r.status != "OK"),
        )
        summary.complete = summary.context_failures == 0 and summary.failed_mutations == 0
        safe_plan_json = plan_json or output_csv.with_name(f"{output_csv.stem}_plan.json")
        if safe_plan_json.resolve() == input_plan_path.resolve():
            safe_plan_json = output_csv.with_name(f"{output_csv.stem}_{self.config.mode}_executed_plan.json")
        self._write_outputs(summary, rows, recon_rows, output_csv, safe_plan_json, recon_csv)
        return summary, rows, recon_rows

    def run(
        self,
        applications: list[dict[str, Any]],
        output_csv: Path,
        plan_json: Optional[Path] = None,
        recon_csv: Optional[Path] = None,
    ) -> tuple[RunSummary, list[EvaluatedFindingRow], list[ReconciliationRow]]:
        all_rows: list[EvaluatedFindingRow] = []
        all_recon: list[ReconciliationRow] = []
        summary = RunSummary(apps_processed=len(applications))

        workers = max(1, min(self.config.max_workers, len(applications) or 1))
        if workers == 1:
            for app in applications:
                rows, recon, total_sca = self._process_application(app)
                all_rows.extend(rows)
                all_recon.extend(recon)
                summary.total_sca_findings += total_sca
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(self._process_application, app) for app in applications]
                try:
                    for future in as_completed(futures):
                        rows, recon, total_sca = future.result()
                        all_rows.extend(rows)
                        all_recon.extend(recon)
                        summary.total_sca_findings += total_sca
                except BaseException:
                    for f in futures:
                        f.cancel()
                    raise

        all_rows.sort(
            key=lambda r: (
                r.app_name.lower(),
                r.context_name,
                -r.severity_num,
                r.cve_name,
                r.component_filename.lower(),
            )
        )
        all_recon.sort(key=lambda r: (r.app_name.lower(), r.context_name))

        applied, failed, _ = self._apply_mutations(all_rows)

        summary.contexts_processed = len(all_recon)
        summary.evaluated_findings = sum(r.evaluated_findings for r in all_recon)
        summary.redhat_jar_findings = sum(r.redhat_jar_findings for r in all_recon)
        summary.matched_findings = sum(r.matched_findings for r in all_recon)
        summary.planned_mutations = sum(1 for r in all_rows if r.planned_action != "NONE")
        summary.applied_mutations = applied
        summary.failed_mutations = failed
        summary.skipped_findings = sum(1 for r in all_rows if r.planned_action == "NONE")
        summary.context_failures = sum(
            1 for r in all_recon if r.status not in ("OK", "NO_SCAN", "SKIPPED")
        )
        summary.complete = summary.context_failures == 0 and summary.failed_mutations == 0

        self._write_outputs(summary, all_rows, all_recon, output_csv, plan_json, recon_csv)
        return summary, all_rows, all_recon
