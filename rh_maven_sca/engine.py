from __future__ import annotations

import csv
import dataclasses
import datetime as dt
import json
import os
import re
import sys
import tempfile
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from . import __version__
from .evidence import EvidenceDecision, EvidenceResolver
from .parser import (
    ParsedArtifact,
    detect_app_redhat_products,
    is_redhat_version,
    parse_maven_artifact,
)
from .textfile import read_json
from .veracode_client import (
    RE_UUID,
    RunInterrupted,
    VeracodeApiError,
    VeracodeAuthError,
    VeracodeClient,
    VeracodeWriteUnknownError,
)

COMMENT_MARKER = "[RH-VEX-AUTO]"
MAX_COMMENT_LENGTH = 1800
EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"
EVALUATION_ERROR = "EVALUATION_ERROR"
ALWAYS_REPORTED = frozenset({EVIDENCE_UNAVAILABLE, EVALUATION_ERROR})
MAX_CONSECUTIVE_POST_FAILURES = 5
POLL_SECONDS = 0.5
REPLACE_ATTEMPTS = 5
LEDGER_LOCK_SECONDS = 30.0
FAILED_EXECUTION = frozenset({"FAILED", "FAILED_UNKNOWN", "INTERRUPTED"})
HEALTHY_RECON = frozenset({"OK", "NO_SCAN", "SKIPPED", "NO_SBOM"})
RE_EPOCH = re.compile(r"^\d{9,14}(?:\.\d+)?$")
RE_HISTORY_TS = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?\s*(Z|[+-]\d{2}:?\d{2})?$",
    re.IGNORECASE,
)
PROPOSAL_CODES = frozenset({"BYENV", "BYDESIGN", "FP", "ACCEPTRISK", "LEGAL", "COMMERCIAL", "EXPERIMENTAL", "INTERNAL"})
NON_PROPOSAL_ACTIONS = frozenset({"COMMENT", "APPROVE", "REJECT", "ACCEPTED", "APPROVED", "REJECTED"})
REASON_LABELS = {
    "potentialfalsepositive": "FP",
    "falsepositive": "FP",
    "mitigatebyenvironment": "BYENV",
    "mitigatedbyenvironment": "BYENV",
    "mitigatebydesign": "BYDESIGN",
    "mitigatedbydesign": "BYDESIGN",
    "accepttherisk": "ACCEPTRISK",
    "acceptrisk": "ACCEPTRISK",
    "mitigateasapprovedbylegal": "LEGAL",
    "approvedbylegal": "LEGAL",
    "mitigateascommerciallylicensed": "COMMERCIAL",
    "commerciallylicensed": "COMMERCIAL",
    "mitigateasexperimental": "EXPERIMENTAL",
    "mitigateasinternaluse": "INTERNAL",
    "internaluse": "INTERNAL",
}
ANNOTATION_STATUS_RANK = {"PROPOSED": 1, "ACCEPTED": 2, "APPROVED": 2, "REJECTED": 3}
PLAN_BOOL_FILTERS = (
    "include_sandbox",
    "include_closed",
    "violates_policy_only",
    "require_quarkus_app",
    "redhat_jars_only",
    "use_sbom",
)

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
    "Evidence Source",
    "Decision Summary",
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


class LedgerError(ValueError):
    pass


class PlanError(ValueError):
    pass


class OutputPathError(ValueError):
    pass


@dataclass
class RunConfig:
    mode: str = "dry-run"
    dry_run: bool = False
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

    @property
    def is_dry_run(self) -> bool:
        return self.mode == "dry-run" or self.dry_run


@dataclass
class ExistingAnnotationState:
    status: str = ""
    reason: str = ""
    latest_comment: str = ""
    has_auto_comment: bool = False
    own_proposal: bool = False
    proposal_reason: str = ""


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
    evidence_source: str = ""
    reason_summary: str = ""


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
    evidence_unavailable: int = 0
    evaluation_errors: int = 0
    planned_mutations: int = 0
    post_attempts: int = 0
    applied_mutations: int = 0
    skipped_findings: int = 0
    failed_mutations: int = 0
    unknown_outcome_mutations: int = 0
    not_attempted: int = 0
    context_failures: int = 0
    ledger_errors: int = 0
    status: str = "COMPLETE"
    detail: str = ""
    complete: bool = True


@dataclass
class OutputPaths:
    csv: Path
    plan: Path
    recon: Path


@dataclass
class _AppContext:
    app_guid: str
    app_name: str
    detected_label: str
    detected_cpes: tuple[str, ...]
    quarkus_detected: bool
    evaluate_bundled: bool
    annotations: dict[tuple[str, str], ExistingAnnotationState]
    annotations_failed: bool
    policy_keys: set[tuple[str, str]]
    sbom_failed: bool = False


@dataclass
class _ContextTally:
    evaluated: int = 0
    redhat: int = 0
    matched: int = 0
    unavailable: int = 0
    errors: int = 0


@dataclass
class _RunState:
    rows: list[EvaluatedFindingRow] = field(default_factory=list)
    recon: list[ReconciliationRow] = field(default_factory=list)
    total_sca: int = 0
    pending_apps: dict[str, dict[str, Any]] = field(default_factory=dict)
    status: str = "COMPLETE"
    detail: str = ""


class _FileLock:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._handle: Any = None

    def __enter__(self) -> None:
        handle = open(self.path, "a+b")
        deadline = time.monotonic() + LEDGER_LOCK_SECONDS
        while True:
            try:
                _lock_first_byte(handle, True)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    handle.close()
                    raise
                time.sleep(0.01)
        self._handle = handle

    def __exit__(self, *exc_info: object) -> None:
        try:
            _lock_first_byte(self._handle, False)
        finally:
            self._handle.close()


def _lock_first_byte(handle: Any, lock: bool) -> None:
    if sys.platform == "win32":
        import msvcrt
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK if lock else msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(handle.fileno(), (fcntl.LOCK_EX | fcntl.LOCK_NB) if lock else fcntl.LOCK_UN)


def _ledger_lock(path: Path) -> _FileLock:
    return _FileLock(path.with_name(path.name + ".lock"))


class CommentLedger:
    def __init__(self, path: Optional[Path]) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._keys: set[str] = set()
        self.write_error = ""
        if self.path is not None and self.path.exists():
            try:
                with _ledger_lock(self.path):
                    raw = read_json(self.path)
            except (OSError, ValueError) as exc:
                raise LedgerError(f"comment ledger {self.path} is unreadable: {exc}") from exc
            if not isinstance(raw, list):
                raise LedgerError(f"comment ledger {self.path} is not a JSON list")
            self._keys = {str(x) for x in raw}

    def __len__(self) -> int:
        with self._lock:
            return len(self._keys)

    @staticmethod
    def _encode(app_guid: str, component_id: str, cve_name: str) -> str:
        return f"{app_guid}|{component_id}|{cve_name.upper()}"

    def has_commented(self, app_guid: str, component_id: str, cve_name: str) -> bool:
        with self._lock:
            return self._encode(app_guid, component_id, cve_name) in self._keys

    def _stored_keys(self) -> set[str]:
        try:
            raw = read_json(self.path) if self.path is not None else []
        except (OSError, ValueError):
            return set()
        return {str(x) for x in raw} if isinstance(raw, list) else set()

    def record_commented(self, app_guid: str, component_id: str, cve_name: str) -> None:
        with self._lock:
            self._keys.add(self._encode(app_guid, component_id, cve_name))
            if self.path is None:
                return
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with _ledger_lock(self.path):
                    self._keys |= self._stored_keys()
                    atomic_write_json(self.path, sorted(self._keys))
            except OSError as exc:
                if not self.write_error:
                    print(
                        f"Warning: could not update the comment ledger {self.path}: {exc}. "
                        "Comments posted from now on may be posted again by the next run.",
                        file=sys.stderr,
                    )
                self.write_error = str(exc)


def _as_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return raw
    if raw:
        return [raw]
    return []


def _extract_component_paths(details: dict[str, Any]) -> list[str]:
    raw_paths: list[Any] = []
    for key in ("component_path", "component_path(s)", "component_paths"):
        raw_paths = _as_list(details.get(key))
        if raw_paths:
            break
    paths: list[str] = []
    for item in raw_paths:
        if isinstance(item, dict) and item.get("path"):
            paths.append(str(item["path"]))
        elif isinstance(item, str) and item:
            paths.append(item)
    return paths


def _unversioned_redhat_filename(details: dict[str, Any]) -> str:
    filename = os.path.basename(str(details.get("component_filename") or "").replace("\\", "/")).strip()
    version = str(details.get("version") or "").strip()
    if not filename.lower().endswith(".jar") or not version or not is_redhat_version(version):
        return ""
    if parse_maven_artifact(filename) is not None:
        return ""
    return f"{filename[:-4]}-{version}.jar"


def _parse_unversioned_redhat(
    details: dict[str, Any], paths: list[str], group_overrides: Optional[dict[str, str]]
) -> Optional[ParsedArtifact]:
    synthetic = _unversioned_redhat_filename(details)
    if not synthetic:
        return None
    parsed = parse_maven_artifact(synthetic, paths, group_overrides)
    if parsed is None or not parsed.is_redhat_build or parsed.real_version != str(details.get("version") or "").strip():
        return None
    raw = os.path.basename(str(details.get("component_filename") or "").replace("\\", "/")).strip()
    return dataclasses.replace(parsed, raw_filename=raw)


def _detection_view(finding: dict[str, Any]) -> dict[str, Any]:
    details = finding.get("finding_details")
    if not isinstance(details, dict):
        return finding
    synthetic = _unversioned_redhat_filename(details)
    if not synthetic:
        return finding
    return dict(finding, finding_details=dict(details, component_filename=synthetic))


def _finding_key(finding: dict[str, Any]) -> tuple[str, str]:
    details = finding.get("finding_details") or {}
    cve_obj = details.get("cve") or {}
    return (
        str(details.get("component_id") or "").strip(),
        str(cve_obj.get("name") or "").strip().upper(),
    )


def _sca_scan_mode(details: dict[str, Any]) -> str:
    metadata = details.get("metadata")
    if isinstance(metadata, str) and metadata.strip().startswith("{"):
        try:
            metadata = json.loads(metadata)
        except ValueError:
            pass
    if isinstance(metadata, dict):
        return str(metadata.get("sca_scan_mode") or "").strip().upper()
    text = str(metadata or "").upper()
    if "AGENT" in text and "UPLOAD" not in text:
        return "AGENT"
    return "UPLOAD" if "UPLOAD" in text else ""


def _is_agent_sca_finding(details: dict[str, Any]) -> bool:
    if not details.get("component_id"):
        return True
    return _sca_scan_mode(details) == "AGENT"


def _safe_severity(details: dict[str, Any]) -> int:
    raw = details.get("severity")
    if raw is None:
        raw = (details.get("cve") or {}).get("severity")
    if raw is None:
        return 0
    try:
        return int(float(raw))
    except (TypeError, ValueError, OverflowError):
        return 0


def _history_timestamp(entry: dict[str, Any]) -> Optional[float]:
    raw = entry.get("annotation_ts")
    if isinstance(raw, bool) or raw is None:
        return None
    text = str(raw).strip()
    if RE_EPOCH.match(text):
        value = float(text)
        return value / 1000.0 if value >= 1e11 else value
    match = RE_HISTORY_TS.match(text)
    if not match:
        return None
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    try:
        stamp = dt.datetime(int(year), int(month), int(day), int(hour), int(minute), int(second or 0),
                            tzinfo=dt.timezone.utc)
    except ValueError:
        return None
    offset = 0
    if zone and zone.upper() != "Z":
        digits = zone[1:].replace(":", "")
        offset = (int(digits[:2]) * 60 + int(digits[2:])) * 60 * (-1 if zone[0] == "-" else 1)
    return stamp.timestamp() - offset + (float("0." + fraction) if fraction else 0.0)


def _history_entries(history: Any) -> list[dict[str, Any]]:
    return [h for h in history if isinstance(h, dict)] if isinstance(history, list) else []


def _is_proposal_entry(entry: dict[str, Any]) -> bool:
    action = str(entry.get("annotation_action") or "").strip().upper()
    status = str(entry.get("annotation_status") or "").strip().upper()
    if action in NON_PROPOSAL_ACTIONS:
        return False
    return status == "PROPOSED" or (not status and action in PROPOSAL_CODES)


def _latest_proposals(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    proposals = [h for h in history if _is_proposal_entry(h)]
    stamps = [_history_timestamp(h) for h in proposals]
    if not proposals or any(s is None for s in stamps):
        return proposals
    newest = max(s for s in stamps if s is not None)
    return [p for p, s in zip(proposals, stamps) if s == newest]


def _reason_code(text: Any) -> str:
    raw = str(text or "").strip().upper()
    if raw in PROPOSAL_CODES:
        return raw
    return REASON_LABELS.get(re.sub(r"[^a-z]", "", raw.lower()), "")


def _entry_reason(entry: dict[str, Any]) -> str:
    return _reason_code(entry.get("annotation_reason")) or _reason_code(entry.get("annotation_action"))


def _proposal_state(history: list[dict[str, Any]]) -> tuple[bool, str]:
    latest = _latest_proposals(history)
    if not latest:
        return False, ""
    own = all(COMMENT_MARKER in str(p.get("comment") or "") for p in latest)
    reasons = {_entry_reason(p) for p in latest}
    first = _entry_reason(latest[0])
    if own and len(reasons) > 1:
        return own, ""
    return own, first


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
            if not isinstance(item, dict):
                continue
            comp = item.get("component") or {}
            vuln = item.get("vulnerability") or {}
            comp_id = str(comp.get("id") or "").strip()
            cve_name = str(vuln.get("cve_name") or "").strip().upper()
            if not comp_id or not cve_name:
                continue
            status = str(item.get("annotation_status") or default_status).upper()
            reason = str(item.get("annotation_reason") or "")
            latest_comment = str(item.get("latest_comment") or "")
            history = _history_entries(item.get("history"))
            comments = [latest_comment] + [str(h.get("comment") or "") for h in history]
            has_marker = any(COMMENT_MARKER in c for c in comments)
            own_proposal, proposal_reason = _proposal_state(history)
            existing = index.get((comp_id, cve_name))
            if existing is not None:
                has_marker = has_marker or existing.has_auto_comment
                if ANNOTATION_STATUS_RANK.get(existing.status, 0) > ANNOTATION_STATUS_RANK.get(status, 0):
                    existing.has_auto_comment = has_marker
                    continue
            index[(comp_id, cve_name)] = ExistingAnnotationState(
                status=status,
                reason=reason,
                latest_comment=latest_comment,
                has_auto_comment=has_marker,
                own_proposal=own_proposal,
                proposal_reason=proposal_reason,
            )
    return index


def _post_result_detail(step_action: str, resp: Any) -> str:
    payload = resp if isinstance(resp, dict) else {}
    text = f"{step_action}:state_changed={payload.get('state_changed')}"
    items = payload.get("annotations")
    statuses = sorted({
        str(a.get("annotation_status")).strip().upper()
        for a in (items if isinstance(items, list) else [])
        if isinstance(a, dict) and a.get("annotation_status")
    })
    if statuses:
        text += ",status=" + "/".join(statuses)
    return text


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
    if decision.evidence_source:
        refs.append(f"Source={decision.evidence_source}")
    if decision.confidence:
        refs.append(f"Confidence={decision.confidence}")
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


def current_annotation_state(existing: ExistingAnnotationState, finding_resolution_status: str) -> str:
    status = existing.status.upper()
    res_status = finding_resolution_status.upper()
    if status == "REJECTED" or (not status and res_status == "REJECTED"):
        return "REJECTED"
    if status in ("ACCEPTED", "APPROVED") or res_status == "APPROVED":
        return "ACCEPTED"
    if status == "PROPOSED" or res_status == "PROPOSED":
        return "PROPOSED"
    return ""


def proposal_blocker(existing: ExistingAnnotationState, mitigation_action: str) -> str:
    if existing.status.upper() != "PROPOSED" or not existing.own_proposal:
        return "PROPOSED_BY_OTHER"
    if existing.proposal_reason != mitigation_action.upper():
        return "PROPOSED_REASON_MISMATCH"
    if _reason_code(existing.reason) not in ("", mitigation_action.upper()):
        return "PROPOSED_REASON_MISMATCH"
    return ""


def _preview_prefix(action: str, dry_run: bool) -> str:
    if not dry_run or action == "NONE" or action.startswith("WOULD_"):
        return action
    return f"WOULD_{action}"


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
    dry_run: bool = False,
) -> tuple[str, str]:
    if not decision.matched:
        return "NONE", decision.classification

    if require_quarkus_app and not quarkus_app_detected:
        return "NONE", "NO_QUARKUS_ARTIFACT_IN_APP"

    state = current_annotation_state(existing, finding_resolution_status)
    if state == "REJECTED":
        return "NONE", "REJECTED_BY_APPROVER"

    preview = dry_run or mode == "dry-run"
    if mode in ("dry-run", "propose"):
        if state == "ACCEPTED" and not force:
            return "NONE", "ALREADY_ACCEPTED"
        if state == "PROPOSED" and not force:
            return "NONE", "ALREADY_PROPOSED"
        return _preview_prefix(mitigation_action, preview), ""

    if mode == "comment":
        if state == "ACCEPTED" and not force:
            return "NONE", "ALREADY_ACCEPTED"
        if (existing.has_auto_comment or commented_in_ledger) and not force:
            return "NONE", "ALREADY_COMMENTED"
        return _preview_prefix("COMMENT", preview), ""

    if mode in ("approve", "propose-and-approve"):
        if state == "ACCEPTED":
            return "NONE", "ALREADY_ACCEPTED"
        if state == "PROPOSED":
            blocker = proposal_blocker(existing, mitigation_action)
            if blocker:
                return "NONE", blocker
            return _preview_prefix("APPROVE", preview), ""
        if mode == "approve":
            return "NONE", "NOT_PROPOSED"
        return _preview_prefix(f"{mitigation_action}+APPROVE", preview), ""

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
        _replace(tmp_path, path)
    except BaseException:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _replace(src: Path, dst: Path) -> None:
    for attempt in range(REPLACE_ATTEMPTS):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt + 1 >= REPLACE_ATTEMPTS:
                raise
            time.sleep(0.05 * 2 ** attempt)


def atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
        _replace(tmp_path, path)
    except BaseException:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def default_plan_path(output_csv: Path) -> Path:
    return output_csv.with_name(f"{output_csv.stem}_plan.json")


def default_recon_path(output_csv: Path) -> Path:
    return output_csv.with_name(f"{output_csv.stem}_reconciliation.csv")


def executed_plan_path(output_csv: Path, mode: str) -> Path:
    return output_csv.with_name(f"{output_csv.stem}_{mode}_executed_plan.json")


def timestamped_sibling(path: Path) -> Path:
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    candidate = path.with_name(f"{path.stem}.{stamp}{path.suffix}")
    counter = 1
    while candidate.exists():
        candidate = path.with_name(f"{path.stem}.{stamp}-{counter}{path.suffix}")
        counter += 1
    return candidate


def output_is_locked(path: Path) -> bool:
    if not path.exists():
        return False
    try:
        fd = os.open(str(path), os.O_RDWR)
    except OSError:
        return True
    os.close(fd)
    return False


def preflight_output(path: Path) -> tuple[Path, str]:
    if path.is_dir():
        raise OutputPathError(f"output path is a directory: {path}")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, probe = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
        os.close(fd)
        os.unlink(probe)
    except OSError as exc:
        raise OutputPathError(f"cannot write {path.name} in {path.parent}: {exc}") from exc
    if output_is_locked(path):
        alternative = timestamped_sibling(path)
        return alternative, (
            f"{path} is open in another program (Excel?) or read-only; close it. "
            f"This run writes {alternative.name} instead."
        )
    return path, ""


def plan_filters(config: RunConfig) -> dict[str, Any]:
    filters: dict[str, Any] = {name: bool(getattr(config, name)) for name in PLAN_BOOL_FILTERS}
    filters["severity_gte"] = config.severity_gte
    filters["cve_filter"] = sorted(config.cve_filter)
    return filters


def _validate_plan_filters(filters: Any, path: Path) -> None:
    if not isinstance(filters, dict):
        raise PlanError(f"filters in {path} must be an object")
    for name in PLAN_BOOL_FILTERS:
        if name in filters and not isinstance(filters[name], bool):
            raise PlanError(f"filters.{name} in {path} must be true or false")
    severity = filters.get("severity_gte")
    if severity is not None and (isinstance(severity, bool) or not isinstance(severity, int) or not 0 <= severity <= 5):
        raise PlanError(f"filters.severity_gte in {path} must be null or 0-5")
    cves = filters.get("cve_filter", [])
    if not isinstance(cves, list) or not all(isinstance(c, str) for c in cves):
        raise PlanError(f"filters.cve_filter in {path} must be a list of CVE IDs")


def _plan_identity_error(item: dict[str, Any]) -> str:
    app_guid, component_id, cve_name = item.get("app_guid"), item.get("component_id"), item.get("cve_name")
    if not isinstance(app_guid, str) or not RE_UUID.match(app_guid.strip()):
        return f"app_guid must be an application GUID, got {repr(app_guid)[:80]}"
    if not isinstance(component_id, str) or not component_id.strip():
        return f"component_id must be a non-empty string, got {repr(component_id)[:80]}"
    if not isinstance(cve_name, str) or not cve_name.strip().upper().startswith("CVE-"):
        return f"cve_name must be a CVE id, got {repr(cve_name)[:80]}"
    return ""


def load_plan(path: Path) -> dict[str, Any]:
    raw = read_json(path)
    if not isinstance(raw, dict) or not isinstance(raw.get("actions"), list):
        raise PlanError(f"invalid plan structure in {path}: expected an object with an 'actions' list")
    for index, item in enumerate(raw["actions"]):
        if not isinstance(item, dict):
            raise PlanError(f"actions[{index}] in {path} is not an object")
        if "skip" in item and not isinstance(item["skip"], bool):
            raise PlanError(f"actions[{index}].skip in {path} must be true or false, got {item['skip']!r}")
        problem = _plan_identity_error(item)
        if problem:
            raise PlanError(f"actions[{index}].{problem} in {path}")
    action = raw.get("mitigation_action")
    if action is not None and not isinstance(action, str):
        raise PlanError(f"mitigation_action in {path} must be a string")
    if raw.get("filters") is not None:
        _validate_plan_filters(raw["filters"], path)
    return raw


def check_plan_compatible(plan: dict[str, Any], config: RunConfig) -> None:
    plan_action = str(plan.get("mitigation_action") or "").strip().upper()
    if plan_action and plan_action != config.mitigation_action.upper():
        raise PlanError(
            f"the plan was made with --mitigation-action {plan_action} but this run uses "
            f"--mitigation-action {config.mitigation_action}; pass --mitigation-action {plan_action} or make a new plan"
        )


def _plan_item_executable(item: dict[str, Any]) -> bool:
    planned = str(item.get("planned_action") or "").strip().upper()
    return (
        planned not in ("", "NONE")
        and not str(item.get("skip_reason") or "").strip()
        and item.get("skip") is not True
    )


def _plan_item_skip_reason(item: dict[str, Any]) -> str:
    if item.get("skip") is True:
        return "SKIPPED_IN_PLAN"
    return str(item.get("skip_reason") or "").strip() or "NOT_PLANNED"


def _row_sort_key(row: EvaluatedFindingRow) -> tuple[str, str, str, str, str]:
    return (row.app_name.lower(), row.app_guid.lower(), row.context_name, row.component_id, row.cve_name)


def _recon_sort_key(row: ReconciliationRow) -> tuple[str, str, str]:
    return (row.app_name.lower(), row.app_guid.lower(), row.context_name)


def _app_identity(app: dict[str, Any]) -> tuple[str, str]:
    app_guid = str(app.get("guid") or "")
    return app_guid, str(((app.get("profile") or {}).get("name")) or app_guid)


def _recon_row(app_name: str, app_guid: str, context: str, status: str, detail: str) -> ReconciliationRow:
    return ReconciliationRow(
        app_name=app_name,
        app_guid=app_guid,
        context_name=context,
        detected_rh_products="",
        expected_findings=0,
        retrieved_findings=0,
        evaluated_findings=0,
        redhat_jar_findings=0,
        matched_findings=0,
        status=status,
        detail=detail,
    )


def _describe(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"


def _write_file(kind: str, path: Path, writer: Callable[[Path], None], written: dict[str, Path]) -> None:
    try:
        writer(path)
    except PermissionError as exc:
        alternative = timestamped_sibling(path)
        print(
            f"Warning: cannot replace {path} ({exc}); close it if it is open in Excel. "
            f"Writing {alternative} instead.",
            file=sys.stderr,
        )
        writer(alternative)
        path = alternative
    written[kind] = path


def write_outputs(
    config: RunConfig,
    summary: RunSummary,
    rows: list[EvaluatedFindingRow],
    recon: list[ReconciliationRow],
    paths: OutputPaths,
    written: dict[str, Path],
) -> None:
    _write_file("csv", paths.csv, lambda p: atomic_write_csv(
        p, REPORT_FIELDNAMES, (row_to_csv_dict(r) for r in rows), config.excel_bom, config.raw_cells), written)
    _write_file("recon", paths.recon, lambda p: atomic_write_csv(
        p, RECON_FIELDNAMES, (recon_to_csv_dict(r) for r in recon), config.excel_bom, config.raw_cells), written)
    plan_payload = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "tool_version": __version__,
        "mode": config.mode,
        "dry_run": config.is_dry_run,
        "mitigation_action": config.mitigation_action,
        "filters": plan_filters(config),
        "status": summary.status,
        "summary": asdict(summary),
        "actions": [row_to_plan_action(r) for r in rows],
    }
    _write_file("plan", paths.plan, lambda p: atomic_write_json(p, plan_payload), written)


def write_failure_outputs(
    config: RunConfig, paths: OutputPaths, context: str, status: str, detail: str
) -> tuple[RunSummary, dict[str, Path]]:
    summary = RunSummary(status=status, detail=detail, complete=False, context_failures=1)
    recon = [_recon_row("", "", context, "INTERRUPTED" if status == "INTERRUPTED" else "FAILED", detail)]
    written: dict[str, Path] = {}
    write_outputs(config, summary, [], recon, paths, written)
    return summary, written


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
        "Evidence Source": row.evidence_source,
        "Decision Summary": row.reason_summary,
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


def row_to_plan_action(row: EvaluatedFindingRow) -> dict[str, Any]:
    return {
        "app_name": row.app_name,
        "app_guid": row.app_guid,
        "context": row.context_name,
        "detected_rh_products": row.detected_rh_products,
        "artifact_type": row.artifact_type,
        "component_id": row.component_id,
        "component_filename": row.component_filename,
        "resolved_maven_gav": row.resolved_maven_gav,
        "cve_name": row.cve_name,
        "severity_num": row.severity_num,
        "severity_label": row.severity_label,
        "violates_policy": row.violates_policy,
        "finding_status": row.finding_status,
        "finding_resolution": row.finding_resolution,
        "veracode_version": row.veracode_version,
        "real_artifact_version": row.real_artifact_version,
        "upstream_version": row.upstream_version,
        "classification": row.classification,
        "confidence": row.confidence,
        "matched": row.matched,
        "existing_annotation_status": row.existing_annotation_status,
        "planned_action": row.planned_action,
        "skip_reason": row.skip_reason,
        "skip": False,
        "execution_status": row.execution_status,
        "execution_detail": row.execution_detail,
        "comment": row.comment_text,
        "reason": row.reason_summary,
        "evidence": {
            "source": row.evidence_source,
            "vex_status": row.vex_status,
            "vex_justification": row.vex_justification,
            "vex_cpe": row.vex_cpe,
            "vex_url": row.vex_url,
            "rhsa_url": row.rhsa_url,
            "rh_fixed_version": row.rh_fixed_version,
            "osv_vuln_id": row.osv_vuln_id,
            "osv_fixed_version": row.osv_fixed_version,
            "override_id": row.override_id,
        },
    }


def _text(item: dict[str, Any], key: str, default: str = "") -> str:
    value = item.get(key)
    return default if value is None else str(value)


def _row_from_plan_item(item: dict[str, Any], skip_reason: str, execution_status: str, detail: str) -> EvaluatedFindingRow:
    raw_evidence = item.get("evidence")
    ev: dict[str, Any] = raw_evidence if isinstance(raw_evidence, dict) else {}
    try:
        severity = int(item.get("severity_num") or 0)
    except (TypeError, ValueError):
        severity = 0
    return EvaluatedFindingRow(
        app_name=_text(item, "app_name") or _text(item, "app_guid"),
        app_guid=_text(item, "app_guid").strip(),
        context_name=_text(item, "context", "POLICY"),
        detected_rh_products=_text(item, "detected_rh_products"),
        artifact_type=_text(item, "artifact_type"),
        component_id=_text(item, "component_id").strip(),
        component_filename=_text(item, "component_filename"),
        resolved_maven_gav=_text(item, "resolved_maven_gav"),
        cve_name=_text(item, "cve_name").strip().upper(),
        severity_num=severity,
        severity_label=_text(item, "severity_label"),
        violates_policy=item.get("violates_policy") is True,
        finding_status=_text(item, "finding_status"),
        finding_resolution=_text(item, "finding_resolution"),
        veracode_version=_text(item, "veracode_version"),
        real_artifact_version=_text(item, "real_artifact_version"),
        upstream_version=_text(item, "upstream_version"),
        classification=_text(item, "classification"),
        confidence=_text(item, "confidence"),
        matched=item.get("matched") is True,
        vex_status=_text(ev, "vex_status"),
        vex_justification=_text(ev, "vex_justification"),
        vex_cpe=_text(ev, "vex_cpe"),
        vex_url=_text(ev, "vex_url"),
        rhsa_url=_text(ev, "rhsa_url"),
        rh_fixed_version=_text(ev, "rh_fixed_version"),
        osv_vuln_id=_text(ev, "osv_vuln_id"),
        osv_fixed_version=_text(ev, "osv_fixed_version"),
        override_id=_text(ev, "override_id"),
        existing_annotation_status=_text(item, "existing_annotation_status"),
        existing_annotation_reason="",
        planned_action="NONE",
        skip_reason=skip_reason,
        execution_status=execution_status,
        execution_detail=detail,
        comment_text="",
        evidence_source=_text(ev, "source"),
        reason_summary=_text(item, "reason"),
    )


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
        self.ledger = CommentLedger(config.ledger_path if config.mode == "comment" else None)
        client_event = getattr(veracode_client, "stop_event", None)
        self.stop_event: threading.Event = client_event if isinstance(client_event, threading.Event) else threading.Event()
        if isinstance(getattr(evidence_resolver, "stop_event", None), threading.Event):
            evidence_resolver.stop_event = self.stop_event
        self.last_summary: Optional[RunSummary] = None
        self.written_paths: dict[str, Path] = {}
        self._post_attempts = 0
        self._plan_target_keys: Optional[frozenset[tuple[str, str, str]]] = None

    def _check_stop(self) -> None:
        if self.stop_event.is_set():
            raise RunInterrupted("Run interrupted")

    def _list_contexts(
        self, app_guid: str, app_name: str, recon_rows: list[ReconciliationRow]
    ) -> list[tuple[Optional[str], str]]:
        contexts: list[tuple[Optional[str], str]] = [(None, "POLICY")]
        if not self.config.include_sandbox:
            return contexts
        try:
            sandboxes = self.veracode.list_sandboxes(app_guid, page_size=self.config.page_size)
        except VeracodeAuthError:
            raise
        except VeracodeApiError as exc:
            recon_rows.append(_recon_row(app_name, app_guid, "SANDBOX_LIST", "FAILED", str(exc)))
            return contexts
        seen: set[str] = set()
        for sb in sandboxes:
            sb_guid = str(sb.get("guid") or "")
            if sb_guid and sb_guid not in seen:
                seen.add(sb_guid)
                contexts.append((sb_guid, f"SANDBOX:{sb.get('name') or sb_guid}"))
        return contexts

    def _fetch_annotations(
        self, app_guid: str, app_name: str, recon_rows: list[ReconciliationRow]
    ) -> tuple[dict[tuple[str, str], ExistingAnnotationState], bool]:
        try:
            return build_annotation_index(self.veracode.get_sca_annotations(app_guid)), False
        except VeracodeAuthError as exc:
            if exc.status_code != 403:
                raise
            detail = str(exc)
        except VeracodeApiError as exc:
            detail = str(exc)
        recon_rows.append(_recon_row(app_name, app_guid, "SCA_ANNOTATIONS_FETCH", "FAILED", detail))
        return {}, True

    def _fetch_sbom(
        self, app_guid: str, app_name: str, recon_rows: list[ReconciliationRow]
    ) -> tuple[Optional[dict[str, Any]], bool]:
        if not self.config.use_sbom or not hasattr(self.veracode, "get_application_sbom_cyclonedx"):
            return None, False
        try:
            sbom = self.veracode.get_application_sbom_cyclonedx(app_guid)
        except VeracodeAuthError as exc:
            if exc.status_code != 403:
                raise
            recon_rows.append(_recon_row(app_name, app_guid, "SBOM", "NO_SBOM",
                                         f"Products detected from findings only, no SBOM access: {exc}"))
            return None, False
        except VeracodeApiError as exc:
            detail = str(exc)
        else:
            if not isinstance(sbom, dict) or isinstance(sbom.get("components", []), list):
                return sbom, False
            detail = "SBOM 'components' is not a list"
        recon_rows.append(_recon_row(app_name, app_guid, "SBOM", "FAILED",
                                     f"{detail}; matched findings of this application are not written"))
        return None, True

    def _fetch_context_findings(
        self,
        app_guid: str,
        app_name: str,
        contexts: list[tuple[Optional[str], str]],
        recon_rows: list[ReconciliationRow],
    ) -> list[tuple[str, list[dict[str, Any]], int, bool]]:
        result: list[tuple[str, list[dict[str, Any]], int, bool]] = []
        for sb_guid, ctx_name in contexts:
            self._check_stop()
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
                recon_rows.append(_recon_row(app_name, app_guid, ctx_name, "FAILED", str(exc)))
                continue
            result.append((ctx_name, [f for f in findings if isinstance(f, dict)], expected, saw_404))
        return result

    def _evaluate_decision(
        self, cve_name: str, veracode_version: str, parsed: ParsedArtifact, cpes: tuple[str, ...]
    ) -> EvidenceDecision:
        try:
            return self.evidence.evaluate(
                cve_name=cve_name,
                veracode_version=veracode_version,
                parsed=parsed,
                app_cpe_prefixes=cpes,
            )
        except RunInterrupted:
            raise
        except Exception as exc:
            return EvidenceDecision(
                matched=False,
                classification=EVALUATION_ERROR,
                confidence="NONE",
                reason_summary=_describe(exc),
            )

    def _plan_row(
        self,
        app_ctx: _AppContext,
        ctx_name: str,
        key: tuple[str, str],
        decision: EvidenceDecision,
        existing: ExistingAnnotationState,
        resolution_status: str,
    ) -> tuple[str, str]:
        if decision.matched and app_ctx.sbom_failed:
            return "NONE", "SBOM_FETCH_FAILED"
        if decision.matched and app_ctx.annotations_failed:
            return "NONE", "ANNOTATIONS_FETCH_FAILED"
        if decision.matched and ctx_name != "POLICY" and key not in app_ctx.policy_keys:
            return "NONE", "SANDBOX_ONLY"
        return plan_action_for_finding(
            mode=self.config.mode,
            mitigation_action=self.config.mitigation_action,
            decision=decision,
            existing=existing,
            finding_resolution_status=resolution_status,
            force=self.config.force,
            quarkus_app_detected=app_ctx.quarkus_detected,
            require_quarkus_app=self.config.require_quarkus_app,
            commented_in_ledger=self.ledger.has_commented(app_ctx.app_guid, key[0], key[1]),
            dry_run=self.config.is_dry_run,
        )

    def _scoped_finding(
        self, app_ctx: _AppContext, finding: dict[str, Any]
    ) -> Optional[tuple[dict[str, Any], dict[str, Any], str, ParsedArtifact]]:
        details = finding.get("finding_details") or {}
        if not isinstance(details, dict) or _is_agent_sca_finding(details):
            return None
        fstatus = finding.get("finding_status") or {}
        if not self.config.include_closed and str(fstatus.get("status") or "").upper() == "CLOSED":
            return None
        if self.config.violates_policy_only and not finding.get("violates_policy"):
            return None
        cve_name = str((details.get("cve") or {}).get("name") or "").strip().upper()
        if not cve_name.startswith("CVE-") or (self.config.cve_filter and cve_name not in self.config.cve_filter):
            return None
        if self._plan_target_keys is not None:
            comp_id = str(details.get("component_id") or "").strip()
            if (app_ctx.app_guid.lower(), comp_id, cve_name) not in self._plan_target_keys:
                return None
        paths = _extract_component_paths(details)
        overrides = self.evidence.rules.maven_group_overrides
        parsed = parse_maven_artifact(
            component_filename=str(details.get("component_filename") or ""),
            component_paths=paths,
            group_overrides=overrides,
        )
        if parsed is None:
            parsed = _parse_unversioned_redhat(details, paths, overrides)
        if parsed is None or (not parsed.is_redhat_build and not app_ctx.evaluate_bundled):
            return None
        return details, fstatus, cve_name, parsed

    def _evaluate_finding(
        self, app_ctx: _AppContext, ctx_name: str, finding: dict[str, Any], tally: _ContextTally
    ) -> Optional[EvaluatedFindingRow]:
        scoped = self._scoped_finding(app_ctx, finding)
        if scoped is None:
            return None
        details, fstatus, cve_name, parsed = scoped
        status_str = str(fstatus.get("status") or "").upper()
        violates_policy = bool(finding.get("violates_policy"))

        tally.evaluated += 1
        if parsed.is_redhat_build:
            tally.redhat += 1
        component_id = str(details.get("component_id") or "").strip()
        veracode_version = str(details.get("version") or "").strip()
        resolution_status = str(fstatus.get("resolution_status") or "").upper()
        decision = self._evaluate_decision(cve_name, veracode_version, parsed, app_ctx.detected_cpes)
        if decision.matched:
            tally.matched += 1
        if decision.classification == EVIDENCE_UNAVAILABLE:
            tally.unavailable += 1
        elif decision.classification == EVALUATION_ERROR:
            tally.errors += 1
        always_reported = decision.classification in ALWAYS_REPORTED
        if not decision.matched and not self.config.include_non_matched and not always_reported:
            return None

        key = (component_id, cve_name)
        existing = app_ctx.annotations.get(key, ExistingAnnotationState())
        planned_action, skip_reason = self._plan_row(app_ctx, ctx_name, key, decision, existing, resolution_status)
        sev_num = _safe_severity(details)
        comment_text = ""
        if decision.matched:
            comment_text = build_evidence_comment(
                parsed=parsed,
                veracode_version=veracode_version,
                cve_name=cve_name,
                decision=decision,
                prefix=self.config.comment_prefix,
            )
        return EvaluatedFindingRow(
            app_name=app_ctx.app_name,
            app_guid=app_ctx.app_guid,
            context_name=ctx_name,
            detected_rh_products=app_ctx.detected_label,
            artifact_type="REDHAT_BUILD" if parsed.is_redhat_build else "BUNDLED_UPSTREAM",
            component_id=component_id,
            component_filename=parsed.raw_filename,
            resolved_maven_gav=decision.resolved_maven_gav,
            cve_name=cve_name,
            severity_num=sev_num,
            severity_label=SEVERITY_LABEL.get(sev_num, str(sev_num)),
            violates_policy=violates_policy,
            finding_status=status_str,
            finding_resolution=str(fstatus.get("resolution") or "").upper(),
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
            existing_annotation_status=existing.status or current_annotation_state(existing, resolution_status),
            existing_annotation_reason=existing.reason,
            planned_action=planned_action,
            skip_reason=skip_reason,
            execution_status="DRY_RUN" if self.config.is_dry_run else "PENDING",
            execution_detail=decision.reason_summary if always_reported else "",
            comment_text=comment_text,
            evidence_source=decision.evidence_source,
            reason_summary=decision.reason_summary,
        )

    @staticmethod
    def _context_recon(
        app_ctx: _AppContext,
        ctx_name: str,
        findings: list[dict[str, Any]],
        expected: int,
        saw_404: bool,
        tally: _ContextTally,
    ) -> ReconciliationRow:
        if saw_404:
            status, detail = "NO_SCAN", "No SCA scan results in context (HTTP 404)"
        elif expected != len(findings):
            status, detail = "MISMATCH", f"Expected {expected} findings, retrieved {len(findings)}"
        else:
            status, detail = "OK", ""
        issues: list[str] = []
        if tally.unavailable:
            issues.append(f"{tally.unavailable} finding(s) with evidence unavailable")
        if tally.errors:
            issues.append(f"{tally.errors} finding(s) with evaluation errors")
        if issues:
            if status in HEALTHY_RECON:
                status = "DEGRADED"
            detail = "; ".join([d for d in [detail] + issues if d])
        return ReconciliationRow(
            app_name=app_ctx.app_name,
            app_guid=app_ctx.app_guid,
            context_name=ctx_name,
            detected_rh_products=app_ctx.detected_label,
            expected_findings=expected,
            retrieved_findings=len(findings),
            evaluated_findings=tally.evaluated,
            redhat_jar_findings=tally.redhat,
            matched_findings=tally.matched,
            status=status,
            detail=detail,
        )

    def _process_application(
        self,
        app: dict[str, Any],
    ) -> tuple[list[EvaluatedFindingRow], list[ReconciliationRow], int]:
        app_guid = str(app["guid"])
        app_name = str(((app.get("profile") or {}).get("name")) or app_guid)
        recon_rows: list[ReconciliationRow] = []
        self._check_stop()
        contexts = self._list_contexts(app_guid, app_name, recon_rows)
        annotations, annotations_failed = self._fetch_annotations(app_guid, app_name, recon_rows)
        sbom, sbom_failed = self._fetch_sbom(app_guid, app_name, recon_rows)
        context_findings = self._fetch_context_findings(app_guid, app_name, contexts, recon_rows)
        all_findings = [f for _, items, _, _ in context_findings for f in items]
        detected_cpes, has_rh_artifacts, quarkus_detected = detect_app_redhat_products(
            [_detection_view(f) for f in all_findings], sbom_cyclonedx=sbom
        )
        app_ctx = _AppContext(
            app_guid=app_guid,
            app_name=app_name,
            detected_label=", ".join(detected_cpes),
            detected_cpes=tuple(detected_cpes),
            quarkus_detected=quarkus_detected,
            evaluate_bundled=(not self.config.redhat_jars_only)
            and (
                has_rh_artifacts
                or bool(self.evidence.rules.cpe_prefixes)
                or bool(self.evidence.rules.cve_overrides)
            ),
            annotations=annotations,
            annotations_failed=annotations_failed,
            policy_keys={_finding_key(f) for ctx, items, _, _ in context_findings if ctx == "POLICY" for f in items},
            sbom_failed=sbom_failed,
        )
        rows: list[EvaluatedFindingRow] = []
        for ctx_name, findings, expected, saw_404 in context_findings:
            tally = _ContextTally()
            for finding in findings:
                self._check_stop()
                row = self._evaluate_finding(app_ctx, ctx_name, finding, tally)
                if row is not None:
                    rows.append(row)
            recon_rows.append(self._context_recon(app_ctx, ctx_name, findings, expected, saw_404, tally))
        return rows, recon_rows, len(all_findings)

    def _process_application_safe(
        self,
        app: dict[str, Any],
    ) -> tuple[list[EvaluatedFindingRow], list[ReconciliationRow], int]:
        try:
            return self._process_application(app)
        except (VeracodeAuthError, RunInterrupted):
            raise
        except Exception as exc:
            app_guid, app_name = _app_identity(app)
            return [], [_recon_row(app_name, app_guid, "APPLICATION", "FAILED", _describe(exc))], 0

    def _fetch_all(
        self, applications: list[dict[str, Any]], state: _RunState, sink: list[EvaluatedFindingRow]
    ) -> None:
        if not applications:
            return
        workers = max(1, min(self.config.max_workers, len(applications)))
        pool = ThreadPoolExecutor(max_workers=workers)
        futures: dict[Future[tuple[list[EvaluatedFindingRow], list[ReconciliationRow], int]], dict[str, Any]] = {
            pool.submit(self._process_application_safe, app): app for app in applications
        }
        pending = set(futures)
        try:
            while pending:
                done, pending = wait(pending, timeout=POLL_SECONDS, return_when=FIRST_COMPLETED)
                errors: list[BaseException] = []
                for future in done:
                    try:
                        rows, recon, total = future.result()
                    except BaseException as exc:
                        errors.append(exc)
                        continue
                    sink.extend(rows)
                    state.recon.extend(recon)
                    state.total_sca += total
                    state.pending_apps.pop(_app_identity(futures[future])[0], None)
                if errors:
                    raise errors[0]
        except BaseException:
            self.stop_event.set()
            pool.shutdown(wait=False, cancel_futures=True)
            raise
        pool.shutdown(wait=True)

    def _execute_row(self, row: EvaluatedFindingRow, steps: list[str]) -> tuple[int, bool]:
        target = [{"component_id": row.component_id, "cve_name": row.cve_name}]
        results: list[str] = []
        attempts = 0
        try:
            for step_action in steps:
                attempts += 1
                self._post_attempts += 1
                resp = self.veracode.create_sca_annotations(
                    app_guid=row.app_guid,
                    action=step_action,
                    comment=self._step_comment(row, step_action, attempts),
                    targets=target,
                )
                results.append(_post_result_detail(step_action, resp))
                if step_action == "COMMENT":
                    self.ledger.record_commented(row.app_guid, row.component_id, row.cve_name)
        except VeracodeAuthError as exc:
            row.execution_status = "FAILED"
            row.execution_detail = "; ".join(results + [f"FAILED:{exc}"])
            raise
        except VeracodeWriteUnknownError as exc:
            row.execution_status = "FAILED_UNKNOWN"
            row.execution_detail = "; ".join(results + [f"UNKNOWN (may have been applied, check before re-running):{exc}"])
            return attempts, False
        except VeracodeApiError as exc:
            row.execution_status = "FAILED"
            row.execution_detail = "; ".join(results + [f"FAILED:{exc}"])
            return attempts, False
        except BaseException as exc:
            interrupted = isinstance(exc, (KeyboardInterrupt, RunInterrupted))
            row.execution_status = "INTERRUPTED" if interrupted else "FAILED_UNKNOWN"
            row.execution_detail = "; ".join(results + [f"STOPPED during POST {attempts}, outcome unknown:{_describe(exc)}"])
            raise
        row.execution_status = "APPLIED"
        row.execution_detail = "; ".join(results)
        return attempts, True

    def _step_comment(self, row: EvaluatedFindingRow, step_action: str, attempt: int) -> str:
        if step_action == "APPROVE" and attempt > 1:
            parts = [COMMENT_MARKER]
            if self.config.comment_prefix.strip():
                parts.append(self.config.comment_prefix.strip())
            parts.append(
                f"Approved {self.config.mitigation_action} mitigation; evidence is in the proposal comment. "
                f"Category={row.classification}. CVE={row.cve_name}."
            )
            return " ".join(parts)
        return row.comment_text

    def _apply_mutations(self, rows: list[EvaluatedFindingRow]) -> None:
        if self.config.is_dry_run:
            for row in rows:
                row.execution_status = "DRY_RUN" if row.planned_action != "NONE" else "SKIPPED"
                if row.planned_action == "NONE":
                    row.execution_detail = row.execution_detail or row.skip_reason
            return

        attempted_keys: dict[tuple[str, str, str], bool] = {}
        consecutive_failures = 0
        stop_reason = ""
        for row in rows:
            if row.planned_action == "NONE":
                row.execution_status = "SKIPPED"
                row.execution_detail = row.execution_detail or row.skip_reason
                continue
            if stop_reason:
                row.execution_status = "NOT_ATTEMPTED"
                row.execution_detail = stop_reason
                continue
            dedup_key = (row.app_guid, row.component_id, row.cve_name)
            if dedup_key in attempted_keys:
                if attempted_keys[dedup_key]:
                    row.execution_status = "DEDUP_ALREADY_APPLIED"
                    row.execution_detail = "Same (app, component_id, cve) already mutated in this run"
                else:
                    row.execution_status = "NOT_ATTEMPTED"
                    row.execution_detail = "Same (app, component_id, cve) failed earlier in this run"
                continue
            steps = row.planned_action.split("+")
            if self.config.max_mutations is not None and self._post_attempts + len(steps) > self.config.max_mutations:
                row.execution_status = "SKIPPED_MAX_MUTATIONS"
                row.execution_detail = (
                    f"Reached --max-mutations={self.config.max_mutations} "
                    f"({self._post_attempts} POSTs sent, this row needs {len(steps)})"
                )
                continue
            attempts, ok = self._execute_row(row, steps)
            attempted_keys[dedup_key] = ok
            if ok:
                consecutive_failures = 0
            else:
                consecutive_failures = 1 if attempts > 1 else consecutive_failures + 1
            if consecutive_failures >= MAX_CONSECUTIVE_POST_FAILURES:
                stop_reason = f"Not attempted: stopped after {MAX_CONSECUTIVE_POST_FAILURES} consecutive failed POSTs"

    def _mark_stop(self, state: _RunState, exc: BaseException) -> None:
        self.stop_event.set()
        if isinstance(exc, (KeyboardInterrupt, RunInterrupted)):
            state.status, state.detail = "INTERRUPTED", "run interrupted by user"
        else:
            state.status, state.detail = "ABORTED", _describe(exc)

    def _summarize(self, state: _RunState, apps_processed: int) -> RunSummary:
        rows, recon = state.rows, state.recon
        summary = RunSummary(
            apps_processed=apps_processed,
            contexts_processed=len(recon),
            total_sca_findings=state.total_sca,
            evaluated_findings=sum(r.evaluated_findings for r in recon),
            redhat_jar_findings=sum(r.redhat_jar_findings for r in recon),
            matched_findings=sum(r.matched_findings for r in recon),
            evidence_unavailable=sum(1 for r in rows if r.classification == EVIDENCE_UNAVAILABLE),
            evaluation_errors=sum(1 for r in rows if r.classification == EVALUATION_ERROR),
            planned_mutations=sum(1 for r in rows if r.planned_action != "NONE"),
            post_attempts=self._post_attempts,
            applied_mutations=sum(1 for r in rows if r.execution_status == "APPLIED"),
            skipped_findings=sum(1 for r in rows if r.planned_action == "NONE"),
            failed_mutations=sum(1 for r in rows if r.execution_status in FAILED_EXECUTION),
            unknown_outcome_mutations=sum(1 for r in rows if r.execution_status in ("FAILED_UNKNOWN", "INTERRUPTED")),
            not_attempted=sum(1 for r in rows if r.execution_status == "NOT_ATTEMPTED"),
            context_failures=sum(1 for r in recon if r.status not in HEALTHY_RECON),
            ledger_errors=1 if self.ledger.write_error else 0,
        )
        healthy = not (
            summary.context_failures or summary.failed_mutations or summary.not_attempted or summary.ledger_errors
        )
        if state.status != "COMPLETE":
            summary.status, summary.detail = state.status, state.detail
        elif not healthy:
            summary.status = "INCOMPLETE"
        summary.complete = summary.status == "COMPLETE"
        return summary

    def _finish(self, state: _RunState, apps_processed: int, paths: OutputPaths) -> RunSummary:
        for app_guid, app in state.pending_apps.items():
            _, app_name = _app_identity(app)
            status = state.status if state.status != "COMPLETE" else "NOT_PROCESSED"
            state.recon.append(_recon_row(app_name, app_guid, "APPLICATION", status, f"Not processed: {state.detail}"))
        for row in state.rows:
            if row.execution_status != "PENDING":
                continue
            if row.planned_action == "NONE":
                row.execution_status = "SKIPPED"
                row.execution_detail = row.execution_detail or row.skip_reason
            else:
                row.execution_status = "NOT_ATTEMPTED"
                row.execution_detail = f"Not attempted: {state.detail or 'run stopped before this row'}"
        state.rows.sort(key=_row_sort_key)
        state.recon.sort(key=_recon_sort_key)
        summary = self._summarize(state, apps_processed)
        self.last_summary = summary
        write_outputs(self.config, summary, state.rows, state.recon, paths, self.written_paths)
        return summary

    @staticmethod
    def _paths(output_csv: Path, plan_json: Optional[Path], recon_csv: Optional[Path]) -> OutputPaths:
        return OutputPaths(
            csv=output_csv,
            plan=plan_json or default_plan_path(output_csv),
            recon=recon_csv or default_recon_path(output_csv),
        )

    def run(
        self,
        applications: list[dict[str, Any]],
        output_csv: Path,
        plan_json: Optional[Path] = None,
        recon_csv: Optional[Path] = None,
    ) -> tuple[RunSummary, list[EvaluatedFindingRow], list[ReconciliationRow]]:
        paths = self._paths(output_csv, plan_json, recon_csv)
        state = _RunState(pending_apps={_app_identity(a)[0]: a for a in applications})
        try:
            self._fetch_all(applications, state, state.rows)
            state.rows.sort(key=_row_sort_key)
            self._apply_mutations(state.rows)
        except BaseException as exc:
            self._mark_stop(state, exc)
            raise
        finally:
            summary = self._finish(state, len(applications), paths)
        return summary, state.rows, state.recon

    def _config_from_plan(self, plan: dict[str, Any], items: list[dict[str, Any]]) -> RunConfig:
        raw_filters = plan.get("filters")
        filters: dict[str, Any] = raw_filters if isinstance(raw_filters, dict) else {}
        changes: dict[str, Any] = {name: filters[name] for name in PLAN_BOOL_FILTERS if name in filters}
        if "severity_gte" in filters:
            changes["severity_gte"] = filters["severity_gte"]
        executable = [i for i in items if _plan_item_executable(i)]
        changes["cve_filter"] = frozenset(_text(i, "cve_name").strip().upper() for i in executable)
        changes["include_sandbox"] = bool(filters.get("include_sandbox")) and any(
            _text(i, "context", "POLICY").startswith("SANDBOX:") for i in executable
        )
        action = str(plan.get("mitigation_action") or "").strip().upper() or self.config.mitigation_action
        return dataclasses.replace(self.config, mitigation_action=action, include_non_matched=True, **changes)

    def _select_plan_items(
        self,
        plan: dict[str, Any],
        app_guid_filter: Optional[str],
        app_guids_filter: Optional[frozenset[str]],
        app_names_filter: Optional[frozenset[str]],
    ) -> list[dict[str, Any]]:
        has_app_filter = app_guid_filter is not None or app_guids_filter is not None or app_names_filter is not None
        selected: list[dict[str, Any]] = []
        for item in plan["actions"]:
            app_guid = _text(item, "app_guid").strip()
            app_name = (_text(item, "app_name") or app_guid).strip()
            cve_name = _text(item, "cve_name").strip().upper()
            if not app_guid or not _text(item, "component_id").strip() or not cve_name:
                continue
            if self.config.cve_filter and cve_name not in self.config.cve_filter:
                continue
            if has_app_filter:
                guid_match = (app_guid_filter is not None and app_guid.lower() == app_guid_filter.lower()) or (
                    app_guids_filter is not None and app_guid.lower() in app_guids_filter
                )
                name_match = app_names_filter is not None and app_name.lower() in app_names_filter
                if not (guid_match or name_match):
                    continue
            selected.append(item)
        return selected

    @staticmethod
    def _match_plan_items(
        items: list[dict[str, Any]],
        live_rows: list[EvaluatedFindingRow],
        recon: list[ReconciliationRow],
    ) -> list[EvaluatedFindingRow]:
        live = {(r.app_guid.lower(), r.context_name, r.component_id, r.cve_name): r for r in live_rows}
        failed = {
            (r.app_guid.lower(), r.context_name)
            for r in recon
            if r.status not in HEALTHY_RECON and r.status != "DEGRADED"
        }
        matched: list[EvaluatedFindingRow] = []
        for item in items:
            if not _plan_item_executable(item):
                matched.append(_row_from_plan_item(item, _plan_item_skip_reason(item), "SKIPPED", "Not planned"))
                continue
            app_guid = _text(item, "app_guid").strip().lower()
            context = _text(item, "context", "POLICY")
            key = (app_guid, context, _text(item, "component_id").strip(), _text(item, "cve_name").strip().upper())
            row = live.get(key)
            if row is None:
                unverified = (
                    (app_guid, "APPLICATION") in failed
                    or (app_guid, context) in failed
                    or (context.startswith("SANDBOX:") and (app_guid, "SANDBOX_LIST") in failed)
                )
                reason = "FINDINGS_FETCH_FAILED" if unverified else "FINDING_GONE"
                detail = "Could not re-check the finding" if unverified else "Finding no longer present in this context"
                matched.append(_row_from_plan_item(item, reason, "SKIPPED", detail))
                continue
            if row.finding_status == "CLOSED":
                row.planned_action, row.skip_reason = "NONE", "FINDING_GONE"
                row.execution_detail = "Finding is now CLOSED"
            elif not row.matched:
                row.planned_action, row.skip_reason = "NONE", "EVIDENCE_CHANGED"
                row.execution_detail = row.execution_detail or f"Evidence now says {row.classification}"
            matched.append(row)
        return matched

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
        plan = load_plan(input_plan_path)
        paths = self._paths(output_csv, plan_json, recon_csv)
        if paths.plan.resolve() == input_plan_path.resolve():
            paths.plan = executed_plan_path(output_csv, self.config.mode)
        items = self._select_plan_items(plan, app_guid_filter, app_guids_filter, app_names_filter)
        apps: dict[str, dict[str, Any]] = {}
        initial_rows: list[EvaluatedFindingRow] = []
        for item in items:
            if not _plan_item_executable(item):
                initial_rows.append(_row_from_plan_item(item, _plan_item_skip_reason(item), "PENDING", ""))
                continue
            guid = _text(item, "app_guid").strip()
            apps.setdefault(guid.lower(), {"guid": guid, "profile": {"name": _text(item, "app_name") or guid}})
            row = _row_from_plan_item(item, "", "PENDING", "")
            row.planned_action = _text(item, "planned_action")
            initial_rows.append(row)
        applications = list(apps.values())
        state = _RunState(rows=initial_rows, pending_apps={_app_identity(a)[0]: a for a in applications})
        saved_config = self.config
        self.config = self._config_from_plan(plan, items)
        self._plan_target_keys = frozenset(
            (_text(i, "app_guid").strip().lower(), _text(i, "component_id").strip(), _text(i, "cve_name").strip().upper())
            for i in items
            if _plan_item_executable(i)
        )
        try:
            live_rows: list[EvaluatedFindingRow] = []
            self._fetch_all(applications, state, live_rows)
            state.rows = self._match_plan_items(items, live_rows, state.recon)
            state.rows.sort(key=_row_sort_key)
            self._apply_mutations(state.rows)
        except BaseException as exc:
            self._mark_stop(state, exc)
            raise
        finally:
            self._plan_target_keys = None
            try:
                summary = self._finish(state, len(applications), paths)
            finally:
                self.config = saved_config
        return summary, state.rows, state.recon
