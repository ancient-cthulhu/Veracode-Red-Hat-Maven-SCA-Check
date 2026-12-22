from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import unquote, urlsplit

import requests

from .parser import (
    ParsedArtifact,
    ProductStream,
    RedHatVersion,
    compare_versions,
    is_version_miscataloged,
    maven_version_key,
    overlapping_stream,
    parse_product_cpe,
    same_redhat_line,
    same_stream,
    split_redhat_version,
    stream_matches_rule_cpe,
    veracode_version_candidates,
)
from .textfile import loads_json, read_json
from .veracode_client import USER_AGENT, RunInterrupted, parse_retry_after

RH_VEX_FEED_URL_TEMPLATE = "https://security.access.redhat.com/data/csaf/v2/vex-feed/{year}/{cve_lower}.json"
RH_VEX_LEGACY_URL_TEMPLATE = "https://security.access.redhat.com/data/csaf/v2/vex/{year}/{cve_lower}.json"
RH_VEX_URL_TEMPLATE = RH_VEX_FEED_URL_TEMPLATE
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_TEMPLATE = "https://api.osv.dev/v1/vulns/{vuln_id}"

RULE_OVERRIDE = "RULE_OVERRIDE"
RH_BACKPORT_FIXED = "RH_BACKPORT_FIXED"
RH_FIXED_OTHER_BUILD = "RH_FIXED_OTHER_BUILD"
RH_OLDER_BUILD = "RH_OLDER_BUILD"
RH_PRODUCT_NOT_AFFECTED = "RH_PRODUCT_NOT_AFFECTED"
RH_MISCATALOGED_VERSION_FIXED = "RH_MISCATALOGED_VERSION_FIXED"
CONFLICT_AFFECTED_IN_VEX = "CONFLICT_AFFECTED_IN_VEX"
EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"
NOT_MATCHED = "NOT_MATCHED"

SOURCE_VEX_FEED = "Red Hat CSAF VEX feed"
SOURCE_VEX_LEGACY = "Red Hat CSAF VEX (legacy)"
SOURCE_OSV = "OSV"

STATUS_FIXED = "fixed"
STATUS_KNOWN_AFFECTED = "known_affected"
STATUS_UNDER_INVESTIGATION = "under_investigation"
STATUS_KNOWN_NOT_AFFECTED = "known_not_affected"
AFFECTED_STATUSES = (STATUS_KNOWN_AFFECTED, STATUS_UNDER_INVESTIGATION)
FEED_STATUSES = (STATUS_FIXED, STATUS_KNOWN_AFFECTED, STATUS_UNDER_INVESTIGATION, STATUS_KNOWN_NOT_AFFECTED)
FLAG_CODE_NOT_PRESENT = "vulnerable_code_not_present"

HOST_FAILURE_LIMIT = 5
HOST_COOLDOWN = 60.0
HOST_COOLDOWN_MAX = 600.0
HOST_MIN_INTERVAL = 0.2
FETCH_ATTEMPTS = 3
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
MAX_RETRY_AFTER = 60.0
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
NOT_FOUND_TTL = 6 * 3600.0
META_KEYS = ("saved_at", "etag", "last_modified")
PAUSE_SLICE = 0.25
OSV_MAX_PAGES = 20

RE_CVE = re.compile(r"^CVE-(\d{4})-\d+$", re.IGNORECASE)
RE_OSV_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}")
RE_PURL_MAVEN = re.compile(
    r"^pkg:maven/(?P<group>[^/@?]+)/(?P<artifact>[^/@?]+)(?:@(?P<version>[^?#]+))?(?:\?(?P<query>[^#]*))?",
    re.IGNORECASE,
)
RULE_KEYS = frozenset(
    {
        "id",
        "enabled",
        "cve",
        "group_id",
        "artifact_regex",
        "filename_regex",
        "min_real_version",
        "classification",
        "justification",
        "vex_status",
        "cpe",
        "vex_url",
        "rhsa_url",
        "notes",
    }
)
TOP_LEVEL_KEYS = frozenset({"cpe_prefixes", "maven_group_overrides", "cve_overrides"})
GROUP_MAP_PATH = Path(__file__).resolve().parent / "data" / "redhat_group_map.json"
_GROUP_MAP: dict[str, str] = {}
_GROUP_MAP_LOADED: list[bool] = []
_GROUP_MAP_LOCK = threading.Lock()


def default_group_map() -> dict[str, str]:
    with _GROUP_MAP_LOCK:
        if not _GROUP_MAP_LOADED:
            _GROUP_MAP_LOADED.append(True)
            try:
                raw = json.loads(GROUP_MAP_PATH.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raw = {}
            groups = raw.get("groups") if isinstance(raw, dict) else None
            if isinstance(groups, dict):
                for group, artifacts in groups.items():
                    if isinstance(group, str) and isinstance(artifacts, list):
                        _GROUP_MAP.update((a.lower(), group) for a in artifacts if isinstance(a, str))
        return _GROUP_MAP


def _rule_error(index: int, message: str) -> ValueError:
    return ValueError(f"cve_overrides[{index}]: {message}")


def _field(raw: dict[str, Any], key: str, default: Any) -> Any:
    value = raw.get(key)
    return default if value is None else value


def _unknown_keys(keys: Iterable[str], allowed: frozenset[str]) -> list[str]:
    return sorted(k for k in keys if k not in allowed and not k.startswith("_") and k not in ("comment", "description"))


def _valid_product_cpe(value: str) -> bool:
    stream = parse_product_cpe(value)
    return stream is not None and bool(stream.product)


def _validate_override(index: int, rule: Any) -> dict[str, Any]:
    if not isinstance(rule, dict):
        raise _rule_error(index, "must be an object")
    unknown = _unknown_keys(rule, RULE_KEYS)
    if unknown:
        raise _rule_error(index, f"unknown keys {unknown}")
    if not isinstance(rule.get("cve"), str) or not RE_CVE.match(rule["cve"].strip()):
        raise _rule_error(index, "'cve' must be a CVE id like CVE-2025-12345")
    if not isinstance(rule.get("enabled", True), bool):
        raise _rule_error(index, "'enabled' must be true or false")
    for key in RULE_KEYS - {"enabled"}:
        if key in rule and not isinstance(rule[key], str):
            raise _rule_error(index, f"'{key}' must be a string")
    for key in ("artifact_regex", "filename_regex"):
        if rule.get(key):
            try:
                re.compile(rule[key], re.IGNORECASE)
            except re.error as exc:
                raise _rule_error(index, f"invalid {key} {rule[key]!r}: {exc}") from exc
    cpe_value = (rule.get("cpe") or "").strip()
    if cpe_value and not _valid_product_cpe(cpe_value):
        raise _rule_error(index, f"'cpe' {cpe_value!r} is not a Red Hat product CPE (cpe:/a:redhat:<product>[:<version>])")
    return dict(rule)


@dataclass
class RuleBook:
    cpe_prefixes: tuple[str, ...] = ()
    maven_group_overrides: dict[str, str] = field(default_factory=dict)
    cve_overrides: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: Optional[str]) -> "RuleBook":
        if not path:
            return cls()
        raw = read_json(path)
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: Any) -> "RuleBook":
        if not isinstance(raw, dict):
            raise ValueError("rules file must contain a JSON object")
        unknown = _unknown_keys(raw, TOP_LEVEL_KEYS)
        if unknown:
            raise ValueError(f"unknown top-level keys {unknown}")
        cpes = _field(raw, "cpe_prefixes", [])
        if not isinstance(cpes, list) or not all(isinstance(c, str) for c in cpes):
            raise ValueError("'cpe_prefixes' must be a list of strings")
        for cpe in cpes:
            if not _valid_product_cpe(cpe):
                raise ValueError(f"'cpe_prefixes' entry {cpe!r} is not a Red Hat CPE (cpe:/a:redhat:<product>[:<version>])")
        groups = _field(raw, "maven_group_overrides", {})
        if not isinstance(groups, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in groups.items()):
            raise ValueError("'maven_group_overrides' must map artifactId strings to groupId strings")
        overrides = _field(raw, "cve_overrides", [])
        if not isinstance(overrides, list):
            raise ValueError("'cve_overrides' must be a list")
        validated = [_validate_override(i, rule) for i, rule in enumerate(overrides)]
        return cls(
            cpe_prefixes=tuple(c.strip().lower() for c in cpes),
            maven_group_overrides=dict(groups),
            cve_overrides=[r for r in validated if r.get("enabled", True)],
        )


@dataclass
class EvidenceDecision:
    matched: bool
    classification: str
    confidence: str
    reason_summary: str
    vex_status: str = ""
    vex_justification: str = ""
    vex_cpe: str = ""
    vex_url: str = ""
    rhsa_url: str = ""
    rh_fixed_version: str = ""
    osv_vuln_id: str = ""
    osv_fixed_version: str = ""
    osv_veracode_affected: Optional[bool] = None
    osv_real_affected: Optional[bool] = None
    resolved_maven_gav: str = ""
    override_id: str = ""
    evidence_source: str = ""


class EvidenceUnavailable(Exception):
    def __init__(self, source: str, url: str, detail: str) -> None:
        super().__init__(f"{source} unavailable at {url}: {detail}")
        self.source = source
        self.url = url
        self.detail = detail


def _private_mkdir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


class DiskJsonCache:
    def __init__(self, root: Optional[Path], ttl_seconds: int = 86400) -> None:
        self.root = Path(root) if root is not None else None
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._key_locks: dict[str, threading.Lock] = {}
        self._mem: dict[str, dict[str, Any]] = {}
        if self.root is not None:
            _private_mkdir(self.root)

    def lock_for(self, namespace: str, key: str) -> threading.Lock:
        mem_key = f"{namespace}:{key}"
        with self._lock:
            lock = self._key_locks.get(mem_key)
            if lock is None:
                lock = threading.Lock()
                self._key_locks[mem_key] = lock
            return lock

    def _file_for(self, namespace: str, key: str) -> Optional[Path]:
        if self.root is None:
            return None
        safe_key = re.sub(r"[^A-Za-z0-9._-]+", "_", key)[:120]
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
        return self.root / namespace / f"{safe_key}-{digest}.json"

    def is_fresh(self, record: dict[str, Any]) -> bool:
        if self.ttl_seconds <= 0:
            return True
        return time.time() - float(record.get("saved_at") or 0) <= self.ttl_seconds

    def read_record(self, namespace: str, key: str) -> Optional[dict[str, Any]]:
        mem_key = f"{namespace}:{key}"
        if self.root is None:
            with self._lock:
                held = self._mem.get(mem_key)
            return dict(held) if held is not None else None
        path = self._file_for(namespace, key)
        if path is None or not path.is_file():
            return None
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(record, dict) or "body" not in record:
            return None
        meta = self._read_meta(path)
        record.update((k, meta[k]) for k in META_KEYS if k in meta)
        return record

    def _read_meta(self, path: Path) -> dict[str, Any]:
        meta_path = path.with_suffix(".meta")
        if not meta_path.is_file():
            return {}
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return meta if isinstance(meta, dict) else {}

    def _atomic_write(self, path: Path, data: dict[str, Any]) -> None:
        tmp_path: Optional[Path] = None
        try:
            _private_mkdir(path.parent)
            fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle)
            os.replace(tmp_path, path)
        except OSError:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def _drop_meta(self, path: Path) -> None:
        meta_path = path.with_suffix(".meta")
        if meta_path.is_file():
            try:
                meta_path.unlink()
            except OSError:
                pass

    def write_record(self, namespace: str, key: str, record: dict[str, Any]) -> None:
        mem_key = f"{namespace}:{key}"
        if self.root is None:
            with self._lock:
                self._mem[mem_key] = record
            return
        path = self._file_for(namespace, key)
        if path is None:
            return
        self._atomic_write(path, record)
        self._drop_meta(path)

    def update_meta(self, namespace: str, key: str, fields: dict[str, Any]) -> None:
        mem_key = f"{namespace}:{key}"
        if self.root is None:
            with self._lock:
                held = self._mem.get(mem_key)
                if held is not None:
                    self._mem[mem_key] = dict(held, **fields)
            return
        path = self._file_for(namespace, key)
        if path is None or not path.is_file():
            return
        meta = self._read_meta(path)
        meta.update(fields)
        self._atomic_write(path.with_suffix(".meta"), meta)

    def delete_record(self, namespace: str, key: str) -> None:
        with self._lock:
            self._mem.pop(f"{namespace}:{key}", None)
        path = self._file_for(namespace, key)
        if path is not None:
            self._drop_meta(path)
        if path is not None and path.is_file():
            try:
                path.unlink()
            except OSError:
                pass

    def get(self, namespace: str, key: str) -> tuple[bool, Any]:
        record = self.read_record(namespace, key)
        if record is None or not self.is_fresh(record):
            return False, None
        return True, record["body"]

    def set(self, namespace: str, key: str, value: Any) -> None:
        self.write_record(namespace, key, {"saved_at": time.time(), "body": value})


@dataclass(frozen=True)
class VexEntry:
    status: str
    product_id: str
    group: str
    artifact: str
    version: str
    purl_type: str
    classifier: str
    product_cpe: str
    product_name: str
    flag: str
    rhsa_url: str
    source: str
    url: str

    @property
    def stream(self) -> Optional[ProductStream]:
        return parse_product_cpe(self.product_cpe)

    @property
    def gav(self) -> str:
        base = f"{self.group}:{self.artifact}" if self.group else self.artifact
        return f"{base}:{self.version}" if self.version else base

    @property
    def product_label(self) -> str:
        return f"{self.product_name or 'unnamed product'} ({self.product_cpe or 'no CPE'})"


@dataclass
class VexDocument:
    source: str
    url: str
    entries: list[VexEntry]


_VEX_ENTRY_FIELDS = tuple(f.name for f in dataclasses.fields(VexEntry))


def _compact_vex_body(doc: VexDocument, compact_not_affected: bool) -> dict[str, Any]:
    kept: list[dict[str, str]] = []
    seen_ga: set[tuple[str, str]] = set()
    for entry in doc.entries:
        if compact_not_affected and entry.status == STATUS_KNOWN_NOT_AFFECTED:
            ga = (entry.group, entry.artifact)
            if not entry.group or ga in seen_ga:
                continue
            seen_ga.add(ga)
            kept.append({"status": STATUS_KNOWN_NOT_AFFECTED, "group": entry.group, "artifact": entry.artifact})
        else:
            kept.append(asdict(entry))
    return {"__vex_index__": 1, "entries": kept}


def _vex_from_compact(body: dict[str, Any], source: str, url: str, statuses: Iterable[str]) -> VexDocument:
    wanted = set(statuses)
    entries: list[VexEntry] = []
    for item in body.get("entries") or []:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "")
        if status not in wanted:
            continue
        values = {k: str(item.get(k) or "") for k in _VEX_ENTRY_FIELDS}
        values["source"] = values["source"] or source
        values["url"] = values["url"] or url
        entries.append(VexEntry(**values))
    return VexDocument(source=source, url=url, entries=entries)


def _parse_maven_purl(purl: str) -> Optional[tuple[str, str, str, str, str]]:
    match = RE_PURL_MAVEN.match(unquote(purl or "").strip())
    if not match:
        return None
    query: dict[str, str] = {}
    for part in (match.group("query") or "").split("&"):
        if "=" in part:
            key, value = part.split("=", 1)
            query[key.lower()] = value
    return (
        match.group("group") or "",
        match.group("artifact") or "",
        match.group("version") or "",
        query.get("type", ""),
        query.get("classifier", ""),
    )


def _walk_product_nodes(branches: Iterable[Any], nodes: dict[str, dict[str, str]]) -> None:
    for branch in branches or []:
        if not isinstance(branch, dict):
            continue
        prod = branch.get("product")
        if isinstance(prod, dict) and prod.get("product_id"):
            helper = prod.get("product_identification_helper") or {}
            nodes[str(prod["product_id"])] = {
                "name": str(prod.get("name") or ""),
                "cpe": str(helper.get("cpe") or ""),
                "purl": str(helper.get("purl") or ""),
            }
        _walk_product_nodes(branch.get("branches") or [], nodes)


def _product_lookup(doc: dict[str, Any]) -> dict[str, tuple[dict[str, str], dict[str, str]]]:
    tree = doc.get("product_tree") or {}
    nodes: dict[str, dict[str, str]] = {}
    _walk_product_nodes(tree.get("branches") or [], nodes)
    lookup: dict[str, tuple[dict[str, str], dict[str, str]]] = {pid: (meta, {}) for pid, meta in nodes.items()}
    for rel in tree.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        full_pid = (rel.get("full_product_name") or {}).get("product_id")
        if not full_pid:
            continue
        component = nodes.get(str(rel.get("product_reference") or ""), {})
        parent = nodes.get(str(rel.get("relates_to_product_reference") or ""), {})
        lookup[str(full_pid)] = (component, parent)
    return lookup


def _labels_by_product(items: Iterable[Any], key: str, category: Optional[str] = None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        if not isinstance(item, dict):
            continue
        if category is not None and item.get("category") != category:
            continue
        for pid in item.get("product_ids") or []:
            out.setdefault(str(pid), str(item.get(key) or ""))
    return out


def index_vex_document(doc: dict[str, Any], cve: str, source: str, url: str, statuses: Iterable[str]) -> VexDocument:
    lookup = _product_lookup(doc)
    entries: list[VexEntry] = []
    described = False
    for vuln in doc.get("vulnerabilities") or []:
        if not isinstance(vuln, dict) or str(vuln.get("cve") or "").strip().upper() != cve:
            continue
        described = True
        flags = _labels_by_product(vuln.get("flags") or [], "label")
        fixes = _labels_by_product(vuln.get("remediations") or [], "url", category="vendor_fix")
        product_status = vuln.get("product_status") or {}
        for status in statuses:
            for pid in product_status.get(status) or []:
                component, parent = lookup.get(str(pid), ({}, {}))
                purl = _parse_maven_purl(component.get("purl", ""))
                if purl is None:
                    continue
                group, artifact, version, purl_type, classifier = purl
                entries.append(
                    VexEntry(
                        status=status,
                        product_id=str(pid),
                        group=group,
                        artifact=artifact,
                        version=version,
                        purl_type=purl_type,
                        classifier=classifier,
                        product_cpe=parent.get("cpe", ""),
                        product_name=parent.get("name", ""),
                        flag=flags.get(str(pid), ""),
                        rhsa_url=fixes.get(str(pid), ""),
                        source=source,
                        url=url,
                    )
                )
    if not described:
        raise EvidenceUnavailable(source, url, f"the document has no vulnerabilities entry for {cve}")
    return VexDocument(source=source, url=url, entries=entries)


def _identity_matches(entry: VexEntry, parsed: ParsedArtifact, group: Optional[str]) -> bool:
    if entry.artifact.lower() != parsed.artifact_id.lower():
        return False
    if entry.purl_type and entry.purl_type.lower() != "jar":
        return False
    if entry.classifier and entry.classifier.lower() != (parsed.classifier or "").lower():
        return False
    if group and entry.group and entry.group.lower() != group.lower():
        return False
    return True


def _osv_matches_cve(vuln: dict[str, Any], cve: str) -> bool:
    if str(vuln.get("id") or "").upper() == cve:
        return True
    return cve in {str(a).upper() for a in vuln.get("aliases") or []}


def _osv_fixed_version(vuln: dict[str, Any], package_name: str, real_upstream: str) -> str:
    candidates: list[str] = []
    for affected in vuln.get("affected") or []:
        pkg = affected.get("package") or {}
        if str(pkg.get("ecosystem") or "").lower() != "maven":
            continue
        if str(pkg.get("name") or "").lower() != package_name.lower():
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                fixed = event.get("fixed")
                if fixed and compare_versions(real_upstream, str(fixed)) >= 0:
                    candidates.append(str(fixed))
    if not candidates:
        return ""
    return sorted(candidates, key=maven_version_key)[-1]


@dataclass
class _Context:
    cve: str
    year: str
    parsed: ParsedArtifact
    veracode_version: str
    app_streams: tuple[ProductStream, ...]
    jar_rh: Optional[RedHatVersion]
    feed: Optional[VexDocument] = None
    feed_url: str = ""
    legacy: Optional[VexDocument] = None
    legacy_all: Optional[VexDocument] = None
    legacy_url: str = ""
    legacy_loaded: bool = False
    group: Optional[str] = None
    group_source: str = ""
    group_ambiguous: bool = False

    def vex_entries(self, statuses: Iterable[str]) -> list[VexEntry]:
        wanted = set(statuses)
        out: list[VexEntry] = []
        for doc in (self.feed, self.legacy):
            if doc is not None:
                out.extend(e for e in doc.entries if e.status in wanted)
        return out

    def matching(self, statuses: Iterable[str], group: Optional[str] = None) -> list[VexEntry]:
        grp = group if group is not None else self.group
        return [e for e in self.vex_entries(statuses) if _identity_matches(e, self.parsed, grp)]

    def matching_legacy_affected(self, group: Optional[str] = None) -> list[VexEntry]:
        if self.legacy_all is None:
            return []
        grp = group if group is not None else self.group
        return [
            e
            for e in self.legacy_all.entries
            if e.status in AFFECTED_STATUSES and _identity_matches(e, self.parsed, grp)
        ]

    @property
    def gav(self) -> str:
        return f"{self.group}:{self.parsed.artifact_id}" if self.group else self.parsed.artifact_id

    @property
    def feed_lists_ga(self) -> bool:
        return self.feed is not None and any(self.same_ga(e) for e in self.feed.entries)

    @property
    def feed_covers_app_ga(self) -> bool:
        if self.feed is None or not self.app_streams:
            return self.feed_lists_ga
        return any(self.same_ga(e) and self.overlaps_app_stream(e) for e in self.feed.entries)

    def same_ga(self, entry: VexEntry) -> bool:
        if entry.artifact.lower() != self.parsed.artifact_id.lower():
            return False
        return not self.group or not entry.group or entry.group.lower() == self.group.lower()

    def in_app_stream(self, entry: VexEntry) -> bool:
        stream = entry.stream
        return stream is not None and any(same_stream(stream, app) for app in self.app_streams)

    def overlaps_app_stream(self, entry: VexEntry) -> bool:
        stream = entry.stream
        return stream is not None and any(overlapping_stream(stream, app) for app in self.app_streams)


def _entry_rank(ctx: _Context, entry: VexEntry) -> tuple[int, int, int]:
    return (
        1 if ctx.in_app_stream(entry) else 0,
        1 if entry.rhsa_url else 0,
        1 if entry.source == SOURCE_VEX_FEED else 0,
    )


def _pick(ctx: _Context, entries: list[VexEntry]) -> VexEntry:
    return sorted(entries, key=lambda e: _entry_rank(ctx, e), reverse=True)[0]


def _products(entries: Iterable[VexEntry], limit: int = 4) -> str:
    labels: list[str] = []
    for entry in entries:
        if entry.product_label not in labels:
            labels.append(entry.product_label)
    shown = ", ".join(labels[:limit])
    return shown + (f" and {len(labels) - limit} more" if len(labels) > limit else "")


class EvidenceResolver:
    def __init__(
        self,
        rules: RuleBook,
        cache: DiskJsonCache,
        offline: bool = False,
        ca_cert: Optional[str] = None,
        timeout: int = 25,
        session: Optional[requests.Session] = None,
        use_legacy_vex: bool = True,
        retry_backoff: float = 1.0,
        host_interval: float = HOST_MIN_INTERVAL,
    ) -> None:
        self.rules = rules
        self.cache = cache
        self.offline = offline
        self.verify: bool | str = ca_cert if ca_cert else True
        self.timeout = timeout
        self.use_legacy_vex = use_legacy_vex
        self.retry_backoff = retry_backoff
        self.host_interval = max(0.0, host_interval)
        self._injected_session = session
        self._thread_local = threading.local()
        self._state_lock = threading.Lock()
        self._run_memo: dict[str, tuple[bool, Any]] = {}
        self._doc_index: dict[str, Optional[VexDocument]] = {}
        self._host_failures: dict[str, int] = {}
        self._host_blocked_until: dict[str, float] = {}
        self._host_block_reason: dict[str, str] = {}
        self._host_next_send: dict[str, float] = {}
        self.stop_event = threading.Event()

    def _pause(self, seconds: float) -> None:
        remaining = max(0.0, seconds)
        while True:
            if self.stop_event.is_set():
                raise RunInterrupted("Run interrupted")
            if remaining <= 0:
                return
            step = min(remaining, PAUSE_SLICE)
            time.sleep(step)
            remaining -= step

    def _get_session(self) -> requests.Session:
        if self._injected_session is not None:
            return self._injected_session
        sess = getattr(self._thread_local, "session", None)
        if sess is None:
            sess = requests.Session()
            sess.headers["User-Agent"] = USER_AGENT
            self._thread_local.session = sess
        return sess

    def _host_blocked(self, host: str) -> float:
        with self._state_lock:
            return max(0.0, self._host_blocked_until.get(host, 0.0) - time.monotonic())

    def _block_host(self, host: str, seconds: float, reason: str) -> None:
        with self._state_lock:
            until = time.monotonic() + seconds
            if until > self._host_blocked_until.get(host, 0.0):
                self._host_blocked_until[host] = until
                self._host_block_reason[host] = reason

    def _note_host(self, host: str, ok: bool) -> None:
        with self._state_lock:
            if ok:
                self._host_failures[host] = 0
                self._host_blocked_until.pop(host, None)
                return
            failures = self._host_failures.get(host, 0) + 1
            self._host_failures[host] = failures
        if failures >= HOST_FAILURE_LIMIT:
            cooldown = min(HOST_COOLDOWN_MAX, HOST_COOLDOWN * 2 ** min(failures - HOST_FAILURE_LIMIT, 10))
            self._block_host(host, cooldown, f"failed {failures} consecutive times (cool-down {cooldown:.0f}s)")

    def _hold_host(self, host: str, seconds: float) -> None:
        with self._state_lock:
            start = time.monotonic() + seconds
            if start > self._host_next_send.get(host, 0.0):
                self._host_next_send[host] = start

    def _wait_turn(self, host: str) -> None:
        with self._state_lock:
            now = time.monotonic()
            start = max(now, self._host_next_send.get(host, 0.0))
            self._host_next_send[host] = start + self.host_interval
        self._pause(start - now)

    def _send(self, method: str, url: str, headers: dict[str, str], body: Optional[dict[str, Any]]) -> requests.Response:
        session = self._get_session()
        if method == "POST":
            return session.post(url, json=body, headers=headers or None, timeout=self.timeout, verify=self.verify)
        return session.get(url, headers=headers or None, timeout=self.timeout, verify=self.verify)

    def _request(
        self,
        source: str,
        method: str,
        url: str,
        headers: dict[str, str],
        body: Optional[dict[str, Any]] = None,
    ) -> requests.Response:
        host = urlsplit(url).hostname or ""
        blocked = self._host_blocked(host)
        if blocked > 0:
            with self._state_lock:
                why = self._host_block_reason.get(host, "")
            raise EvidenceUnavailable(source, url, f"{host} {why}; not contacted again for {blocked:.0f}s")
        problem = ""
        for attempt in range(FETCH_ATTEMPTS):
            self._wait_turn(host)
            wait = self.retry_backoff * (attempt + 1)
            try:
                resp = self._send(method, url, headers, body)
            except requests.RequestException as exc:
                problem = f"{type(exc).__name__}: {exc}"
            else:
                if len(resp.content or b"") > MAX_RESPONSE_BYTES:
                    self._note_host(host, False)
                    raise EvidenceUnavailable(source, url, f"response larger than {MAX_RESPONSE_BYTES} bytes")
                if resp.status_code not in RETRY_STATUSES:
                    self._note_host(host, resp.status_code in (200, 304, 404))
                    return resp
                problem = f"HTTP {resp.status_code}"
                if resp.headers.get("Retry-After"):
                    delay = parse_retry_after(resp.headers.get("Retry-After"), wait)
                    if delay > MAX_RETRY_AFTER:
                        problem = f"{problem}, Retry-After {delay:.0f}s is longer than {MAX_RETRY_AFTER:.0f}s"
                        self._block_host(host, delay, f"asked for Retry-After {delay:.0f}s")
                        break
                    wait = max(wait, delay)
                    self._hold_host(host, delay)
            if attempt + 1 < FETCH_ATTEMPTS:
                self._pause(wait)
        self._note_host(host, False)
        raise EvidenceUnavailable(source, url, problem)

    def _json_body(self, source: str, url: str, resp: requests.Response) -> Any:
        try:
            text = resp.text if isinstance(getattr(resp, "text", None), str) else (resp.content or b"").decode("utf-8")
            return loads_json(text) if text else resp.json()
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise EvidenceUnavailable(source, url, f"invalid JSON in HTTP 200 response ({exc})") from exc

    def _download(
        self,
        source: str,
        method: str,
        url: str,
        headers: dict[str, str],
        body: Optional[dict[str, Any]],
        paginate_osv: bool = True,
    ) -> tuple[int, Any, requests.Response]:
        resp = self._request(source, method, url, headers, body)
        if resp.status_code != 200:
            return resp.status_code, None, resp
        data = self._json_body(source, url, resp)
        if not paginate_osv or method != "POST" or body is None or not isinstance(data, dict) or "results" in data:
            return 200, data, resp
        vulns = list(data.get("vulns") or [])
        token = data.get("next_page_token")
        pages = 1
        while token:
            if pages >= OSV_MAX_PAGES:
                raise EvidenceUnavailable(source, url, f"more than {OSV_MAX_PAGES} result pages")
            page = self._request(source, method, url, headers, dict(body, page_token=token))
            if page.status_code != 200:
                raise EvidenceUnavailable(source, url, f"HTTP {page.status_code} on result page {pages + 1}")
            page_data = self._json_body(source, url, page)
            if not isinstance(page_data, dict):
                raise EvidenceUnavailable(source, url, "unexpected JSON shape on a result page")
            vulns.extend(page_data.get("vulns") or [])
            token = page_data.get("next_page_token")
            pages += 1
        return 200, {"vulns": vulns}, resp

    def _fetch(
        self,
        source: str,
        namespace: str,
        key: str,
        url: str,
        revalidate: bool,
        method: str = "GET",
        body: Optional[dict[str, Any]] = None,
        memo: bool = True,
    ) -> Optional[Any]:
        memo_key = f"{namespace}:{key}" if memo else ""
        with self._state_lock:
            if memo_key in self._run_memo:
                return self._run_memo[memo_key][1]
        with self.cache.lock_for(namespace, key):
            with self._state_lock:
                if memo_key in self._run_memo:
                    return self._run_memo[memo_key][1]
            record = self.cache.read_record(namespace, key)
            if self.offline:
                if record is None:
                    raise EvidenceUnavailable(source, url, "offline mode and no cached copy")
                return self._remember(memo_key, record["body"])
            if record is not None and record.get("status") == 404:
                if time.time() - float(record.get("saved_at") or 0) <= NOT_FOUND_TTL:
                    return self._remember(memo_key, None)
                record = None
            if record is not None and not revalidate and self.cache.is_fresh(record):
                return self._remember(memo_key, record["body"])
            headers: dict[str, str] = {}
            if revalidate and record is not None:
                if record.get("etag"):
                    headers["If-None-Match"] = str(record["etag"])
                if record.get("last_modified"):
                    headers["If-Modified-Since"] = str(record["last_modified"])
            status, data, resp = self._download(source, method, url, headers, body)
            if status == 304 and record is not None:
                fields: dict[str, Any] = {"saved_at": time.time()}
                for field_name, header in (("etag", "ETag"), ("last_modified", "Last-Modified")):
                    if resp.headers.get(header):
                        fields[field_name] = resp.headers.get(header)
                self.cache.update_meta(namespace, key, fields)
                return self._remember(memo_key, record["body"])
            if status == 404:
                self.cache.write_record(namespace, key, {"saved_at": time.time(), "url": url, "status": 404, "body": None})
                return self._remember(memo_key, None)
            if status != 200:
                raise EvidenceUnavailable(source, url, f"HTTP {status}")
            if not isinstance(data, dict):
                raise EvidenceUnavailable(source, url, "unexpected JSON shape in HTTP 200 response (not an object)")
            self.cache.write_record(
                namespace,
                key,
                {
                    "saved_at": time.time(),
                    "url": url,
                    "etag": resp.headers.get("ETag", ""),
                    "last_modified": resp.headers.get("Last-Modified", ""),
                    "body": data,
                },
            )
            return self._remember(memo_key, data)

    def _remember(self, memo_key: str, data: Any) -> Any:
        if memo_key:
            with self._state_lock:
                self._run_memo[memo_key] = (data is not None, data)
        return data

    def _vex_document(
        self, source: str, namespace: str, template: str, ctx: _Context, statuses: Iterable[str]
    ) -> tuple[Optional[VexDocument], str]:
        url = template.format(year=ctx.year, cve_lower=ctx.cve.lower())
        compact_not_affected = namespace == "rh_vex_legacy"
        with self._state_lock:
            if url in self._doc_index:
                return self._doc_index[url], url
        with self.cache.lock_for(f"index_{namespace}", ctx.cve):
            with self._state_lock:
                if url in self._doc_index:
                    return self._doc_index[url], url
            with self.cache.lock_for(namespace, ctx.cve):
                record = self.cache.read_record(namespace, ctx.cve)
                indexed = self._load_or_refresh_vex(
                    record, source, namespace, ctx.cve, url, statuses, compact_not_affected
                )
            with self._state_lock:
                self._doc_index[url] = indexed
            return indexed, url

    def _decode_vex_record(
        self,
        record: dict[str, Any],
        source: str,
        namespace: str,
        cve: str,
        url: str,
        statuses: Iterable[str],
        compact_not_affected: bool,
    ) -> Optional[VexDocument]:
        body = record.get("body")
        if body is None:
            return None
        if not isinstance(body, dict):
            raise EvidenceUnavailable(source, url, "document is not a JSON object")
        if body.get("__vex_index__") == 1:
            return _vex_from_compact(body, source, url, statuses)
        indexed = index_vex_document(body, cve, source, url, statuses)
        if self.cache.root is not None:
            self.cache.write_record(
                namespace,
                cve,
                {
                    "saved_at": float(record.get("saved_at") or time.time()),
                    "url": str(record.get("url") or url),
                    "etag": str(record.get("etag") or ""),
                    "last_modified": str(record.get("last_modified") or ""),
                    "body": _compact_vex_body(indexed, compact_not_affected),
                },
            )
        return indexed

    def _load_or_refresh_vex(
        self,
        record: Optional[dict[str, Any]],
        source: str,
        namespace: str,
        cve: str,
        url: str,
        statuses: Iterable[str],
        compact_not_affected: bool,
    ) -> Optional[VexDocument]:
        if self.offline:
            if record is None:
                raise EvidenceUnavailable(source, url, "offline mode and no cached copy")
            return self._decode_vex_record(record, source, namespace, cve, url, statuses, compact_not_affected)
        if record is not None and record.get("status") == 404:
            if time.time() - float(record.get("saved_at") or 0) <= NOT_FOUND_TTL:
                return None
            record = None
        headers: dict[str, str] = {}
        if record is not None:
            if record.get("etag"):
                headers["If-None-Match"] = str(record["etag"])
            if record.get("last_modified"):
                headers["If-Modified-Since"] = str(record["last_modified"])
        status, data, resp = self._download(source, "GET", url, headers, None)
        if status == 304 and record is not None:
            fields: dict[str, Any] = {"saved_at": time.time()}
            for field_name, header in (("etag", "ETag"), ("last_modified", "Last-Modified")):
                if resp.headers.get(header):
                    fields[field_name] = resp.headers.get(header)
            self.cache.update_meta(namespace, cve, fields)
            record = dict(record, **fields)
            return self._decode_vex_record(record, source, namespace, cve, url, statuses, compact_not_affected)
        if status == 404:
            self.cache.write_record(namespace, cve, {"saved_at": time.time(), "url": url, "status": 404, "body": None})
            return None
        if status != 200:
            raise EvidenceUnavailable(source, url, f"HTTP {status}")
        if not isinstance(data, dict):
            raise EvidenceUnavailable(source, url, "document is not a JSON object")
        indexed = index_vex_document(data, cve, source, url, statuses)
        stored_body = _compact_vex_body(indexed, compact_not_affected) if self.cache.root is not None else data
        del data
        self.cache.write_record(
            namespace,
            cve,
            {
                "saved_at": time.time(),
                "url": url,
                "etag": resp.headers.get("ETag", ""),
                "last_modified": resp.headers.get("Last-Modified", ""),
                "body": stored_body,
            },
        )
        return indexed

    def fetch_redhat_vex(self, cve_name: str) -> tuple[Optional[dict[str, Any]], str]:
        match = RE_CVE.match((cve_name or "").strip())
        if not match:
            return None, ""
        cve = cve_name.strip().upper()
        url = RH_VEX_FEED_URL_TEMPLATE.format(year=match.group(1), cve_lower=cve.lower())
        if self.offline and self.cache.read_record("rh_vex_feed_raw", cve) is None:
            existing = self.cache.read_record("rh_vex_feed", cve)
            if existing is not None and isinstance(existing.get("body"), dict) and "__vex_index__" not in existing["body"]:
                return existing["body"], url
        data = self._fetch(SOURCE_VEX_FEED, "rh_vex_feed_raw", cve, url, revalidate=True, memo=False)
        return (data if isinstance(data, dict) else None), url

    def query_osv(self, group_id: str, artifact_id: str, version: str) -> Optional[list[dict[str, Any]]]:
        package = f"{group_id}:{artifact_id}"
        body = {"package": {"name": package, "ecosystem": "Maven"}, "version": version}
        data = self._fetch(SOURCE_OSV, "osv_query", f"{package}@{version}", OSV_QUERY_URL, revalidate=False, method="POST", body=body)
        if data is None:
            return []
        if not isinstance(data, dict):
            raise EvidenceUnavailable(SOURCE_OSV, OSV_QUERY_URL, "unexpected JSON shape")
        return [v for v in data.get("vulns") or [] if isinstance(v, dict)]

    def _hydrate_osv_vulns(self, stub_vulns: list[Any]) -> list[dict[str, Any]]:
        hydrated: list[dict[str, Any]] = []
        for item in stub_vulns:
            if not isinstance(item, dict):
                continue
            if "aliases" in item or "affected" in item:
                hydrated.append(item)
                continue
            vuln_id = str(item.get("id") or "").strip()
            if not vuln_id:
                continue
            full = self.fetch_osv_vuln(vuln_id)
            hydrated.append(full if isinstance(full, dict) else item)
        return hydrated

    def query_osv_batch(self, group_id: str, artifact_id: str, versions: list[str]) -> dict[str, list[dict[str, Any]]]:
        package = f"{group_id}:{artifact_id}"
        unique_versions: list[str] = []
        for v in versions:
            if v and v not in unique_versions:
                unique_versions.append(v)
        results: dict[str, list[dict[str, Any]]] = {}
        missing: list[str] = []
        for version in unique_versions:
            cache_key = f"{package}@{version}"
            memo_key = f"osv_query:{cache_key}"
            with self._state_lock:
                if memo_key in self._run_memo:
                    cached_body = self._run_memo[memo_key][1]
                    results[version] = [v for v in (cached_body or {}).get("vulns") or [] if isinstance(v, dict)]
                    continue
            record = self.cache.read_record("osv_query", cache_key)
            if record is not None and (self.offline or self.cache.is_fresh(record)):
                body = record.get("body") or {}
                self._remember(memo_key, body)
                results[version] = [v for v in (body if isinstance(body, dict) else {}).get("vulns") or [] if isinstance(v, dict)]
            elif self.offline:
                raise EvidenceUnavailable(SOURCE_OSV, OSV_QUERY_URL, "offline mode and no cached copy")
            else:
                missing.append(version)
        if not missing:
            return results
        if len(missing) == 1 or self._injected_session is not None:
            for version in missing:
                results[version] = self.query_osv(group_id, artifact_id, version) or []
            return results
        batch_body = {
            "queries": [{"package": {"name": package, "ecosystem": "Maven"}, "version": v} for v in missing]
        }
        status, payload, _ = self._download(SOURCE_OSV, "POST", OSV_QUERY_BATCH_URL, {}, batch_body, paginate_osv=False)
        if status != 200 or not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            for version in missing:
                results[version] = self.query_osv(group_id, artifact_id, version) or []
            return results
        batch_results = payload["results"]
        if len(batch_results) != len(missing):
            raise EvidenceUnavailable(SOURCE_OSV, OSV_QUERY_BATCH_URL, "mismatched batch response length")
        for version, slot in zip(missing, batch_results):
            if not isinstance(slot, dict) or slot.get("next_page_token"):
                results[version] = self.query_osv(group_id, artifact_id, version) or []
                continue
            hydrated = self._hydrate_osv_vulns(list(slot.get("vulns") or []))
            body_obj = {"vulns": hydrated}
            cache_key = f"{package}@{version}"
            self.cache.write_record("osv_query", cache_key, {"saved_at": time.time(), "url": OSV_QUERY_BATCH_URL, "body": body_obj})
            self._remember(f"osv_query:{cache_key}", body_obj)
            results[version] = hydrated
        return results

    def fetch_osv_vuln(self, vuln_id: str) -> Optional[dict[str, Any]]:
        if not RE_OSV_ID.fullmatch(vuln_id or ""):
            return None
        url = OSV_VULN_URL_TEMPLATE.format(vuln_id=vuln_id)
        data = self._fetch(SOURCE_OSV, "osv_vuln", vuln_id, url, revalidate=False)
        return data if isinstance(data, dict) else None

    def evaluate(
        self,
        cve_name: str,
        veracode_version: str,
        parsed: ParsedArtifact,
        app_cpe_prefixes: tuple[str, ...] = (),
    ) -> EvidenceDecision:
        cve = (cve_name or "").strip().upper()
        app_streams = self._app_streams(app_cpe_prefixes)
        override = self._match_override(cve, parsed, app_streams)
        if override is not None:
            return override
        match = RE_CVE.match(cve)
        if not match:
            return self._not_matched(parsed, f"{cve_name!r} is not a CVE id")
        if not parsed.is_redhat_build:
            return self._not_matched(
                parsed,
                f"{parsed.raw_filename} is not a Red Hat build; Red Hat VEX and OSV filename evidence only apply to "
                f"Red Hat builds (Veracode's version {veracode_version or 'unknown'} stands)",
            )
        ctx = _Context(
            cve=cve,
            year=match.group(1),
            parsed=parsed,
            veracode_version=(veracode_version or "").strip(),
            app_streams=app_streams,
            jar_rh=split_redhat_version(parsed.real_version),
        )
        try:
            return self._evaluate_redhat(ctx)
        except EvidenceUnavailable as exc:
            return self._unavailable(ctx, exc)

    def _app_streams(self, app_cpe_prefixes: tuple[str, ...]) -> tuple[ProductStream, ...]:
        raw = self.rules.cpe_prefixes or app_cpe_prefixes or ()
        streams = [parse_product_cpe(c) for c in raw]
        return tuple(s for s in streams if s is not None)

    def _evaluate_redhat(self, ctx: _Context) -> EvidenceDecision:
        self._load_feed(ctx)
        self._resolve_identity(ctx)
        self._resolve_group_from_vex(ctx)
        listed = self._step_exact_build_affected(ctx)
        if listed is not None:
            return listed
        fixed = self._step_fixed(ctx)
        listed_legacy = self._step_exact_build_affected(ctx)
        if listed_legacy is not None:
            return listed_legacy
        if fixed is not None and fixed.matched:
            return fixed
        osv = self._step_osv_miscataloged(ctx)
        if osv is not None and osv.matched:
            return osv
        for decision in (fixed, self._step_product_not_affected(ctx), osv, self._step_conflict(ctx)):
            if decision is not None:
                return decision
        return self._step_not_matched(ctx)

    def _load_feed(self, ctx: _Context) -> None:
        ctx.feed, ctx.feed_url = self._vex_document(
            SOURCE_VEX_FEED, "rh_vex_feed", RH_VEX_FEED_URL_TEMPLATE, ctx, FEED_STATUSES
        )

    def _load_legacy(self, ctx: _Context) -> None:
        ctx.legacy_loaded = True
        if not self.use_legacy_vex:
            return
        ctx.legacy_all, ctx.legacy_url = self._vex_document(
            SOURCE_VEX_LEGACY, "rh_vex_legacy", RH_VEX_LEGACY_URL_TEMPLATE, ctx, FEED_STATUSES
        )
        ctx.legacy = self._fixed_view(ctx.legacy_all)

    def _fixed_view(self, doc: Optional[VexDocument]) -> Optional[VexDocument]:
        if doc is None:
            return None
        key = f"{doc.url}#{STATUS_FIXED}"
        with self._state_lock:
            view = self._doc_index.get(key)
            if view is None:
                view = VexDocument(doc.source, doc.url, [e for e in doc.entries if e.status == STATUS_FIXED])
                self._doc_index[key] = view
            return view

    def _resolve_identity(self, ctx: _Context) -> None:
        parsed = ctx.parsed
        prefix = (parsed.name_prefix or "").lower()
        if "." not in prefix:
            return
        art = parsed.artifact_id.lower()
        if parsed.group_id_verified and parsed.group_id and art == prefix:
            return
        entries = ctx.vex_entries(FEED_STATUSES)
        group = (parsed.group_id or "").lower() if parsed.group_id_verified else ""
        if any(e.artifact.lower() == art and (not group or e.group.lower() == group) for e in entries):
            return
        fastjar = {(e.group, e.artifact) for e in entries if e.group and f"{e.group}.{e.artifact}".lower() == prefix}
        plain = {e.artifact for e in entries if e.artifact.lower() == prefix}
        if len(fastjar) == 1 and not plain:
            new_group, new_artifact = next(iter(fastjar))
            ctx.parsed = replace(parsed, group_id=new_group, artifact_id=new_artifact, group_id_verified=True)
        elif len(plain) == 1 and not fastjar:
            ctx.parsed = replace(parsed, group_id=None, artifact_id=next(iter(plain)), group_id_verified=False)

    def _resolve_group_from_vex(self, ctx: _Context) -> None:
        parsed = ctx.parsed
        if parsed.group_id_verified and parsed.group_id:
            ctx.group, ctx.group_source, ctx.group_ambiguous = parsed.group_id, "component path / rules override", False
            return
        art = parsed.artifact_id.lower()
        groups = sorted({e.group for e in ctx.vex_entries(FEED_STATUSES) if e.artifact.lower() == art and e.group})
        if len(groups) == 1:
            ctx.group, ctx.group_source, ctx.group_ambiguous = groups[0], "Red Hat VEX purl", False
        elif groups:
            guess = (parsed.group_id or "").lower()
            exact = sorted({
                e.group
                for e in ctx.vex_entries((STATUS_FIXED,))
                if parsed.is_redhat_build and e.artifact.lower() == art and e.group
                and e.version.lower() == parsed.real_version.lower()
            })
            if len(exact) == 1:
                chosen: Optional[str] = exact[0]
                source = "Red Hat VEX fixed entry for this exact build"
            else:
                chosen = next((g for g in groups if g.lower() == guess), None)
                source = "Red Hat VEX purl (known groupId)" if chosen else ""
            ctx.group = chosen
            ctx.group_source = source
            ctx.group_ambiguous = chosen is None
        else:
            ctx.group, ctx.group_source, ctx.group_ambiguous = None, "", False

    def _step_exact_build_affected(self, ctx: _Context) -> Optional[EvidenceDecision]:
        real = ctx.parsed.real_version.lower()
        candidates = list(ctx.matching(AFFECTED_STATUSES))
        if not ctx.feed_covers_app_ga:
            candidates.extend(ctx.matching_legacy_affected())
        hits = [e for e in candidates if e.version.lower() == real]
        if not hits:
            return None
        entry = _pick(ctx, hits)
        return EvidenceDecision(
            matched=False,
            classification=CONFLICT_AFFECTED_IN_VEX,
            confidence="HIGH",
            reason_summary=(
                f"Red Hat CSAF VEX lists this exact build {entry.gav} as {entry.status} for {ctx.cve} in "
                f"{entry.product_label}; do not mitigate"
            ),
            vex_status=entry.status,
            vex_cpe=entry.product_cpe,
            vex_url=entry.url,
            resolved_maven_gav=ctx.gav,
            evidence_source=entry.source,
        )

    def _step_fixed(self, ctx: _Context) -> Optional[EvidenceDecision]:
        decision = self._decide_fixed(ctx)
        if decision is not None and decision.matched:
            return decision
        if not ctx.legacy_loaded:
            self._load_legacy(ctx)
            self._resolve_identity(ctx)
            self._resolve_group_from_vex(ctx)
            decision = self._decide_fixed(ctx)
        return decision

    def _same_line_fixed(self, ctx: _Context) -> list[tuple[VexEntry, RedHatVersion]]:
        jar = ctx.jar_rh
        if jar is None or ctx.group_ambiguous:
            return []
        out: list[tuple[VexEntry, RedHatVersion]] = []
        for entry in ctx.matching((STATUS_FIXED,)):
            rh = split_redhat_version(entry.version)
            if rh is not None and same_redhat_line(rh, jar):
                out.append((entry, rh))
        return out

    def _decide_fixed(self, ctx: _Context) -> Optional[EvidenceDecision]:
        jar = ctx.jar_rh
        line = self._same_line_fixed(ctx)
        if jar is None or not line:
            return None
        exact = [e for e, rh in line if rh.build == jar.build]
        if exact:
            return self._fixed_exact(ctx, _pick(ctx, exact))
        lower = [(e, rh) for e, rh in line if rh.build < jar.build]
        if lower:
            return self._fixed_later_build(ctx, lower)
        higher = sorted(line, key=lambda pair: (0 if ctx.in_app_stream(pair[0]) else 1, pair[1].build))
        return self._fixed_older_build(ctx, higher[0][0], [e for e, _ in line])

    def _fixed_exact(self, ctx: _Context, entry: VexEntry) -> EvidenceDecision:
        return EvidenceDecision(
            matched=True,
            classification=RH_BACKPORT_FIXED,
            confidence="HIGH",
            reason_summary=(
                f"Red Hat CSAF VEX lists {entry.gav} as fixed for {ctx.cve} in {entry.product_label}; "
                f"{ctx.parsed.raw_filename} is that exact Red Hat build"
            ),
            vex_status=STATUS_FIXED,
            vex_cpe=entry.product_cpe,
            vex_url=entry.url,
            rhsa_url=entry.rhsa_url,
            rh_fixed_version=entry.version,
            resolved_maven_gav=ctx.gav,
            evidence_source=entry.source,
        )

    def _fixed_later_build(self, ctx: _Context, lower: list[tuple[VexEntry, RedHatVersion]]) -> EvidenceDecision:
        affected = ctx.matching(AFFECTED_STATUSES)
        best = _pick(ctx, [e for e, _ in lower])
        app_fixed = [e for e, _ in lower if ctx.in_app_stream(e)]
        app_affected = [e for e in affected if ctx.overlaps_app_stream(e)]
        why = ""
        chosen = best
        if not ctx.feed_lists_ga:
            why = ""
        elif not affected:
            why = f"no Red Hat product lists {ctx.gav} as known_affected or under_investigation"
        elif app_fixed and not app_affected:
            chosen = _pick(ctx, app_fixed)
            why = f"the fix is in the application's own product stream {chosen.product_cpe}, which is not listed as affected"
        if why:
            return EvidenceDecision(
                matched=True,
                classification=RH_BACKPORT_FIXED,
                confidence="MEDIUM",
                reason_summary=(
                    f"{ctx.parsed.raw_filename} is a later Red Hat build ({ctx.parsed.real_version}) on the same line as "
                    f"the fixed build {chosen.version} listed for {ctx.cve} in {chosen.product_label}; {why}"
                ),
                vex_status=STATUS_FIXED,
                vex_cpe=chosen.product_cpe,
                vex_url=chosen.url,
                rhsa_url=chosen.rhsa_url,
                rh_fixed_version=chosen.version,
                resolved_maven_gav=ctx.gav,
                evidence_source=chosen.source,
            )
        if ctx.feed is None:
            blocker = f"the Red Hat VEX feed has no document for {ctx.cve} to confirm no product is still affected"
        elif not ctx.feed_lists_ga:
            blocker = (
                f"the Red Hat VEX feed no longer lists {ctx.gav} for {ctx.cve} "
                f"(the fixed build comes from the legacy /vex/ data only)"
            )
        else:
            blocker = f"{_products(affected)} list {ctx.gav} as known_affected/under_investigation"
        return EvidenceDecision(
            matched=False,
            classification=RH_FIXED_OTHER_BUILD,
            confidence="LOW",
            reason_summary=(
                f"Red Hat fixed {ctx.cve} in build {best.version} for {best.product_label}; "
                f"{ctx.parsed.raw_filename} is a later build of that line but not itself listed as fixed, and {blocker}; manual review"
            ),
            vex_status=STATUS_FIXED,
            vex_cpe=best.product_cpe,
            vex_url=best.url,
            rhsa_url=best.rhsa_url,
            rh_fixed_version=best.version,
            resolved_maven_gav=ctx.gav,
            evidence_source=best.source,
        )

    def _fixed_older_build(self, ctx: _Context, target: VexEntry, line: list[VexEntry]) -> EvidenceDecision:
        return EvidenceDecision(
            matched=False,
            classification=RH_OLDER_BUILD,
            confidence="HIGH",
            reason_summary=(
                f"{ctx.parsed.raw_filename} is an older Red Hat build than every build Red Hat lists as fixed for {ctx.cve} "
                f"on this line ({', '.join(sorted({e.version for e in line}))}); upgrade to {target.version} "
                f"(fixed in {target.product_label})"
            ),
            vex_status=STATUS_FIXED,
            vex_cpe=target.product_cpe,
            vex_url=target.url,
            rhsa_url=target.rhsa_url,
            rh_fixed_version=target.version,
            resolved_maven_gav=ctx.gav,
            evidence_source=target.source,
        )

    def _step_product_not_affected(self, ctx: _Context) -> Optional[EvidenceDecision]:
        if ctx.feed is None or ctx.group_ambiguous:
            return None
        hits = [
            e
            for e in ctx.matching((STATUS_KNOWN_NOT_AFFECTED,))
            if e.source == SOURCE_VEX_FEED and e.flag == FLAG_CODE_NOT_PRESENT and ctx.in_app_stream(e)
        ]
        if not hits:
            return None
        entry = _pick(ctx, hits)
        return EvidenceDecision(
            matched=False,
            classification=RH_PRODUCT_NOT_AFFECTED,
            confidence="LOW",
            reason_summary=(
                f"Red Hat states {entry.product_name or entry.product_cpe} ({entry.product_cpe}) is not affected by {ctx.cve} "
                f"for {ctx.gav} ({entry.flag}, {entry.url}); this is a statement about that product's own use of the "
                f"component, not about this JAR; review before mitigating"
            ),
            vex_status=STATUS_KNOWN_NOT_AFFECTED,
            vex_justification=entry.flag,
            vex_cpe=entry.product_cpe,
            vex_url=entry.url,
            resolved_maven_gav=ctx.gav,
            evidence_source=entry.source,
        )

    def _step_osv_miscataloged(self, ctx: _Context) -> Optional[EvidenceDecision]:
        parsed = ctx.parsed
        if not ctx.veracode_version or not is_version_miscataloged(ctx.veracode_version, parsed):
            return None
        if self._redhat_needed_newer_build(ctx):
            return None
        groups = self._osv_candidate_groups(ctx)
        evidence: list[tuple[str, dict[str, Any]]] = []
        for group in groups:
            outcome = self._osv_outcome(ctx, group)
            if outcome is None:
                continue
            if outcome[0] == "real_affected":
                return None
            evidence.append((group, outcome[1]))
        if not evidence:
            return None
        group, vuln = evidence[0]
        return self._osv_decision(ctx, group, vuln, groups)

    def _redhat_needed_newer_build(self, ctx: _Context) -> bool:
        jar = ctx.jar_rh
        if jar is None:
            return True
        same_upstream: list[RedHatVersion] = []
        for entry in ctx.matching((STATUS_FIXED,)):
            rh = split_redhat_version(entry.version)
            if rh is not None and compare_versions(rh.upstream, jar.upstream) == 0:
                same_upstream.append(rh)
        if not same_upstream:
            return False
        same_family = [rh for rh in same_upstream if rh.family == jar.family]
        if not same_family:
            return True
        return all(jar.build < rh.build for rh in same_family)

    def _osv_candidate_groups(self, ctx: _Context) -> list[str]:
        parsed = ctx.parsed
        if parsed.group_id_verified and parsed.group_id:
            return [parsed.group_id]
        art = parsed.artifact_id.lower()
        vex_groups = self._major_compatible_groups(
            ctx, sorted({e.group for e in ctx.vex_entries(FEED_STATUSES) if e.artifact.lower() == art and e.group})
        )
        if vex_groups:
            return vex_groups
        legacy = ctx.legacy_all.entries if ctx.legacy_all else []
        legacy_groups = self._major_compatible_groups(
            ctx, sorted({e.group for e in legacy if e.artifact.lower() == art and e.group})
        )
        if legacy_groups:
            return legacy_groups
        return self._osv_groups_from_advisories(ctx.cve, art) or self._mapped_groups(art)

    @staticmethod
    def _major_compatible_groups(ctx: _Context, groups: list[str]) -> list[str]:
        jar = ctx.jar_rh
        match = re.match(r"(\d+)", jar.upstream) if jar is not None else None
        if match is None or int(match.group(1)) >= 3:
            return groups
        return [g for g in groups if not g.lower().startswith("tools.jackson.")]

    def _mapped_groups(self, artifact_lower: str) -> list[str]:
        for key, value in self.rules.maven_group_overrides.items():
            if key.lower() == artifact_lower and value:
                return [value]
        group = default_group_map().get(artifact_lower)
        return [group] if group else []

    def _osv_groups_from_advisories(self, cve: str, artifact_lower: str) -> list[str]:
        record = self.fetch_osv_vuln(cve)
        if record is None:
            return []
        ids = [str(i) for i in list(record.get("aliases") or []) + list(record.get("related") or [])]
        groups: set[str] = set()
        for vuln_id in sorted({i for i in ids if i.upper().startswith("GHSA-")}):
            advisory = self.fetch_osv_vuln(vuln_id)
            for affected in (advisory or {}).get("affected") or []:
                pkg = affected.get("package") or {}
                name = str(pkg.get("name") or "")
                if str(pkg.get("ecosystem") or "").lower() != "maven" or ":" not in name:
                    continue
                group, artifact = name.split(":", 1)
                if artifact.lower() == artifact_lower and group:
                    groups.add(group)
        return sorted(groups)

    def _osv_outcome(self, ctx: _Context, group: str) -> Optional[tuple[str, dict[str, Any]]]:
        parsed = ctx.parsed
        vc_candidates = veracode_version_candidates(ctx.veracode_version)
        if self.offline or self._injected_session is not None:
            real = self.query_osv(group, parsed.artifact_id, parsed.upstream_version) or []
            real_hit = next((v for v in real if _osv_matches_cve(v, ctx.cve)), None)
            if real_hit is not None:
                return "real_affected", real_hit
            for candidate in vc_candidates:
                vulns = self.query_osv(group, parsed.artifact_id, candidate) or []
                hit = next((v for v in vulns if _osv_matches_cve(v, ctx.cve)), None)
                if hit is not None:
                    return "veracode_affected", hit
            return None
        queried = self.query_osv_batch(group, parsed.artifact_id, [parsed.upstream_version] + vc_candidates)
        real = queried.get(parsed.upstream_version, [])
        real_hit = next((v for v in real if _osv_matches_cve(v, ctx.cve)), None)
        if real_hit is not None:
            return "real_affected", real_hit
        for candidate in vc_candidates:
            vulns = queried.get(candidate, [])
            hit = next((v for v in vulns if _osv_matches_cve(v, ctx.cve)), None)
            if hit is not None:
                return "veracode_affected", hit
        return None

    def _osv_decision(self, ctx: _Context, group: str, vuln: dict[str, Any], groups: list[str]) -> EvidenceDecision:
        parsed = ctx.parsed
        package = f"{group}:{parsed.artifact_id}"
        vuln_id = str(vuln.get("id") or ctx.cve)
        fixed = _osv_fixed_version(vuln, package, parsed.upstream_version)
        blockers: list[VexEntry] = []
        for candidate in [group] + [g for g in groups if g != group]:
            candidate_entries = ctx.matching(AFFECTED_STATUSES, group=candidate)
            if not ctx.feed_covers_app_ga:
                candidate_entries = candidate_entries + ctx.matching_legacy_affected(group=candidate)
            for entry in candidate_entries:
                if ctx.overlaps_app_stream(entry) and entry not in blockers:
                    blockers.append(entry)
        if blockers:
            entry = _pick(ctx, blockers)
            listed = f"{entry.group}:{parsed.artifact_id}" if entry.group else package
            return EvidenceDecision(
                matched=False,
                classification=CONFLICT_AFFECTED_IN_VEX,
                confidence="LOW",
                reason_summary=(
                    f"OSV {vuln_id} says {package} {ctx.veracode_version} is affected and the JAR's upstream "
                    f"{parsed.upstream_version} is not, but Red Hat lists {entry.product_label} as {entry.status} for "
                    f"{listed}; manual review required"
                ),
                vex_status=entry.status,
                vex_cpe=entry.product_cpe,
                vex_url=entry.url,
                osv_vuln_id=vuln_id,
                osv_fixed_version=fixed,
                osv_veracode_affected=True,
                osv_real_affected=False,
                resolved_maven_gav=package,
                evidence_source=SOURCE_OSV,
            )
        active_vex_url = ctx.feed_url if ctx.feed is not None else (ctx.legacy_url if ctx.legacy is not None else "")
        return EvidenceDecision(
            matched=True,
            classification=RH_MISCATALOGED_VERSION_FIXED,
            confidence="HIGH" if fixed else "MEDIUM",
            reason_summary=(
                f"Veracode cataloged {parsed.raw_filename} as {package} {ctx.veracode_version}, which OSV {vuln_id} lists as "
                f"affected by {ctx.cve}; the Red Hat build's upstream version {parsed.upstream_version} is not affected in OSV"
                + (f" (fixed in {fixed})" if fixed else "")
            ),
            vex_status="not_listed" if (ctx.feed is None and ctx.legacy is None) else "no_matching_entry",
            vex_url=active_vex_url,
            osv_vuln_id=vuln_id,
            osv_fixed_version=fixed,
            osv_veracode_affected=True,
            osv_real_affected=False,
            resolved_maven_gav=package,
            evidence_source=SOURCE_OSV,
        )

    def _step_conflict(self, ctx: _Context) -> Optional[EvidenceDecision]:
        if not ctx.feed_covers_app_ga:
            return self._legacy_conflict(ctx)
        hits = [e for e in ctx.matching(AFFECTED_STATUSES) if ctx.overlaps_app_stream(e)]
        if not hits:
            return None
        entry = _pick(ctx, hits)
        return EvidenceDecision(
            matched=False,
            classification=CONFLICT_AFFECTED_IN_VEX,
            confidence="HIGH",
            reason_summary=(
                f"Red Hat CSAF VEX lists {entry.product_label} as {entry.status} for {ctx.gav} ({ctx.cve}); do not mitigate"
            ),
            vex_status=entry.status,
            vex_cpe=entry.product_cpe,
            vex_url=entry.url,
            resolved_maven_gav=ctx.gav,
            evidence_source=entry.source,
        )

    def _legacy_conflict(self, ctx: _Context) -> Optional[EvidenceDecision]:
        legacy = ctx.legacy_all.entries if ctx.legacy_all else []
        hits = [e for e in legacy if e.status in AFFECTED_STATUSES and ctx.same_ga(e) and ctx.overlaps_app_stream(e)]
        if not hits:
            return None
        entry = _pick(ctx, hits)
        return EvidenceDecision(
            matched=False,
            classification=CONFLICT_AFFECTED_IN_VEX,
            confidence="MEDIUM",
            reason_summary=(
                f"Red Hat legacy CSAF VEX lists {entry.product_label} as {entry.status} for {ctx.gav} ({ctx.cve}); "
                f"the VEX feed no longer lists this product; do not mitigate"
            ),
            vex_status=entry.status,
            vex_cpe=entry.product_cpe,
            vex_url=entry.url,
            resolved_maven_gav=ctx.gav,
            evidence_source=SOURCE_VEX_LEGACY,
        )

    def _step_not_matched(self, ctx: _Context) -> EvidenceDecision:
        if ctx.group_ambiguous:
            detail = f"the Red Hat VEX lists {ctx.parsed.artifact_id} under several groupIds and the JAR's groupId is unknown"
        elif ctx.feed is None and ctx.legacy is None:
            detail = f"Red Hat publishes no CSAF VEX for {ctx.cve}"
        else:
            detail = f"no Red Hat VEX fixed entry for this build and no OSV miscataloged-version proof for {ctx.cve}"
        active_vex_url = ctx.feed_url if ctx.feed is not None else (ctx.legacy_url if ctx.legacy is not None else "")
        return EvidenceDecision(
            matched=False,
            classification=NOT_MATCHED,
            confidence="NONE",
            reason_summary=f"{ctx.parsed.raw_filename}: {detail}",
            vex_status="not_found" if ctx.feed is None and ctx.legacy is None else "no_matching_entry",
            vex_url=active_vex_url,
            resolved_maven_gav=ctx.gav,
        )

    def _not_matched(self, parsed: ParsedArtifact, detail: str) -> EvidenceDecision:
        gav = f"{parsed.group_id}:{parsed.artifact_id}" if parsed.group_id else parsed.artifact_id
        return EvidenceDecision(
            matched=False,
            classification=NOT_MATCHED,
            confidence="NONE",
            reason_summary=detail,
            vex_status="not_evaluated",
            resolved_maven_gav=gav,
        )

    def _unavailable(self, ctx: _Context, exc: EvidenceUnavailable) -> EvidenceDecision:
        return EvidenceDecision(
            matched=False,
            classification=EVIDENCE_UNAVAILABLE,
            confidence="NONE",
            reason_summary=(
                f"{exc.source} could not be read ({exc.detail}) at {exc.url}; no decision was made for "
                f"{ctx.parsed.raw_filename} / {ctx.cve}"
            ),
            vex_status="unavailable",
            vex_url=exc.url if exc.source != SOURCE_OSV else ctx.feed_url,
            resolved_maven_gav=ctx.gav,
            evidence_source=exc.source,
        )

    def _match_override(
        self, cve: str, parsed: ParsedArtifact, app_streams: tuple[ProductStream, ...]
    ) -> Optional[EvidenceDecision]:
        for rule in self.rules.cve_overrides:
            if str(rule.get("cve", "")).strip().upper() != cve:
                continue
            rule_group = str(rule.get("group_id") or "").strip().lower()
            if rule_group and (parsed.group_id or "").lower() != rule_group:
                continue
            art_regex = rule.get("artifact_regex")
            if art_regex and not re.search(art_regex, parsed.artifact_id, re.IGNORECASE):
                continue
            fn_regex = rule.get("filename_regex")
            if fn_regex and not re.search(fn_regex, parsed.raw_filename, re.IGNORECASE):
                continue
            min_ver = rule.get("min_real_version")
            if min_ver and compare_versions(parsed.real_version, str(min_ver)) < 0:
                continue
            rule_cpe = str(rule.get("cpe") or "").strip().lower()
            if rule_cpe:
                rule_stream = parse_product_cpe(rule_cpe)
                if rule_stream is None or not stream_matches_rule_cpe(rule_stream, app_streams):
                    continue
            return EvidenceDecision(
                matched=True,
                classification=str(rule.get("classification") or RULE_OVERRIDE),
                confidence="HIGH",
                reason_summary=str(rule.get("notes") or f"Matched curated Red Hat override rule {rule.get('id', 'custom')}"),
                vex_status=str(rule.get("vex_status") or "override"),
                vex_justification=str(rule.get("justification") or ""),
                vex_cpe=rule_cpe,
                vex_url=str(rule.get("vex_url") or ""),
                rhsa_url=str(rule.get("rhsa_url") or ""),
                resolved_maven_gav=f"{parsed.group_id}:{parsed.artifact_id}" if parsed.group_id else parsed.artifact_id,
                override_id=str(rule.get("id") or "custom"),
                evidence_source="rules",
            )
        return None
