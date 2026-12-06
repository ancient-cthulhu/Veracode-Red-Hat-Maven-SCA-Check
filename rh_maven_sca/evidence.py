from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from urllib.parse import unquote

import requests

from .parser import (
    ParsedArtifact,
    compare_versions,
    is_version_miscataloged,
    strip_redhat_suffix,
    veracode_version_candidates,
)

REDHAT_ANY_CPE_PREFIX = "cpe:/a:redhat:"
RH_VEX_URL_TEMPLATE = "https://security.access.redhat.com/data/csaf/v2/vex/{year}/{cve_lower}.json"
RH_HYDRA_CVE_URL_TEMPLATE = "https://access.redhat.com/hydra/rest/securitydata/cve/{cve_upper}.json"
GITHUB_ADVISORIES_URL = "https://api.github.com/advisories"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULN_URL_TEMPLATE = "https://api.osv.dev/v1/vulns/{vuln_id}"

RE_CVE = re.compile(r"^CVE-(\d{4})-\d+$", re.IGNORECASE)
RE_PURL_MAVEN = re.compile(
    r"^pkg:maven/(?P<group>[^/@]+)/(?P<artifact>[^/@?]+)(?:@(?P<version>[^?]+))?",
    re.IGNORECASE,
)


@dataclass
class RuleBook:
    cpe_prefixes: tuple[str, ...] = ()
    maven_group_overrides: dict[str, str] = field(default_factory=dict)
    cve_overrides: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: Optional[str]) -> "RuleBook":
        if not path:
            return cls()
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        cpes = tuple(raw.get("cpe_prefixes") or ())
        groups = {str(k): str(v) for k, v in (raw.get("maven_group_overrides") or {}).items()}
        overrides = [o for o in (raw.get("cve_overrides") or []) if o.get("enabled", True)]
        return cls(cpe_prefixes=cpes, maven_group_overrides=groups, cve_overrides=overrides)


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


class DiskJsonCache:
    def __init__(self, root: Optional[Path], ttl_seconds: int = 86400) -> None:
        self.root = root
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._key_locks: dict[str, threading.Lock] = {}
        self._mem: dict[str, Any] = {}
        if self.root is not None:
            self.root.mkdir(parents=True, exist_ok=True)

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
        safe_key = re.sub(r"[^A-Za-z0-9._-]+", "_", key)
        ns_dir = self.root / namespace
        ns_dir.mkdir(parents=True, exist_ok=True)
        return ns_dir / f"{safe_key}.json"

    def get(self, namespace: str, key: str) -> tuple[bool, Any]:
        mem_key = f"{namespace}:{key}"
        with self._lock:
            if mem_key in self._mem:
                return True, self._mem[mem_key]
        path = self._file_for(namespace, key)
        if path and path.is_file():
            age = time.time() - path.stat().st_mtime
            if self.ttl_seconds <= 0 or age <= self.ttl_seconds:
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    with self._lock:
                        self._mem[mem_key] = data
                    return True, data
                except (OSError, json.JSONDecodeError):
                    return False, None
        return False, None

    def set(self, namespace: str, key: str, value: Any) -> None:
        mem_key = f"{namespace}:{key}"
        with self._lock:
            self._mem[mem_key] = value
        path = self._file_for(namespace, key)
        if path is not None:
            tmp_path: Optional[Path] = None
            try:
                fd, tmp_name = tempfile.mkstemp(
                    prefix=path.name + ".",
                    suffix=".tmp",
                    dir=str(path.parent),
                )
                tmp_path = Path(tmp_name)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(value, handle)
                os.replace(tmp_path, path)
            except OSError:
                if tmp_path is not None and tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass


@dataclass
class VexProductEntry:
    product_id: str
    parent_cpe: str
    parent_name: str
    component_name: str
    maven_group: str
    maven_artifact: str
    maven_version: str


def _parse_maven_purl(purl: str) -> tuple[str, str, str]:
    match = RE_PURL_MAVEN.match(unquote(purl or ""))
    if not match:
        return "", "", ""
    return (
        match.group("group") or "",
        match.group("artifact") or "",
        match.group("version") or "",
    )


def _index_vex_product_tree(vex_doc: dict[str, Any]) -> dict[str, VexProductEntry]:
    pt = vex_doc.get("product_tree") or {}
    nodes: dict[str, dict[str, str]] = {}

    def walk(branches: list[dict[str, Any]]) -> None:
        for branch in branches:
            prod = branch.get("product")
            if isinstance(prod, dict) and prod.get("product_id"):
                helper = prod.get("product_identification_helper") or {}
                nodes[prod["product_id"]] = {
                    "name": prod.get("name", ""),
                    "cpe": helper.get("cpe", ""),
                    "purl": helper.get("purl", ""),
                }
            sub = branch.get("branches")
            if isinstance(sub, list):
                walk(sub)

    walk(pt.get("branches") or [])

    entries: dict[str, VexProductEntry] = {}
    for pid, meta in nodes.items():
        grp, art, ver = _parse_maven_purl(meta["purl"])
        entries[pid] = VexProductEntry(
            product_id=pid,
            parent_cpe=meta["cpe"],
            parent_name=meta["name"],
            component_name=meta["name"],
            maven_group=grp,
            maven_artifact=art,
            maven_version=ver,
        )

    for rel in pt.get("relationships") or []:
        full_pid = (rel.get("full_product_name") or {}).get("product_id")
        if not full_pid:
            continue
        comp_meta = nodes.get(rel.get("product_reference", ""), {})
        parent_meta = nodes.get(rel.get("relates_to_product_reference", ""), {})
        grp, art, ver = _parse_maven_purl(comp_meta.get("purl", ""))
        entries[full_pid] = VexProductEntry(
            product_id=full_pid,
            parent_cpe=parent_meta.get("cpe", ""),
            parent_name=parent_meta.get("name", ""),
            component_name=comp_meta.get("name", rel.get("product_reference", "")),
            maven_group=grp,
            maven_artifact=art,
            maven_version=ver,
        )
    return entries


def _cpe_matches(cpe: str, prefixes: tuple[str, ...]) -> bool:
    if not cpe or not prefixes:
        return False
    cpe_lower = cpe.lower()
    return any(cpe_lower.startswith(p.lower()) for p in prefixes)


def _entry_matches_artifact(entry: VexProductEntry, parsed: ParsedArtifact) -> bool:
    art_lower = parsed.artifact_id.lower()
    if entry.maven_artifact:
        if entry.maven_artifact.lower() != art_lower:
            return False
        if parsed.group_id_verified and parsed.group_id and entry.maven_group:
            return parsed.group_id.lower() == entry.maven_group.lower()
        return True
    comp_lower = entry.component_name.lower()
    return (
        comp_lower == art_lower
        or comp_lower == parsed.raw_filename.lower()
        or comp_lower.endswith(f".{parsed.raw_filename.lower()}")
    )


def _extract_rhsa_for_product(remediations: list[dict[str, Any]], product_id: str) -> str:
    for rem in remediations:
        if rem.get("category") != "vendor_fix":
            continue
        if product_id in (rem.get("product_ids") or []):
            return str(rem.get("url") or "")
    return ""


def _extract_flag_for_product(flags: list[dict[str, Any]], product_id: str) -> str:
    for flag in flags:
        if product_id in (flag.get("product_ids") or []):
            return str(flag.get("label") or "")
    return ""


def _is_safe_redhat_fixed_match(parsed: ParsedArtifact, fixed_version: str) -> bool:
    if compare_versions(parsed.real_version, fixed_version) == 0:
        return True
    if not parsed.is_redhat_build:
        return False
    fixed_upstream = strip_redhat_suffix(fixed_version)
    if compare_versions(parsed.upstream_version, fixed_upstream) != 0:
        return False
    return compare_versions(parsed.real_version, fixed_version) >= 0


class EvidenceResolver:
    def __init__(
        self,
        rules: RuleBook,
        cache: DiskJsonCache,
        offline: bool = False,
        ca_cert: Optional[str] = None,
        timeout: int = 25,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.rules = rules
        self.cache = cache
        self.offline = offline
        self.verify: bool | str = ca_cert if ca_cert else True
        self.timeout = timeout
        self._injected_session = session
        self._thread_local = threading.local()
        self._vex_index_lock = threading.Lock()
        self._vex_index_cache: dict[str, dict[str, VexProductEntry]] = {}
        self._github_token = os.environ.get("GITHUB_TOKEN", "").strip()

    def _get_session(self) -> requests.Session:
        if self._injected_session is not None:
            return self._injected_session
        sess = getattr(self._thread_local, "session", None)
        if sess is None:
            sess = requests.Session()
            sess.headers.setdefault("User-Agent", "Veracode-RedHat-Maven-SCA/1.0")
            self._thread_local.session = sess
        return sess

    def _get_indexed_vex_entries(self, cve_upper: str, vex_doc: dict[str, Any]) -> dict[str, VexProductEntry]:
        with self._vex_index_lock:
            cached = self._vex_index_cache.get(cve_upper)
            if cached is not None:
                return cached
        indexed = _index_vex_product_tree(vex_doc)
        with self._vex_index_lock:
            self._vex_index_cache[cve_upper] = indexed
        return indexed

    def _get_json_cached(
        self,
        namespace: str,
        cache_key: str,
        url: str,
        params: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> Optional[Any]:
        hit, cached = self.cache.get(namespace, cache_key)
        if hit:
            return None if cached == {"__not_found__": True} else cached
        if self.offline:
            return None

        with self.cache.lock_for(namespace, cache_key):
            hit, cached = self.cache.get(namespace, cache_key)
            if hit:
                return None if cached == {"__not_found__": True} else cached

            session = self._get_session()
            for attempt in range(3):
                try:
                    resp = session.get(
                        url,
                        params=params,
                        headers=headers,
                        timeout=self.timeout,
                        verify=self.verify,
                    )
                    if resp.status_code == 404:
                        self.cache.set(namespace, cache_key, {"__not_found__": True})
                        return None
                    if resp.status_code == 200:
                        data = resp.json()
                        self.cache.set(namespace, cache_key, data)
                        return data
                    if resp.status_code in (429, 500, 502, 503, 504) and attempt < 2:
                        time.sleep(1.5 * (attempt + 1))
                        continue
                    return None
                except requests.RequestException:
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
                        continue
                    return None
        return None

    def fetch_redhat_vex(self, cve_name: str) -> tuple[Optional[dict[str, Any]], str]:
        match = RE_CVE.match((cve_name or "").strip())
        if not match:
            return None, ""
        year = match.group(1)
        cve_upper = cve_name.strip().upper()
        url = RH_VEX_URL_TEMPLATE.format(year=year, cve_lower=cve_upper.lower())
        data = self._get_json_cached("rh_vex", cve_upper, url)
        return (data if isinstance(data, dict) else None), url

    def fetch_redhat_hydra_cve(self, cve_name: str) -> tuple[Optional[dict[str, Any]], str]:
        if not RE_CVE.match((cve_name or "").strip()):
            return None, ""
        cve_upper = cve_name.strip().upper()
        url = RH_HYDRA_CVE_URL_TEMPLATE.format(cve_upper=cve_upper)
        data = self._get_json_cached("rh_hydra", cve_upper, url)
        return (data if isinstance(data, dict) else None), url

    def fetch_github_maven_advisories(self, cve_name: str) -> list[dict[str, Any]]:
        if not RE_CVE.match((cve_name or "").strip()):
            return []
        cve_upper = cve_name.strip().upper()
        headers = {"Accept": "application/vnd.github+json"}
        if self._github_token:
            headers["Authorization"] = f"Bearer {self._github_token}"
        data = self._get_json_cached(
            "gh_advisories",
            cve_upper,
            GITHUB_ADVISORIES_URL,
            params={"cve_id": cve_upper, "ecosystem": "maven"},
            headers=headers,
        )
        return data if isinstance(data, list) else []

    def query_osv(self, group_id: str, artifact_id: str, version: str) -> Optional[list[dict[str, Any]]]:
        package_name = f"{group_id}:{artifact_id}"
        cache_key = f"{package_name}@{version}"
        hit, cached = self.cache.get("osv_query", cache_key)
        if hit:
            return cached.get("vulns", [])
        if self.offline:
            return None

        with self.cache.lock_for("osv_query", cache_key):
            hit, cached = self.cache.get("osv_query", cache_key)
            if hit:
                return cached.get("vulns", [])

            payload = {
                "package": {"name": package_name, "ecosystem": "Maven"},
                "version": version,
            }
            session = self._get_session()
            for attempt in range(3):
                try:
                    resp = session.post(
                        OSV_QUERY_URL,
                        json=payload,
                        timeout=self.timeout,
                        verify=self.verify,
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        self.cache.set("osv_query", cache_key, data)
                        return data.get("vulns", [])
                    if resp.status_code in (429, 500, 502, 503, 504) and attempt < 2:
                        time.sleep(1.5 * (attempt + 1))
                        continue
                    return None
                except requests.RequestException:
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
                        continue
                    return None
        return None

    def fetch_osv_vuln(self, vuln_id: str) -> Optional[dict[str, Any]]:
        url = OSV_VULN_URL_TEMPLATE.format(vuln_id=vuln_id)
        data = self._get_json_cached("osv_vuln", vuln_id, url)
        return data if isinstance(data, dict) else None

    def _resolve_maven_candidates_from_ghsa(
        self,
        cve_upper: str,
        artifact_id: str,
    ) -> list[tuple[str, str, str]]:
        advisories = self.fetch_github_maven_advisories(cve_upper)
        matches: list[tuple[str, str, str]] = []
        art_lower = artifact_id.lower()
        for adv in advisories:
            ghsa_id = str(adv.get("ghsa_id") or "")
            for vuln in adv.get("vulnerabilities") or []:
                pkg = vuln.get("package") or {}
                if str(pkg.get("ecosystem") or "").lower() != "maven":
                    continue
                full_name = str(pkg.get("name") or "")
                if ":" not in full_name:
                    continue
                grp, art = full_name.split(":", 1)
                if art.lower() == art_lower:
                    patched = str(vuln.get("first_patched_version") or "")
                    matches.append((grp, ghsa_id, patched))
        return matches

    def _match_override(
        self,
        cve_name: str,
        parsed: ParsedArtifact,
    ) -> Optional[EvidenceDecision]:
        cve_upper = cve_name.strip().upper()
        for rule in self.rules.cve_overrides:
            if str(rule.get("cve", "")).strip().upper() != cve_upper:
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
            return EvidenceDecision(
                matched=True,
                classification=str(rule.get("classification") or "RULE_OVERRIDE"),
                confidence="HIGH",
                reason_summary=str(
                    rule.get("notes")
                    or f"Matched curated Red Hat override rule {rule.get('id', 'custom')}"
                ),
                vex_status=str(rule.get("vex_status") or "override"),
                vex_justification=str(rule.get("justification") or ""),
                vex_cpe=str(rule.get("cpe") or ""),
                vex_url=str(rule.get("vex_url") or ""),
                rhsa_url=str(rule.get("rhsa_url") or ""),
                resolved_maven_gav=(
                    f"{parsed.group_id}:{parsed.artifact_id}" if parsed.group_id else parsed.artifact_id
                ),
                override_id=str(rule.get("id") or "custom"),
            )
        return None

    def _find_osv_fixed_version(
        self,
        vuln_record: dict[str, Any],
        package_name: str,
        real_upstream_version: str,
    ) -> str:
        candidates: list[str] = []
        for affected in vuln_record.get("affected") or []:
            pkg = affected.get("package") or {}
            if pkg.get("ecosystem", "").lower() != "maven":
                continue
            if pkg.get("name", "").lower() != package_name.lower():
                continue
            for rng in affected.get("ranges") or []:
                for evt in rng.get("events") or []:
                    fixed = evt.get("fixed")
                    if fixed and compare_versions(real_upstream_version, fixed) >= 0:
                        candidates.append(fixed)
        if not candidates:
            return ""
        candidates.sort(key=lambda v: [int(x) if x.isdigit() else x for x in re.findall(r"\d+|[a-zA-Z]+", v)])
        return candidates[-1]

    def _evaluate_hydra_fallback(
        self,
        cve_upper: str,
        parsed: ParsedArtifact,
        stream_cpes: tuple[str, ...],
        gav: str,
    ) -> Optional[EvidenceDecision]:
        if not stream_cpes:
            return None
        hydra_doc, hydra_url = self.fetch_redhat_hydra_cve(cve_upper)
        if not hydra_doc:
            return None
        art_lower = parsed.artifact_id.lower()
        not_affected_matches: list[dict[str, Any]] = []
        affected_conflicts: list[dict[str, Any]] = []

        for ps in hydra_doc.get("package_state") or []:
            cpe = str(ps.get("cpe") or "")
            pkg = str(ps.get("package_name") or "").lower()
            state = str(ps.get("fix_state") or "").strip().lower()
            if not _cpe_matches(cpe, stream_cpes):
                continue
            if pkg != art_lower and not pkg.endswith(f":{art_lower}") and not pkg.endswith(f"/{art_lower}"):
                continue
            if state == "not affected":
                not_affected_matches.append(ps)
            elif state in ("affected", "fix deferred", "will not fix", "out of support scope"):
                affected_conflicts.append(ps)

        if not_affected_matches and not affected_conflicts:
            best = not_affected_matches[0]
            return EvidenceDecision(
                matched=True,
                classification="RH_HYDRA_NOT_AFFECTED",
                confidence="HIGH",
                reason_summary=(
                    f"Red Hat Security Data API declares {best.get('product_name') or best.get('cpe')} "
                    f"({best.get('cpe')}) package {best.get('package_name')} as Not affected for {cve_upper}"
                ),
                vex_status="not_affected",
                vex_justification="not_affected_securitydata",
                vex_cpe=str(best.get("cpe") or ""),
                vex_url=hydra_url,
                resolved_maven_gav=gav,
            )

        if affected_conflicts:
            best = affected_conflicts[0]
            return EvidenceDecision(
                matched=False,
                classification="CONFLICT_AFFECTED_IN_VEX",
                confidence="HIGH",
                reason_summary=(
                    f"Red Hat Security Data API lists {best.get('cpe')} package {best.get('package_name')} "
                    f"as {best.get('fix_state')} for {cve_upper}; do not mitigate"
                ),
                vex_status=str(best.get("fix_state") or "affected"),
                vex_cpe=str(best.get("cpe") or ""),
                vex_url=hydra_url,
                resolved_maven_gav=gav,
            )
        return None

    def _try_osv_for_group(
        self,
        cve_upper: str,
        grp: str,
        parsed: ParsedArtifact,
        veracode_version: str,
        ghsa_patched: str,
    ) -> Optional[tuple[str, str, str]]:
        candidate_gav = f"{grp}:{parsed.artifact_id}"
        osv_real = self.query_osv(grp, parsed.artifact_id, parsed.upstream_version)
        if osv_real is None:
            return None
        real_match = next(
            (
                v for v in osv_real
                if str(v.get("id", "")).upper() == cve_upper
                or cve_upper in [str(a).upper() for a in (v.get("aliases") or [])]
            ),
            None,
        )
        if real_match:
            return None

        for vc_candidate in veracode_version_candidates(veracode_version):
            osv_vc = self.query_osv(grp, parsed.artifact_id, vc_candidate)
            if osv_vc is None:
                continue
            vc_match = next(
                (
                    v for v in osv_vc
                    if str(v.get("id", "")).upper() == cve_upper
                    or cve_upper in [str(a).upper() for a in (v.get("aliases") or [])]
                ),
                None,
            )
            if vc_match:
                vuln_id = str(vc_match.get("id") or cve_upper)
                full_vuln = self.fetch_osv_vuln(vuln_id) or vc_match
                osv_fixed = (
                    self._find_osv_fixed_version(full_vuln, candidate_gav, parsed.upstream_version)
                    or ghsa_patched
                )
                return candidate_gav, vuln_id, osv_fixed
        return None

    def _resolve_osv_miscataloged(
        self,
        cve_upper: str,
        inferred_group: Optional[str],
        parsed: ParsedArtifact,
        veracode_version: str,
    ) -> Optional[tuple[str, str, str]]:
        tried_groups: set[str] = set()
        if inferred_group:
            tried_groups.add(inferred_group.lower())
            outcome = self._try_osv_for_group(
                cve_upper, inferred_group, parsed, veracode_version, ""
            )
            if outcome is not None:
                return outcome

        for grp, _, patched in self._resolve_maven_candidates_from_ghsa(cve_upper, parsed.artifact_id):
            if grp.lower() in tried_groups:
                continue
            tried_groups.add(grp.lower())
            outcome = self._try_osv_for_group(
                cve_upper, grp, parsed, veracode_version, patched
            )
            if outcome is not None:
                return outcome
        return None

    def evaluate(
        self,
        cve_name: str,
        veracode_version: str,
        parsed: ParsedArtifact,
        app_cpe_prefixes: tuple[str, ...] = (),
    ) -> EvidenceDecision:
        override = self._match_override(cve_name, parsed)
        if override is not None:
            return override

        cve_upper = cve_name.strip().upper()
        explicit_cpes = self.rules.cpe_prefixes
        stream_cpes = explicit_cpes if explicit_cpes else app_cpe_prefixes
        exact_artifact_cpes = explicit_cpes if explicit_cpes else (REDHAT_ANY_CPE_PREFIX,)

        vex_doc, vex_url = self.fetch_redhat_vex(cve_upper)
        inferred_group = parsed.group_id

        stream_known_affected: list[VexProductEntry] = []
        exact_known_affected: list[VexProductEntry] = []
        stream_not_affected: list[tuple[VexProductEntry, str]] = []
        exact_not_affected: list[tuple[VexProductEntry, str]] = []
        fixed_matches: list[tuple[VexProductEntry, str]] = []

        if vex_doc:
            entries = self._get_indexed_vex_entries(cve_upper, vex_doc)
            vulns = vex_doc.get("vulnerabilities") or []
            target_vuln = next(
                (v for v in vulns if str(v.get("cve", "")).upper() == cve_upper),
                vulns[0] if vulns else None,
            )
            if target_vuln:
                pstatus = target_vuln.get("product_status") or {}
                flags = target_vuln.get("flags") or []
                remediations = target_vuln.get("remediations") or []

                for pid in pstatus.get("known_affected") or []:
                    entry = entries.get(pid)
                    if not entry:
                        continue
                    if (not parsed.group_id_verified) and entry.maven_artifact.lower() == parsed.artifact_id.lower() and entry.maven_group:
                        inferred_group = entry.maven_group
                    if not _entry_matches_artifact(entry, parsed):
                        continue
                    if entry.maven_version:
                        if _cpe_matches(entry.parent_cpe, exact_artifact_cpes) and compare_versions(parsed.real_version, entry.maven_version) == 0:
                            exact_known_affected.append(entry)
                    elif stream_cpes and _cpe_matches(entry.parent_cpe, stream_cpes):
                        stream_known_affected.append(entry)

                for pid in pstatus.get("known_not_affected") or []:
                    entry = entries.get(pid)
                    if not entry:
                        continue
                    if (not parsed.group_id_verified) and entry.maven_artifact.lower() == parsed.artifact_id.lower() and entry.maven_group:
                        inferred_group = entry.maven_group
                    if not _entry_matches_artifact(entry, parsed):
                        continue
                    justification = _extract_flag_for_product(flags, pid)
                    if entry.maven_version:
                        if compare_versions(parsed.real_version, entry.maven_version) == 0:
                            if parsed.is_redhat_build and _cpe_matches(entry.parent_cpe, exact_artifact_cpes):
                                exact_not_affected.append((entry, justification))
                            elif stream_cpes and _cpe_matches(entry.parent_cpe, stream_cpes):
                                exact_not_affected.append((entry, justification))
                    elif parsed.is_redhat_build and stream_cpes and _cpe_matches(entry.parent_cpe, stream_cpes):
                        stream_not_affected.append((entry, justification))

                for pid in pstatus.get("fixed") or []:
                    entry = entries.get(pid)
                    if not entry:
                        continue
                    if (not parsed.group_id_verified) and entry.maven_artifact.lower() == parsed.artifact_id.lower() and entry.maven_group:
                        inferred_group = entry.maven_group
                    if not _entry_matches_artifact(entry, parsed) or not entry.maven_version:
                        continue
                    cpe_ok = (
                        _cpe_matches(entry.parent_cpe, exact_artifact_cpes)
                        if parsed.is_redhat_build
                        else (bool(stream_cpes) and _cpe_matches(entry.parent_cpe, stream_cpes))
                    )
                    if not cpe_ok:
                        continue
                    if _is_safe_redhat_fixed_match(parsed, entry.maven_version):
                        rhsa = _extract_rhsa_for_product(remediations, pid)
                        fixed_matches.append((entry, rhsa))

        gav = f"{inferred_group}:{parsed.artifact_id}" if inferred_group else parsed.artifact_id
        miscataloged = is_version_miscataloged(veracode_version, parsed)

        if fixed_matches and not exact_known_affected:
            fixed_matches.sort(
                key=lambda pair: (
                    1 if (stream_cpes and _cpe_matches(pair[0].parent_cpe, stream_cpes)) else 0,
                    1 if pair[1] else 0,
                    1 if compare_versions(pair[0].maven_version, parsed.real_version) == 0 else 0,
                ),
                reverse=True,
            )
            best_entry, rhsa_url = fixed_matches[0]
            classification = (
                "RH_MISCATALOGED_VERSION_FIXED" if miscataloged else "RH_BACKPORT_FIXED"
            )
            osv_vuln_id = ""
            osv_fixed = ""
            osv_vc_affected: Optional[bool] = None
            osv_real_affected: Optional[bool] = None
            resolved_gav = gav
            if miscataloged:
                osv_extra = self._resolve_osv_miscataloged(
                    cve_upper, inferred_group, parsed, veracode_version
                )
                if osv_extra is not None:
                    resolved_gav, osv_vuln_id, osv_fixed = osv_extra
                    osv_vc_affected = True
                    osv_real_affected = False
            detail = (
                f"Matched upstream version {veracode_version} for {parsed.raw_filename}; actual Red Hat build "
                f"{parsed.real_version} matches Red Hat fixed version {best_entry.maven_version}"
                + (f" and OSV {osv_vuln_id} confirms upstream {parsed.upstream_version} is not affected" if osv_vuln_id else "")
                if miscataloged
                else f"Red Hat CSAF VEX marks {parsed.real_version} as fixed (>= {best_entry.maven_version} on same upstream line) under {best_entry.parent_cpe}"
            )
            return EvidenceDecision(
                matched=True,
                classification=classification,
                confidence="HIGH",
                reason_summary=detail,
                vex_status="fixed",
                vex_cpe=best_entry.parent_cpe,
                vex_url=vex_url,
                rhsa_url=rhsa_url,
                rh_fixed_version=best_entry.maven_version,
                osv_vuln_id=osv_vuln_id,
                osv_fixed_version=osv_fixed,
                osv_veracode_affected=osv_vc_affected,
                osv_real_affected=osv_real_affected,
                resolved_maven_gav=resolved_gav,
            )

        if exact_not_affected and not exact_known_affected:
            exact_not_affected.sort(
                key=lambda pair: (
                    1 if (stream_cpes and _cpe_matches(pair[0].parent_cpe, stream_cpes)) else 0,
                    1 if pair[1] else 0,
                ),
                reverse=True,
            )
            best_entry, justification = exact_not_affected[0]
            just_label = justification or "not_affected"
            return EvidenceDecision(
                matched=True,
                classification="RH_VEX_NOT_AFFECTED",
                confidence="HIGH",
                reason_summary=(
                    f"Red Hat CSAF VEX declares {best_entry.parent_name or best_entry.parent_cpe} "
                    f"({best_entry.parent_cpe}) artifact {parsed.raw_filename} not_affected ({just_label}) for {cve_upper}"
                ),
                vex_status="known_not_affected",
                vex_justification=just_label,
                vex_cpe=best_entry.parent_cpe,
                vex_url=vex_url,
                resolved_maven_gav=gav,
            )

        if stream_not_affected and not stream_known_affected and not exact_known_affected:
            def _cpe_rank(cpe: str) -> int:
                cpe_lower = cpe.lower()
                for idx, prefix in enumerate(stream_cpes):
                    if cpe_lower.startswith(prefix.lower()):
                        return idx
                return len(stream_cpes)

            stream_not_affected.sort(
                key=lambda pair: (0 if pair[1] else 1, _cpe_rank(pair[0].parent_cpe), len(pair[0].parent_cpe))
            )
            best_entry, justification = stream_not_affected[0]
            just_label = justification or "not_affected"
            return EvidenceDecision(
                matched=True,
                classification="RH_VEX_NOT_AFFECTED",
                confidence="HIGH",
                reason_summary=(
                    f"Red Hat CSAF VEX declares {best_entry.parent_name or best_entry.parent_cpe} "
                    f"({best_entry.parent_cpe}) component {gav} not_affected ({just_label}) for {cve_upper}"
                ),
                vex_status="known_not_affected",
                vex_justification=just_label,
                vex_cpe=best_entry.parent_cpe,
                vex_url=vex_url,
                resolved_maven_gav=gav,
            )

        if not vex_doc and parsed.is_redhat_build:
            hydra_decision = self._evaluate_hydra_fallback(cve_upper, parsed, stream_cpes, gav)
            if hydra_decision is not None:
                return hydra_decision

        if miscataloged:
            osv_outcome = self._resolve_osv_miscataloged(
                cve_upper, inferred_group, parsed, veracode_version
            )

            if osv_outcome is not None:
                candidate_gav, vuln_id, osv_fixed = osv_outcome
                if exact_known_affected or stream_known_affected:
                    conflict_entry = (exact_known_affected or stream_known_affected)[0]
                    return EvidenceDecision(
                        matched=False,
                        classification="CONFLICT_AFFECTED_IN_VEX",
                        confidence="LOW",
                        reason_summary=(
                            f"OSV indicates upstream {parsed.upstream_version} is not affected, "
                            f"but Red Hat CSAF VEX lists {conflict_entry.parent_cpe} as known_affected; manual review required"
                        ),
                        vex_status="known_affected",
                        vex_cpe=conflict_entry.parent_cpe,
                        vex_url=vex_url,
                        osv_vuln_id=vuln_id,
                        osv_fixed_version=osv_fixed,
                        osv_veracode_affected=True,
                        osv_real_affected=False,
                        resolved_maven_gav=candidate_gav,
                    )
                return EvidenceDecision(
                    matched=True,
                    classification="RH_MISCATALOGED_VERSION_FIXED",
                    confidence="HIGH" if osv_fixed else "MEDIUM",
                    reason_summary=(
                        f"Matched upstream version {veracode_version} for {parsed.raw_filename} "
                        f"(affected in OSV {vuln_id}); actual JAR upstream version "
                        f"{parsed.upstream_version} is not affected in OSV"
                        + (f" (fixed in {osv_fixed})" if osv_fixed else "")
                    ),
                    vex_status="not_listed" if not vex_doc else "no_matching_entry",
                    vex_url=vex_url if vex_doc else "",
                    osv_vuln_id=vuln_id,
                    osv_fixed_version=osv_fixed,
                    osv_veracode_affected=True,
                    osv_real_affected=False,
                    resolved_maven_gav=candidate_gav,
                )

        if exact_known_affected or stream_known_affected:
            conflict_entry = (exact_known_affected or stream_known_affected)[0]
            return EvidenceDecision(
                matched=False,
                classification="CONFLICT_AFFECTED_IN_VEX",
                confidence="HIGH",
                reason_summary=(
                    f"Red Hat CSAF VEX lists {conflict_entry.parent_cpe} component {gav} "
                    f"as known_affected for {cve_upper}; do not mitigate"
                ),
                vex_status="known_affected",
                vex_cpe=conflict_entry.parent_cpe,
                vex_url=vex_url,
                resolved_maven_gav=gav,
            )

        return EvidenceDecision(
            matched=False,
            classification="NOT_MATCHED",
            confidence="NONE",
            reason_summary=(
                f"No authoritative Red Hat VEX not_affected/fixed or OSV miscataloged-version proof found for "
                f"{parsed.raw_filename} ({cve_upper})"
            ),
            vex_status="not_found" if not vex_doc else "no_matching_entry",
            vex_url=vex_url if vex_doc else "",
            resolved_maven_gav=gav,
        )
