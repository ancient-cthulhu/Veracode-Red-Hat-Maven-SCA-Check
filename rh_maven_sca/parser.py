from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Iterable, Optional
from urllib.parse import unquote

RE_REDHAT_ARTIFACT = re.compile(
    r"^(?P<prefix>.+?)-(?P<version>\d+(?:\.\d+)*(?:[.\-][A-Za-z0-9_]+)*?)"
    r"[.\-](?P<rh>(?:rhel\d+[.\-])?(?:redhat|jbossorg|fuse|eap)-\d+)"
    r"(?P<classifier>-[a-z][a-z0-9_-]*)?"
    r"\.(?:jar|war|ear|zip|pom)$",
    re.IGNORECASE,
)

RE_GENERIC_JAR = re.compile(
    r"^(?P<prefix>.+?)-(?P<version>\d+(?:\.\d+)*(?:[.\-][A-Za-z0-9_]+)*?)"
    r"\.(?:jar|war|ear|zip|pom)$",
    re.IGNORECASE,
)

RE_FASTJAR_GROUP_PREFIX = re.compile(
    r"^(?P<group>(?:io|org|com|net|jakarta|javax|dev|ch|software|co|at|ca|de|edu|gov|uk|fr|es|se|nl)"
    r"(?:\.[a-z0-9_-]+)+)\.(?P<artifact>[a-z0-9][a-z0-9_-]+)$",
    re.IGNORECASE,
)

RE_REDHAT_QUALIFIER = re.compile(
    r"[.\-](?:rhel\d+[.\-])?(?:redhat|jbossorg|fuse|eap)-(\d+)$",
    re.IGNORECASE,
)
RE_VERSION_TOKEN = re.compile(r"\d+|[a-zA-Z]+")
RE_PURL_MAVEN = re.compile(
    r"^pkg:maven/(?P<group>[^/@]+)/(?P<artifact>[^/@?]+)(?:@(?P<version>[^?]+))?",
    re.IGNORECASE,
)

DEFAULT_MAVEN_GROUPS: dict[str, str] = {
    "quarkus-core": "io.quarkus",
    "quarkus-arc": "io.quarkus",
    "quarkus-netty": "io.quarkus",
    "quarkus-vertx": "io.quarkus",
    "quarkus-vertx-http": "io.quarkus",
    "quarkus-resteasy": "io.quarkus",
    "quarkus-resteasy-reactive": "io.quarkus",
    "quarkus-rest": "io.quarkus",
    "quarkus-rest-client": "io.quarkus",
    "quarkus-security": "io.quarkus",
    "quarkus-oidc": "io.quarkus",
    "quarkus-hibernate-orm": "io.quarkus",
    "quarkus-hibernate-reactive": "io.quarkus",
    "quarkus-smallrye-openapi": "io.quarkus",
    "quarkus-smallrye-health": "io.quarkus",
    "quarkus-smallrye-jwt": "io.quarkus",
    "quarkus-smallrye-graphql": "io.quarkus",
    "quarkus-junit5": "io.quarkus",
    "quarkus-test-common": "io.quarkus",
    "quarkus-kafka-client": "io.quarkus",
    "netty-buffer": "io.netty",
    "netty-codec": "io.netty",
    "netty-codec-dns": "io.netty",
    "netty-codec-haproxy": "io.netty",
    "netty-codec-http": "io.netty",
    "netty-codec-http2": "io.netty",
    "netty-codec-socks": "io.netty",
    "netty-common": "io.netty",
    "netty-handler": "io.netty",
    "netty-handler-proxy": "io.netty",
    "netty-resolver": "io.netty",
    "netty-resolver-dns": "io.netty",
    "netty-transport": "io.netty",
    "netty-transport-classes-epoll": "io.netty",
    "netty-transport-classes-kqueue": "io.netty",
    "netty-transport-native-epoll": "io.netty",
    "netty-transport-native-unix-common": "io.netty",
    "vertx-core": "io.vertx",
    "vertx-web": "io.vertx",
    "vertx-web-client": "io.vertx",
    "vertx-web-common": "io.vertx",
    "vertx-auth-common": "io.vertx",
    "vertx-sql-client": "io.vertx",
    "vertx-pg-client": "io.vertx",
    "jackson-databind": "com.fasterxml.jackson.core",
    "jackson-core": "com.fasterxml.jackson.core",
    "jackson-annotations": "com.fasterxml.jackson.core",
    "snakeyaml": "org.yaml",
    "commons-compress": "org.apache.commons",
    "commons-io": "commons-io",
    "commons-lang3": "org.apache.commons",
    "httpclient": "org.apache.httpcomponents",
    "httpclient5": "org.apache.httpcomponents.client5",
    "httpcore": "org.apache.httpcomponents",
    "httpcore5": "org.apache.httpcomponents.core5",
    "guava": "com.google.guava",
    "protobuf-java": "com.google.protobuf",
    "bcprov-jdk18on": "org.bouncycastle",
    "bcpkix-jdk18on": "org.bouncycastle",
    "jose4j": "org.bitbucket.b_c",
    "nimbus-jose-jwt": "com.nimbusds",
    "keycloak-core": "org.keycloak",
    "keycloak-common": "org.keycloak",
    "undertow-core": "io.undertow",
    "resteasy-core": "org.jboss.resteasy",
    "hibernate-core": "org.hibernate.orm",
    "logback-core": "ch.qos.logback",
    "logback-classic": "ch.qos.logback",
    "kafka-clients": "org.apache.kafka",
}

QUALIFIER_RANK: dict[str, int] = {
    "alpha": -5,
    "a": -5,
    "beta": -4,
    "b": -4,
    "milestone": -3,
    "m": -3,
    "rc": -2,
    "cr": -2,
    "snapshot": -1,
    "final": 0,
    "ga": 0,
    "release": 0,
    "sp": 1,
    "redhat": 2,
    "jbossorg": 2,
    "fuse": 2,
    "eap": 2,
}


@dataclass(frozen=True)
class ParsedArtifact:
    raw_filename: str
    artifact_id: str
    group_id: Optional[str]
    real_version: str
    upstream_version: str
    is_redhat_build: bool
    redhat_build: str = ""
    redhat_build_number: int = 0
    group_id_verified: bool = False


ParsedRedHatArtifact = ParsedArtifact


def split_fastjar_prefix(prefix: str) -> tuple[Optional[str], str]:
    match = RE_FASTJAR_GROUP_PREFIX.match(prefix)
    if match:
        return match.group("group"), match.group("artifact")
    return None, prefix


def infer_group_from_paths(artifact_id: str, component_paths: Iterable[str]) -> Optional[str]:
    artifact_lower = artifact_id.lower()
    for raw_path in component_paths:
        normalized = raw_path.replace("\\", "/")
        basename = os.path.basename(normalized)
        match = RE_REDHAT_ARTIFACT.match(basename) or RE_GENERIC_JAR.match(basename)
        if match:
            group, parsed_artifact = split_fastjar_prefix(match.group("prefix"))
            if group and parsed_artifact.lower() == artifact_lower:
                return group
        parts = [p for p in normalized.split("/") if p]
        for idx, part in enumerate(parts):
            if part.lower() == artifact_lower and idx >= 1:
                candidate = parts[idx - 1]
                if "." in candidate and not candidate.endswith((".jar", ".war", ".ear")):
                    return candidate
    return None


def infer_group_from_artifact_name(
    artifact_id: str,
    group_overrides: Optional[dict[str, str]] = None,
) -> tuple[Optional[str], bool]:
    lower = artifact_id.lower()
    if group_overrides:
        for key, val in group_overrides.items():
            if key.lower() == lower:
                return val, True
    if lower in DEFAULT_MAVEN_GROUPS:
        return DEFAULT_MAVEN_GROUPS[lower], False
    if lower.startswith("quarkus-") and not lower.startswith("quarkus-camel-"):
        return "io.quarkus", False
    if lower.startswith("netty-"):
        return "io.netty", False
    if lower.startswith("vertx-"):
        return "io.vertx", False
    if lower.startswith("smallrye-"):
        return "io.smallrye", False
    if lower.startswith("camel-quarkus-"):
        return "org.apache.camel.quarkus", False
    if lower.startswith("camel-"):
        return "org.apache.camel", False
    return None, False


def parse_maven_artifact(
    component_filename: str,
    component_paths: Iterable[str] = (),
    group_overrides: Optional[dict[str, str]] = None,
) -> Optional[ParsedArtifact]:
    filename = os.path.basename((component_filename or "").replace("\\", "/")).strip()
    if not filename:
        return None

    rh_match = RE_REDHAT_ARTIFACT.match(filename)
    if rh_match:
        prefix = rh_match.group("prefix")
        upstream_version = rh_match.group("version")
        rh_suffix = rh_match.group("rh")
        group_id, artifact_id = split_fastjar_prefix(prefix)
        group_verified = bool(group_id)
        if not group_id:
            group_id = infer_group_from_paths(artifact_id, component_paths)
            group_verified = bool(group_id)
        if not group_id:
            group_id, group_verified = infer_group_from_artifact_name(artifact_id, group_overrides)
        separator = "-" if filename[rh_match.start("rh") - 1] == "-" else "."
        real_version = f"{upstream_version}{separator}{rh_suffix}"
        rh_num_match = re.search(r"(\d+)$", rh_suffix)
        rh_num = int(rh_num_match.group(1)) if rh_num_match else 0
        return ParsedArtifact(
            raw_filename=filename,
            artifact_id=artifact_id,
            group_id=group_id,
            real_version=real_version,
            upstream_version=upstream_version,
            is_redhat_build=True,
            redhat_build=rh_suffix,
            redhat_build_number=rh_num,
            group_id_verified=group_verified,
        )

    gen_match = RE_GENERIC_JAR.match(filename)
    if not gen_match:
        return None
    prefix = gen_match.group("prefix")
    upstream_version = gen_match.group("version")
    group_id, artifact_id = split_fastjar_prefix(prefix)
    group_verified = bool(group_id)
    if not group_id:
        group_id = infer_group_from_paths(artifact_id, component_paths)
        group_verified = bool(group_id)
    if not group_id:
        group_id, group_verified = infer_group_from_artifact_name(artifact_id, group_overrides)
    return ParsedArtifact(
        raw_filename=filename,
        artifact_id=artifact_id,
        group_id=group_id,
        real_version=upstream_version,
        upstream_version=upstream_version,
        is_redhat_build=False,
        group_id_verified=group_verified,
    )


def parse_redhat_artifact(
    component_filename: str,
    component_paths: Iterable[str] = (),
    group_overrides: Optional[dict[str, str]] = None,
) -> Optional[ParsedArtifact]:
    parsed = parse_maven_artifact(component_filename, component_paths, group_overrides)
    if parsed is None or not parsed.is_redhat_build:
        return None
    return parsed


def strip_redhat_suffix(version: str) -> str:
    return RE_REDHAT_QUALIFIER.sub("", (version or "").strip())


def veracode_version_candidates(version: str) -> list[str]:
    base = strip_redhat_suffix(version)
    if not base:
        return []
    candidates: list[str] = []

    def add(v: str) -> None:
        v = v.strip()
        if v and v not in candidates:
            candidates.append(v)

    add(base)
    add(re.sub(r"[\-.]final$", ".Final", base, flags=re.IGNORECASE))
    add(re.sub(r"[\-.]final$", "", base, flags=re.IGNORECASE))
    add(re.sub(r"[\-.](cr|rc)(\d+)$", lambda m: f".{m.group(1).upper()}{m.group(2)}", base, flags=re.IGNORECASE))
    numeric_prefix = re.match(r"^(\d+\.\d+\.\d+)(?:[.\-].+)?$", base)
    if numeric_prefix:
        add(numeric_prefix.group(1))
    return candidates


RE_RHEL_TAG = re.compile(r"[.\-]rhel\d+(?=[.\-](?:redhat|jbossorg|fuse|eap)-\d+$)", re.IGNORECASE)


def _tokenize_version(version: str) -> list[tuple[int, int | str]]:
    cleaned = RE_RHEL_TAG.sub("", (version or "").strip())
    tokens: list[tuple[int, int | str]] = []
    for raw in RE_VERSION_TOKEN.findall(cleaned):
        if raw.isdigit():
            tokens.append((1, int(raw)))
        else:
            lower = raw.lower()
            rank = QUALIFIER_RANK.get(lower)
            if rank is not None:
                if rank == 0:
                    continue
                tokens.append((0, rank))
            else:
                tokens.append((0, lower))
    while tokens and tokens[-1] == (1, 0):
        tokens.pop()
    return tokens


def compare_versions(left: str, right: str) -> int:
    t_left = _tokenize_version(left)
    t_right = _tokenize_version(right)
    max_len = max(len(t_left), len(t_right))
    for i in range(max_len):
        a = t_left[i] if i < len(t_left) else (1, 0)
        b = t_right[i] if i < len(t_right) else (1, 0)
        if a == b:
            continue
        if a[0] == b[0]:
            if isinstance(a[1], int) and isinstance(b[1], int):
                return -1 if a[1] < b[1] else 1
            return -1 if str(a[1]) < str(b[1]) else 1
        if a[0] == 0 and isinstance(a[1], int):
            return -1 if a[1] < 0 else 1
        if b[0] == 0 and isinstance(b[1], int):
            return 1 if b[1] < 0 else -1
        return -1 if a[0] < b[0] else 1
    return 0


def is_version_miscataloged(veracode_version: str, parsed: ParsedArtifact) -> bool:
    if not veracode_version:
        return False
    vc_upstream = strip_redhat_suffix(veracode_version)
    return compare_versions(parsed.upstream_version, vc_upstream) != 0


def looks_like_quarkus_artifact(filename: str) -> bool:
    lower = os.path.basename((filename or "").replace("\\", "/")).lower()
    return "quarkus" in lower


def _register_product_cpes(
    artifact_id: str,
    upstream_version: str,
    is_redhat_build: bool,
    redhat_build: str,
    detected: list[str],
) -> None:
    if not is_redhat_build:
        return

    def add(cpe: str) -> None:
        if cpe not in detected:
            detected.append(cpe)

    art = artifact_id.lower()
    major = upstream_version.split(".", 1)[0] if upstream_version else ""

    if "camel-quarkus" in art or "quarkus-camel" in art:
        add(f"cpe:/a:redhat:camel_quarkus:{major}" if major.isdigit() else "cpe:/a:redhat:camel_quarkus:")
        add("cpe:/a:redhat:apache_camel_quarkus:")
    elif art.startswith("quarkus-"):
        add(f"cpe:/a:redhat:quarkus:{major}" if major.isdigit() else "cpe:/a:redhat:quarkus:")
    elif art.startswith("camel-"):
        add("cpe:/a:redhat:camel:")
        add("cpe:/a:redhat:apache_camel")
        add("cpe:/a:redhat:jboss_fuse:")
    elif art.startswith("keycloak-"):
        add("cpe:/a:redhat:build_keycloak:")
        add("cpe:/a:redhat:rhbk:")
        add("cpe:/a:redhat:red_hat_single_sign_on:")
    elif art.startswith(("jboss-", "wildfly-", "undertow-", "resteasy-")) or "eap" in redhat_build.lower():
        add("cpe:/a:redhat:jboss_enterprise_application_platform:")
    elif art.startswith(("kafka-", "artemis-")):
        add("cpe:/a:redhat:amq_streams:")
        add("cpe:/a:redhat:amq_broker:")
        add("cpe:/a:redhat:streams_for_apache_kafka")
    elif art.startswith("infinispan-"):
        add("cpe:/a:redhat:jboss_data_grid:")
    elif art.startswith("spring-"):
        add("cpe:/a:redhat:openshift_application_runtimes:")


def detect_app_redhat_products(
    findings: Iterable[dict[str, Any]],
    sbom_cyclonedx: Optional[dict[str, Any]] = None,
) -> tuple[tuple[str, ...], bool, bool]:
    detected: list[str] = []
    has_rh_artifacts = False
    has_quarkus = False

    if isinstance(sbom_cyclonedx, dict):
        for comp in sbom_cyclonedx.get("components") or []:
            if not isinstance(comp, dict):
                continue
            name = str(comp.get("name") or "")
            version = str(comp.get("version") or "")
            purl = unquote(str(comp.get("purl") or ""))
            if "quarkus" in name.lower() or "quarkus" in purl.lower():
                has_quarkus = True

            purl_match = RE_PURL_MAVEN.match(purl)
            if purl_match:
                art = purl_match.group("artifact") or name
                ver = purl_match.group("version") or version
                is_rh = bool(RE_REDHAT_QUALIFIER.search(ver))
                if is_rh:
                    has_rh_artifacts = True
                    rh_m = RE_REDHAT_QUALIFIER.search(ver)
                    _register_product_cpes(
                        art,
                        strip_redhat_suffix(ver),
                        True,
                        rh_m.group(0).lstrip(".-") if rh_m else "",
                        detected,
                    )
                continue

            parsed_sbom = parse_maven_artifact(name)
            if parsed_sbom:
                if parsed_sbom.is_redhat_build:
                    has_rh_artifacts = True
                    _register_product_cpes(
                        parsed_sbom.artifact_id,
                        parsed_sbom.upstream_version,
                        True,
                        parsed_sbom.redhat_build,
                        detected,
                    )
            elif version and RE_REDHAT_QUALIFIER.search(version):
                has_rh_artifacts = True
                rh_m = RE_REDHAT_QUALIFIER.search(version)
                _register_product_cpes(
                    name,
                    strip_redhat_suffix(version),
                    True,
                    rh_m.group(0).lstrip(".-") if rh_m else "",
                    detected,
                )

    for finding in findings:
        details = finding.get("finding_details") or {}
        fname = str(details.get("component_filename") or "")
        if looks_like_quarkus_artifact(fname):
            has_quarkus = True
        parsed = parse_maven_artifact(fname)
        if parsed is None:
            continue
        if parsed.is_redhat_build:
            has_rh_artifacts = True
            _register_product_cpes(
                parsed.artifact_id,
                parsed.upstream_version,
                True,
                parsed.redhat_build,
                detected,
            )

    return tuple(detected), has_rh_artifacts, has_quarkus
