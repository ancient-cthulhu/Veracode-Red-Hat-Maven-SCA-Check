from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import cmp_to_key
from typing import Any, Iterable, List, Optional, Union
from urllib.parse import unquote

RE_ARCHIVE_EXT = re.compile(r"\.(?:jar|war|ear|zip|pom)$", re.IGNORECASE)

_REDHAT_QUAL_PATTERN = (
    r"(?:(?:fuse|amq|eap|rhel\d+)(?:[.-](?:jdk\d+|sb\d+|\d+(?:_\d+)*))*[.-]|0\d{2,}[.-])?"
    r"(?:redhat|jbossorg)[-.](?:\d+-rhsso-)?(?P<build>\d+)"
)

RE_REDHAT_TAIL = re.compile(
    rf"(?P<sep>[.-])(?P<qual>{_REDHAT_QUAL_PATTERN})$",
    re.IGNORECASE,
)

RE_REDHAT_WITH_CLASSIFIER = re.compile(
    rf"^(?P<base>.+?[.-]{_REDHAT_QUAL_PATTERN})-(?P<classifier>[A-Za-z][A-Za-z0-9_.]*(?:-[A-Za-z0-9_.]+)*)$",
    re.IGNORECASE,
)

RE_VERSION_BOUNDARY = re.compile(r"-(?=\d)")
RE_GROUP_SEGMENT = re.compile(r"^[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+$")
RE_PATH_GROUP_PART = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
RE_ALPHA_RUN = re.compile(r"[A-Za-z]+")

RE_FASTJAR_GROUP_PREFIX = re.compile(
    r"^(?P<group>(?:io|org|com|net|jakarta|javax|dev|ch|software|co|at|ca|de|edu|gov|uk|fr|es|se|nl)"
    r"(?:\.[a-z0-9_-]+)+)\.(?P<artifact>[a-z0-9][a-z0-9_-]+)$",
    re.IGNORECASE,
)

RE_PURL_MAVEN = re.compile(
    r"^pkg:maven/(?P<group>[^/@]+)/(?P<artifact>[^/@?]+)(?:@(?P<version>[^?]+))?",
    re.IGNORECASE,
)

KNOWN_CLASSIFIERS: tuple[str, ...] = (
    "linux-x86_64-fedora",
    "linux-x86_64",
    "linux-aarch_64",
    "linux-aarch64",
    "linux-riscv64",
    "linux-ppcle_64",
    "linux-s390_64",
    "osx-x86_64",
    "osx-aarch_64",
    "osx-aarch64",
    "windows-x86_64",
    "win-x86_64",
    "test-sources",
    "jar-with-dependencies",
    "sources",
    "javadoc",
    "tests",
    "jakarta",
    "shaded",
    "runner",
    "classes",
    "nodeps",
    "native",
    "uber",
    "all",
)

KNOWN_VERSION_WORDS = frozenset(
    {
        "alpha",
        "a",
        "beta",
        "b",
        "milestone",
        "m",
        "rc",
        "cr",
        "snapshot",
        "final",
        "ga",
        "release",
        "sp",
        "jre",
        "jdk",
        "android",
        "incubating",
        "v",
        "redhat",
        "jbossorg",
        "fuse",
        "amq",
        "eap",
        "patch",
    }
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
    "commons-text": "org.apache.commons",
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

PRODUCT_ALIASES: dict[str, str] = {
    "camel_quarkus": "apache_camel_quarkus",
    "camel_spring_boot": "apache_camel_spring_boot",
}


@dataclass(frozen=True)
class RedHatVersion:
    upstream: str
    separator: str
    qualifier: str
    family: str
    build: int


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
    classifier: str = ""
    redhat_family: str = ""
    name_prefix: str = ""


ParsedRedHatArtifact = ParsedArtifact


def split_redhat_version(version: str) -> Optional[RedHatVersion]:
    text = (version or "").strip()
    match = RE_REDHAT_TAIL.search(text)
    if not match or match.start() == 0:
        return None
    upstream = text[: match.start()]
    if not upstream[0].isdigit():
        return None
    qualifier = match.group("qual")
    build_digits = match.group("build")
    family = qualifier[: len(qualifier) - len(build_digits)].rstrip(".-").lower()
    return RedHatVersion(
        upstream=upstream,
        separator=match.group("sep"),
        qualifier=qualifier,
        family=family,
        build=int(build_digits),
    )


def is_redhat_version(version: str) -> bool:
    return split_redhat_version(version) is not None


def _plausible_version(version: str) -> bool:
    for word in RE_ALPHA_RUN.findall(version):
        if word.lower() not in KNOWN_VERSION_WORDS:
            return False
    return True


def split_artifact_version(text: str) -> Optional[tuple[str, str]]:
    candidates = [
        (text[: m.start()], text[m.end():])
        for m in RE_VERSION_BOUNDARY.finditer(text)
        if m.start() > 0
    ]
    if not candidates:
        return None
    for artifact, version in candidates:
        if _plausible_version(version):
            return artifact, version
    return candidates[0]


def _strip_classifier(stem: str) -> tuple[str, str]:
    lower = stem.lower()
    for classifier in KNOWN_CLASSIFIERS:
        suffix = "-" + classifier
        if lower.endswith(suffix) and len(stem) > len(suffix):
            return stem[: len(stem) - len(suffix)], stem[len(stem) - len(classifier):]
    return stem, ""


def split_fastjar_prefix(prefix: str) -> tuple[Optional[str], str]:
    match = RE_FASTJAR_GROUP_PREFIX.match(prefix)
    if match:
        return match.group("group"), match.group("artifact")
    return None, prefix


def _split_filename(filename: str) -> Optional[tuple[str, str, str, Optional[RedHatVersion]]]:
    ext = RE_ARCHIVE_EXT.search(filename)
    if not ext:
        return None
    raw_stem = filename[: ext.start()]
    stem, classifier = _strip_classifier(raw_stem)
    tail = RE_REDHAT_TAIL.search(stem)
    if tail is None and not classifier:
        embedded = RE_REDHAT_WITH_CLASSIFIER.match(raw_stem)
        if embedded and not re.search(r"^(?:redhat|jbossorg)[-.]\d+$", embedded.group("classifier"), re.IGNORECASE):
            stem = embedded.group("base")
            classifier = embedded.group("classifier")
            tail = RE_REDHAT_TAIL.search(stem)
    if tail:
        head = split_artifact_version(stem[: tail.start()])
        if head is None:
            return None
        artifact, upstream = head
        rh = split_redhat_version(upstream + stem[tail.start():])
        if rh is None:
            return None
        return artifact, upstream + stem[tail.start():], classifier, rh
    if re.search(r"(?:redhat|jbossorg)[-.]\d", stem, re.IGNORECASE):
        return None
    head = split_artifact_version(stem)
    if head is None:
        return None
    artifact, version = head
    return artifact, version, classifier, None


def infer_group_from_paths(artifact_id: str, component_paths: Iterable[str]) -> Optional[str]:
    artifact_lower = artifact_id.lower()
    for raw_path in component_paths:
        normalized = str(raw_path).replace("\\", "/")
        basename = os.path.basename(normalized.split("#zip:")[-1] if "#zip:" in normalized else normalized)
        parts_of_name = _split_filename(basename)
        if parts_of_name is not None:
            group, parsed_artifact = split_fastjar_prefix(parts_of_name[0])
            if group and parsed_artifact.lower() == artifact_lower:
                return group
        parts = [p for p in re.split(r"[/:#]", normalized) if p]
        for idx, part in enumerate(parts):
            if part.lower() != artifact_lower or idx < 1 or idx + 1 >= len(parts):
                continue
            if not parts[idx + 1][:1].isdigit():
                continue
            candidate = parts[idx - 1]
            if RE_GROUP_SEGMENT.match(candidate):
                return candidate
            layout_group = _group_from_repository_layout(parts, idx)
            if layout_group:
                return layout_group
    return None


def _group_from_repository_layout(parts: list[str], artifact_idx: int) -> Optional[str]:
    lowered = [p.lower() for p in parts[:artifact_idx]]
    if "repository" not in lowered:
        return None
    start = len(lowered) - lowered[::-1].index("repository")
    segments = parts[start:artifact_idx]
    if not segments or not all(RE_PATH_GROUP_PART.match(s) for s in segments):
        return None
    return ".".join(segments)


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
    split = _split_filename(filename)
    if split is None:
        return None
    prefix, version, classifier, rh = split
    group_id, artifact_id = split_fastjar_prefix(prefix)
    group_verified = bool(group_id)
    if group_id:
        dotted_group = infer_group_from_paths(prefix, component_paths)
        if dotted_group:
            group_id, artifact_id = dotted_group, prefix
    if not group_id:
        group_id = infer_group_from_paths(artifact_id, component_paths)
        group_verified = bool(group_id)
    if not group_id:
        group_id, group_verified = infer_group_from_artifact_name(artifact_id, group_overrides)
    if rh is None:
        return ParsedArtifact(
            raw_filename=filename,
            artifact_id=artifact_id,
            group_id=group_id,
            real_version=version,
            upstream_version=version,
            is_redhat_build=False,
            group_id_verified=group_verified,
            classifier=classifier,
            name_prefix=prefix,
        )
    return ParsedArtifact(
        raw_filename=filename,
        artifact_id=artifact_id,
        group_id=group_id,
        real_version=version,
        upstream_version=rh.upstream,
        is_redhat_build=True,
        redhat_build=rh.qualifier,
        redhat_build_number=rh.build,
        group_id_verified=group_verified,
        classifier=classifier,
        redhat_family=rh.family,
        name_prefix=prefix,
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
    rh = split_redhat_version(version)
    return rh.upstream if rh else (version or "").strip()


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


class _ListItem(list):
    pass


_Item = Union[int, str, _ListItem]

_QUALIFIERS: tuple[str, ...] = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_QUALIFIER_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_RELEASE_INDEX = str(_QUALIFIERS.index(""))
_SHORT_QUALIFIERS = {"a": "alpha", "b": "beta", "m": "milestone"}
_DIGITS = frozenset("0123456789")


def _string_item(value: str, followed_by_digit: bool) -> str:
    if followed_by_digit and len(value) == 1:
        value = _SHORT_QUALIFIERS.get(value, value)
    return _QUALIFIER_ALIASES.get(value, value)


def _parse_item(is_digit: bool, text: str) -> _Item:
    if is_digit:
        return int(text)
    return _string_item(text, False)


def _comparable_qualifier(value: str) -> str:
    if value in _QUALIFIERS:
        return str(_QUALIFIERS.index(value))
    return f"{len(_QUALIFIERS)}-{value}"


def _sign(a: Any, b: Any) -> int:
    return (a > b) - (a < b)


def _is_null(item: _Item) -> bool:
    if isinstance(item, _ListItem):
        return len(item) == 0
    if isinstance(item, int):
        return item == 0
    return _comparable_qualifier(item) == _RELEASE_INDEX


def _normalize(items: _ListItem) -> None:
    for i in range(len(items) - 1, -1, -1):
        last = items[i]
        if _is_null(last):
            del items[i]
        elif not isinstance(last, _ListItem):
            break


def _compare_items(left: _Item, right: Optional[_Item]) -> int:
    if isinstance(left, _ListItem):
        if right is None:
            for item in left:
                result = _compare_items(item, None)
                if result:
                    return result
            return 0
        if isinstance(right, _ListItem):
            for idx in range(max(len(left), len(right))):
                lhs = left[idx] if idx < len(left) else None
                rhs = right[idx] if idx < len(right) else None
                if lhs is None:
                    result = 0 if rhs is None else -_compare_items(rhs, None)
                else:
                    result = _compare_items(lhs, rhs)
                if result:
                    return result
            return 0
        return -1 if isinstance(right, int) else 1
    if isinstance(left, int):
        if right is None:
            return 0 if left == 0 else 1
        if isinstance(right, int):
            return _sign(left, right)
        return 1
    if right is None:
        return _sign(_comparable_qualifier(left), _RELEASE_INDEX)
    if isinstance(right, str):
        return _sign(_comparable_qualifier(left), _comparable_qualifier(right))
    return -1


def parse_maven_version(version: str) -> _ListItem:
    text = (version or "").strip().lower()
    items = _ListItem()
    current = items
    stack: List[_ListItem] = [items]
    is_digit = False
    start = 0

    def open_sublist() -> _ListItem:
        sub = _ListItem()
        current.append(sub)
        stack.append(sub)
        return sub

    for i, char in enumerate(text):
        if char == ".":
            if i == start:
                current.append(0)
            elif not is_digit:
                if current:
                    current = open_sublist()
                current.append(_parse_item(False, text[start:i]))
                current = open_sublist()
            else:
                current.append(_parse_item(True, text[start:i]))
            start = i + 1
        elif char == "-":
            if i == start:
                current.append(0)
            else:
                if not is_digit and current:
                    current = open_sublist()
                current.append(_parse_item(is_digit, text[start:i]))
            start = i + 1
            current = open_sublist()
        elif char in _DIGITS:
            if not is_digit and i > start:
                if current:
                    current = open_sublist()
                current.append(_string_item(text[start:i], True))
                start = i
                current = open_sublist()
            is_digit = True
        else:
            if is_digit and i > start:
                current.append(_parse_item(True, text[start:i]))
                start = i
                current = open_sublist()
            is_digit = False
    if len(text) > start:
        if not is_digit and current:
            current = open_sublist()
        current.append(_parse_item(is_digit, text[start:]))
    while stack:
        _normalize(stack.pop())
    return items


def canonical_maven_version(version: str) -> str:
    def render(items: _ListItem) -> str:
        out = ""
        for item in items:
            if out:
                out += "-" if isinstance(item, _ListItem) else "."
            out += render(item) if isinstance(item, _ListItem) else str(item)
        return out

    return render(parse_maven_version(version))


def compare_versions(left: str, right: str) -> int:
    return _compare_items(parse_maven_version(left), parse_maven_version(right))


maven_version_key = cmp_to_key(compare_versions)


def same_redhat_line(left: RedHatVersion, right: RedHatVersion) -> bool:
    return left.family == right.family and compare_versions(left.upstream, right.upstream) == 0


def compare_redhat_builds(left: str, right: str) -> Optional[int]:
    lhs = split_redhat_version(left)
    rhs = split_redhat_version(right)
    if lhs is None or rhs is None or not same_redhat_line(lhs, rhs):
        return None
    return _sign(lhs.build, rhs.build)


def is_version_miscataloged(veracode_version: str, parsed: ParsedArtifact) -> bool:
    if not veracode_version:
        return False
    vc_upstream = strip_redhat_suffix(veracode_version)
    return compare_versions(parsed.upstream_version, vc_upstream) != 0


def looks_like_quarkus_artifact(filename: str) -> bool:
    lower = os.path.basename((filename or "").replace("\\", "/")).lower()
    return "quarkus" in lower


REDHAT_CPE_PREFIX = "cpe:/a:redhat:"
RE_MAJOR_MINOR = re.compile(r"^(\d+)\.(\d+)")
RE_MAJOR_ONLY = re.compile(r"^\d+$")
RE_MAJOR = re.compile(r"^(\d+)")
QUARKUS_PLATFORM_ARTIFACTS = frozenset(
    {a for a, g in DEFAULT_MAVEN_GROUPS.items() if g == "io.quarkus" and a != "quarkus-security"}
    | {
        "quarkus-bootstrap-runner",
        "quarkus-development-mode-spi",
        "quarkus-core-deployment",
        "quarkus-mutiny",
        "quarkus-jackson",
        "quarkus-vertx-http-deployment",
    }
)
EAP_PRODUCTS: tuple[str, ...] = (
    "jboss_enterprise_application_platform",
    "jboss_enterprise_application_platform_els",
    "jboss_enterprise_application_platform_eus",
)
EAP_SHARED_PREFIXES: tuple[str, ...] = ("jboss-", "wildfly-", "undertow-", "resteasy-")


def canonical_product_name(product: str) -> str:
    lower = (product or "").strip().lower()
    return PRODUCT_ALIASES.get(lower, lower)


@dataclass(frozen=True)
class ProductStream:
    product: str
    version: str = ""

    @property
    def canonical_product(self) -> str:
        return canonical_product_name(self.product)

    @property
    def cpe(self) -> str:
        base = REDHAT_CPE_PREFIX + self.product
        return f"{base}:{self.version}" if self.version else base

    @property
    def has_minor(self) -> bool:
        return bool(RE_MAJOR_MINOR.match(self.version))

    @property
    def has_major_only(self) -> bool:
        return bool(RE_MAJOR_ONLY.match(self.version))


def parse_product_cpe(cpe: str) -> Optional[ProductStream]:
    parts = (cpe or "").strip().lower().split(":")
    if len(parts) < 3 or parts[0] != "cpe" or parts[1] != "/a" or parts[2] != "redhat":
        return None
    product = parts[3] if len(parts) > 3 else ""
    version = parts[4] if len(parts) > 4 else ""
    return ProductStream(product, version)


def same_stream(entry: ProductStream, app: ProductStream) -> bool:
    if not app.product or entry.canonical_product != app.canonical_product or not app.has_minor:
        return False
    if entry.version == app.version:
        return True
    return entry.has_major_only and app.version.startswith(entry.version + ".")


def overlapping_stream(entry: ProductStream, app: ProductStream) -> bool:
    if not app.product:
        return True
    if entry.canonical_product != app.canonical_product:
        return False
    if not app.version or not entry.version or entry.version == app.version:
        return True
    return entry.version.startswith(app.version + ".") or app.version.startswith(entry.version + ".")


def stream_matches_rule_cpe(rule_stream: ProductStream, app_streams: Iterable[ProductStream]) -> bool:
    for app in app_streams:
        if not app.product or app.canonical_product != rule_stream.canonical_product:
            continue
        if not rule_stream.version:
            return True
        if rule_stream.has_minor and app.version == rule_stream.version:
            return True
        if rule_stream.has_major_only and (
            app.version == rule_stream.version or app.version.startswith(rule_stream.version + ".")
        ):
            return True
    return False


def _major_minor(version: str) -> str:
    match = RE_MAJOR_MINOR.match(version or "")
    return f"{int(match.group(1))}.{int(match.group(2))}" if match else ""


def _major(version: str) -> int:
    match = RE_MAJOR.match(version or "")
    return int(match.group(1)) if match else -1


@dataclass
class _ProductSignals:
    strong: list[ProductStream] = field(default_factory=list)
    weak: list[ProductStream] = field(default_factory=list)
    quarkus_versions: list[str] = field(default_factory=list)
    quarkus_seen: bool = False


def _classify_artifact(group: Optional[str], artifact_id: str, upstream: str, family: str, signals: _ProductSignals) -> None:
    art = artifact_id.lower()
    grp = (group or "").lower()
    minor = _major_minor(upstream)
    major = _major(upstream)
    if art.startswith("camel-quarkus-") or grp == "org.apache.camel.quarkus":
        signals.strong.append(ProductStream("apache_camel_quarkus", minor))
    elif art.startswith("quarkus-") and grp in ("", "io.quarkus"):
        signals.quarkus_seen = True
        if minor and art != "quarkus-security" and (grp == "io.quarkus" or art in QUARKUS_PLATFORM_ARTIFACTS):
            signals.quarkus_versions.append(minor)
    elif art.startswith("camel-spring-boot") or grp == "org.apache.camel.springboot":
        signals.strong.append(ProductStream("camel_spring_boot" if major == 3 else "apache_camel_spring_boot", minor))
    elif art.startswith("camel-"):
        if family.startswith("fuse"):
            signals.strong.append(ProductStream("jboss_fuse", "7"))
        elif major == 2:
            signals.strong.append(ProductStream("jboss_fuse"))
    elif art.startswith("keycloak-"):
        if major >= 22:
            signals.strong.append(ProductStream("build_keycloak", minor))
        elif major >= 0:
            signals.strong.append(ProductStream("red_hat_single_sign_on", "7"))
    elif grp == "org.jboss.eap":
        eap_ver = minor if major in (7, 8) else ""
        signals.strong.extend(ProductStream(p, eap_ver) for p in EAP_PRODUCTS)
    elif family.startswith("eap"):
        signals.strong.extend(ProductStream(p) for p in EAP_PRODUCTS)
    elif art.startswith(EAP_SHARED_PREFIXES):
        signals.weak.extend(ProductStream(p) for p in EAP_PRODUCTS)
    elif art == "artemis-server" or family.startswith("amq"):
        signals.strong.append(ProductStream("amq_broker", "7"))
    elif art.startswith("artemis-"):
        signals.weak.append(ProductStream("amq_broker", "7"))
    elif art.startswith(("kafka_2.", "strimzi-")):
        signals.strong.append(ProductStream("amq_streams"))
    elif art.startswith("infinispan-"):
        signals.weak.append(ProductStream("jboss_data_grid"))
    elif art.startswith("spring-"):
        signals.weak.append(ProductStream("support_for_springboot"))


def _signals_to_cpes(signals: _ProductSignals) -> tuple[str, ...]:
    streams = list(signals.strong)
    for version in signals.quarkus_versions:
        streams.append(ProductStream("quarkus", version))
    if signals.quarkus_seen and not signals.quarkus_versions:
        streams.append(ProductStream("quarkus"))
    if not signals.quarkus_seen:
        streams.extend(signals.weak)
    versioned = {s.canonical_product for s in streams if s.version}
    out: list[str] = []
    for stream in streams:
        if not stream.version and stream.canonical_product in versioned:
            continue
        if stream.cpe not in out:
            out.append(stream.cpe)
    return tuple(out)


def _sbom_component_identity(comp: dict[str, Any]) -> Optional[tuple[Optional[str], str, str]]:
    name = str(comp.get("name") or "")
    version = str(comp.get("version") or "")
    purl_match = RE_PURL_MAVEN.match(unquote(str(comp.get("purl") or "")))
    if purl_match:
        return purl_match.group("group"), purl_match.group("artifact") or name, purl_match.group("version") or version
    parsed = parse_maven_artifact(name)
    if parsed is not None:
        return parsed.group_id if parsed.group_id_verified else None, parsed.artifact_id, parsed.real_version
    if name and version:
        return str(comp.get("group") or "") or None, name, version
    return None


def _sbom_file_path_identity(
    comp: dict[str, Any], identity: Optional[tuple[Optional[str], str, str]]
) -> Optional[tuple[Optional[str], str, str]]:
    for prop in comp.get("properties") or []:
        if not isinstance(prop, dict) or str(prop.get("name") or "").strip().lower() != "file path":
            continue
        value = str(prop.get("value") or "")
        basename = re.split(r"[/\\]|#zip:", value)[-1]
        parsed = parse_maven_artifact(basename)
        if parsed is None or not parsed.is_redhat_build:
            continue
        group = identity[0] if identity and identity[1] == parsed.artifact_id else None
        return group, parsed.artifact_id, parsed.real_version
    return None


def _finding_paths(details: dict[str, Any]) -> list[str]:
    for key in ("component_path", "component_path(s)", "component_paths"):
        raw = details.get(key)
        if not raw:
            continue
        items = raw if isinstance(raw, list) else [raw]
        out: list[str] = []
        for item in items:
            if isinstance(item, dict) and item.get("path"):
                out.append(str(item["path"]))
            elif isinstance(item, str) and item:
                out.append(item)
        if out:
            return out
    return []


def detect_app_redhat_products(
    findings: Iterable[dict[str, Any]],
    sbom_cyclonedx: Optional[dict[str, Any]] = None,
) -> tuple[tuple[str, ...], bool, bool]:
    signals = _ProductSignals()
    has_rh_artifacts = False
    has_quarkus = False

    if isinstance(sbom_cyclonedx, dict):
        for comp in sbom_cyclonedx.get("components") or []:
            if not isinstance(comp, dict):
                continue
            if "quarkus" in (str(comp.get("name") or "") + str(comp.get("purl") or "")).lower():
                has_quarkus = True
            identity = _sbom_component_identity(comp)
            rh = split_redhat_version(identity[2]) if identity else None
            if rh is None:
                identity = _sbom_file_path_identity(comp, identity)
                rh = split_redhat_version(identity[2]) if identity else None
            if identity is None or rh is None:
                continue
            group, artifact, _ = identity
            has_rh_artifacts = True
            _classify_artifact(group, artifact, rh.upstream, rh.family, signals)

    for finding in findings:
        details = finding.get("finding_details") or {}
        if not isinstance(details, dict):
            continue
        fname = str(details.get("component_filename") or "")
        if looks_like_quarkus_artifact(fname):
            has_quarkus = True
        parsed = parse_maven_artifact(fname, component_paths=_finding_paths(details))
        if parsed is None or not parsed.is_redhat_build:
            continue
        has_rh_artifacts = True
        group = parsed.group_id if parsed.group_id_verified else None
        _classify_artifact(group, parsed.artifact_id, parsed.upstream_version, parsed.redhat_family, signals)

    return _signals_to_cpes(signals), has_rh_artifacts, has_quarkus
