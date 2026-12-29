from __future__ import annotations

import argparse
import codecs
import math
import os
import signal
import ssl
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional, Union

from . import __version__
from .engine import (
    RE_UUID,
    LedgerError,
    OutputPathError,
    OutputPaths,
    RedHatMavenScaTriager,
    RunConfig,
    RunSummary,
    check_plan_compatible,
    default_plan_path,
    default_recon_path,
    executed_plan_path,
    load_plan,
    preflight_output,
    write_failure_outputs,
)
from .evidence import RE_CVE, DiskJsonCache, EvidenceResolver, RuleBook
from .parser import parse_product_cpe
from .veracode_client import (
    RunInterrupted,
    VeracodeApiError,
    VeracodeAuthError,
    VeracodeClient,
    VeracodeRegionError,
    detect_api_base,
    resolve_veracode_credentials,
)

VALID_MODES = ("dry-run", "comment", "propose", "approve", "propose-and-approve")
VALID_MITIGATION_ACTIONS = ("FP", "BYENV", "BYDESIGN", "ACCEPTRISK")
CACHE_DIR_NAME = "veracode-rh-maven-sca"


class UsageError(ValueError):
    pass


@dataclass
class Prepared:
    config: RunConfig
    rules: RuleBook
    cache_dir: Path
    output_csv: Path
    plan_json: Path
    recon_csv: Path
    from_plan: Optional[Path] = None
    file_guids: list[str] = field(default_factory=list)
    file_names: list[str] = field(default_factory=list)


def describe_principal(principal: dict[str, object]) -> str:
    name = str(principal.get("username") or principal.get("user_name") or "unknown user")
    org = str(principal.get("organizationName") or "").strip()
    return f"{name} ({org})" if org else name


def default_cache_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA", "").strip()
        return Path(base or (Path.home() / "AppData" / "Local")) / CACHE_DIR_NAME
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    return Path(xdg) / CACHE_DIR_NAME if xdg else Path.home() / ".cache" / CACHE_DIR_NAME


def _positive_finite_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: {text!r}") from None
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError(f"must be a finite number greater than 0, got {text!r}")
    return value


def _int_in_range(minimum: int, maximum: Optional[int] = None) -> Callable[[str], int]:
    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid integer: {text!r}") from None
        if value < minimum or (maximum is not None and value > maximum):
            bounds = f"between {minimum} and {maximum}" if maximum is not None else f">= {minimum}"
            raise argparse.ArgumentTypeError(f"must be {bounds}, got {value}")
        return value

    return parse


def _non_blank(text: str) -> str:
    value = text.strip()
    if not value:
        raise argparse.ArgumentTypeError("must not be blank")
    return value


def _app_guid(text: str) -> str:
    value = text.strip()
    if not RE_UUID.match(value):
        raise argparse.ArgumentTypeError(
            f"expected an application GUID such as 3fa85f64-5717-4562-b3fc-2c963f66afa6, got {text!r} "
            "(use --app-name for application profile names)"
        )
    return value


def _product_cpe(text: str) -> str:
    value = text.strip().lower()
    stream = parse_product_cpe(value)
    if stream is None or not stream.product:
        raise argparse.ArgumentTypeError(f"expected a Red Hat product CPE such as cpe:/a:redhat:quarkus:3.20, got {text!r}")
    return value


def _name_list(text: str) -> list[str]:
    names = [n.strip() for n in text.split(",") if n.strip()]
    if not names:
        raise argparse.ArgumentTypeError(f"must name at least one application, got {text!r}")
    return names


def _split_targets(entries: list[str]) -> tuple[list[str], list[str]]:
    guids: list[str] = []
    names: list[str] = []
    seen: set[str] = set()
    for raw in entries:
        item = raw.strip()
        if not item or item.lower() in seen:
            continue
        seen.add(item.lower())
        (guids if RE_UUID.match(item) else names).append(item)
    return guids, names


def parse_apps_file(path: Path) -> tuple[list[str], list[str]]:
    data = path.read_bytes()
    encoding = "utf-16" if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) else "utf-8-sig"
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError as exc:
        raise UsageError(
            f"--apps-file {path} is not UTF-8 or UTF-16 text ({exc.reason} at byte {exc.start}); save it as UTF-8"
        ) from exc
    guids: list[str] = []
    names: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.lower() in seen:
            continue
        seen.add(line.lower())
        (guids if RE_UUID.match(line) else names).append(line)
    return guids, names


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="script.py",
        description=(
            "Companion utility to enrich and triage Veracode SCA Upload & Scan findings on "
            "Red Hat enterprise Maven artifacts (Quarkus, Camel, JBoss EAP, Keycloak, AMQ, etc.) "
            "against the Red Hat CSAF VEX feed and OSV.dev."
        ),
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    scope = p.add_argument_group("Scope and Filtering")
    app_grp = scope.add_mutually_exclusive_group()
    app_grp.add_argument(
        "--app",
        type=_name_list,
        help="Comma-separated Veracode application names or GUIDs (auto-detected).",
    )
    app_grp.add_argument(
        "--app-name",
        type=_name_list,
        help="Comma-separated Veracode application profile names (case-insensitive exact match).",
    )
    app_grp.add_argument(
        "--app-guid",
        type=_app_guid,
        help="Single Veracode application GUID.",
    )
    app_grp.add_argument(
        "--apps-file",
        type=_non_blank,
        help="File with one Veracode application GUID or exact name per line (# comments and blank lines ignored).",
    )
    scope.add_argument(
        "--max-apps",
        type=_int_in_range(1),
        default=None,
        help="Limit number of applications processed.",
    )
    scope.add_argument(
        "--include-sandbox",
        action="store_true",
        default=False,
        help=(
            "Also inspect sandbox SCA findings. Write modes skip findings found only in a sandbox "
            "(SANDBOX_ONLY): SCA annotations apply at application level."
        ),
    )
    scope.add_argument(
        "--include-closed",
        action="store_true",
        default=False,
        help="Include CLOSED findings in evaluation output.",
    )
    scope.add_argument(
        "--violates-policy",
        action="store_true",
        default=False,
        help="Only evaluate findings that violate policy (filtered client-side).",
    )
    scope.add_argument(
        "--severity-gte",
        type=int,
        choices=range(0, 6),
        default=None,
        help="Minimum severity (0=Info .. 5=Very High).",
    )
    scope.add_argument(
        "--cve",
        help="Comma-separated CVE IDs to restrict evaluation (e.g., CVE-2024-2700,CVE-2025-55163).",
    )
    scope.add_argument(
        "--redhat-jars-only",
        action="store_true",
        default=False,
        help="Only evaluate .redhat-/.jbossorg-/.fuse-/.eap- JARs (skip bundled upstream JARs inside Red Hat apps).",
    )
    scope.add_argument(
        "--no-sbom",
        action="store_true",
        default=False,
        help="Skip Veracode CycloneDX SBOM lookup used to auto-detect Red Hat products per app.",
    )
    scope.add_argument(
        "--require-quarkus-app",
        action="store_true",
        default=False,
        help="Only plan/apply actions on apps where at least one Quarkus JAR is present.",
    )
    scope.add_argument(
        "--include-non-matched",
        action="store_true",
        default=False,
        help=(
            "Include evaluated findings that did not match in the output CSV "
            "(EVIDENCE_UNAVAILABLE and EVALUATION_ERROR rows are always included)."
        ),
    )

    actions = p.add_argument_group("Execution Mode and Mutations")
    actions.add_argument(
        "--mode",
        choices=VALID_MODES,
        default="dry-run",
        help="Execution mode (default: dry-run).",
    )
    actions.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Preview any --mode (comment, propose, approve, propose-and-approve) without writing to Veracode.",
    )
    actions.add_argument(
        "--from-plan",
        type=_non_blank,
        default=None,
        help=(
            "Two-phase execution: apply --mode to the items of a reviewed *_plan.json that have a planned action, "
            "no skip_reason and \"skip\": false. Each item is re-checked against the live finding and current "
            "evidence before writing; the comment is regenerated."
        ),
    )
    actions.add_argument(
        "--mitigation-action",
        choices=VALID_MITIGATION_ACTIONS,
        default="FP",
        help="Veracode SCA mitigation action for propose / approve / propose-and-approve (default: FP).",
    )
    actions.add_argument(
        "--max-mutations",
        type=_int_in_range(1),
        default=None,
        help="Safety cap on the number of Veracode write requests (POSTs) in one run; propose-and-approve uses 2 per finding.",
    )
    actions.add_argument(
        "--force",
        action="store_true",
        default=False,
        help=(
            "Redo comment/propose idempotency skips (already commented / proposed / accepted). "
            "Never overrides REJECTED findings, proposals made by others, or the annotations-fetch guard."
        ),
    )
    actions.add_argument(
        "--comment-prefix",
        default="",
        help="Optional custom prefix (e.g. ticket or PER ID) placed after the [RH-VEX-AUTO] marker in comments.",
    )

    evidence = p.add_argument_group("Evidence Sources and Caching")
    evidence.add_argument(
        "--rules",
        default=None,
        help="Path to optional JSON rulebook / overrides file (see rules.example.json).",
    )
    evidence.add_argument(
        "--cpe-prefix",
        action="append",
        type=_product_cpe,
        default=None,
        help=(
            "Pin the app's Red Hat product stream(s) (repeatable), e.g. cpe:/a:redhat:quarkus:3.20. "
            "Matching is per product name and minor version; a major-only CPE such as cpe:/a:redhat:quarkus:3 "
            "only blocks or reports conflicts. If omitted, streams are auto-detected per application via SBOM/findings."
        ),
    )
    evidence.add_argument(
        "--no-legacy-vex",
        action="store_true",
        default=False,
        help=(
            "Read only the Red Hat CSAF VEX feed (/vex-feed/). By default the deprecated /vex/ documents are also "
            "read, for 'fixed' entries only, when the feed gives no match."
        ),
    )
    evidence.add_argument(
        "--cache-dir",
        default=None,
        help=(
            "Directory for cached Red Hat CSAF VEX documents (revalidated with ETag/Last-Modified), "
            "OSV responses and the comment ledger "
            f"(default: %%LOCALAPPDATA%%\\{CACHE_DIR_NAME} on Windows, "
            f"$XDG_CACHE_HOME/{CACHE_DIR_NAME} or ~/.cache/{CACHE_DIR_NAME} elsewhere)."
        ),
    )
    evidence.add_argument(
        "--cache-ttl",
        type=_int_in_range(0),
        default=86400,
        help=(
            "OSV response cache TTL in seconds (default: 86400 = 24h; 0 = never expire). "
            "Red Hat VEX documents are revalidated on every run; a 404 is remembered for 6 hours."
        ),
    )
    evidence.add_argument(
        "--offline",
        action="store_true",
        default=False,
        help=(
            "Use cached Red Hat VEX / OSV responses and --rules only. Findings whose evidence is not cached "
            "become EVIDENCE_UNAVAILABLE."
        ),
    )

    output = p.add_argument_group("Output")
    output.add_argument(
        "--output",
        type=_non_blank,
        default="veracode_redhat_sca_report.csv",
        help="Primary CSV report path (default: veracode_redhat_sca_report.csv).",
    )
    output.add_argument(
        "--plan-json",
        type=_non_blank,
        default=None,
        help="Optional path for structured JSON action plan (default: <output_stem>_plan.json).",
    )
    output.add_argument(
        "--excel-bom",
        action="store_true",
        default=False,
        help="Write UTF-8 BOM on CSV files for Excel.",
    )
    output.add_argument(
        "--raw-cells",
        action="store_true",
        default=False,
        help="Disable spreadsheet formula neutralization in CSV cells.",
    )

    conn = p.add_argument_group("Veracode Connection and Performance")
    conn.add_argument(
        "--profile",
        default="default",
        help="Section name in ~/.veracode/credentials (default: default).",
    )
    conn.add_argument(
        "--api-base",
        default=None,
        help="Override Veracode REST API base URL (auto-detected from API ID by default).",
    )
    conn.add_argument(
        "--rate-limit",
        type=_positive_finite_float,
        default=3.5,
        help="Max Veracode API requests per second (default: 3.5).",
    )
    conn.add_argument(
        "--max-workers",
        type=_int_in_range(1),
        default=6,
        help="Applications processed concurrently (default: 6).",
    )
    conn.add_argument(
        "--page-size",
        type=_int_in_range(1, 500),
        default=500,
        help="Veracode pagination page size 1-500 (default: 500).",
    )
    conn.add_argument(
        "--ca-cert",
        default=None,
        help="Path to custom CA bundle (.pem) for corporate SSL inspection.",
    )
    return p


class _QuietStream:
    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self.closed_pipe = False

    def write(self, text: str) -> int:
        if not self.closed_pipe:
            try:
                return self._stream.write(text)
            except OSError:
                self._silence()
        return len(text)

    def flush(self) -> None:
        if not self.closed_pipe:
            try:
                self._stream.flush()
            except OSError:
                self._silence()

    def _silence(self) -> None:
        self.closed_pipe = True
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
        except OSError:
            return
        try:
            os.dup2(devnull, self._stream.fileno())
        except (OSError, ValueError, AttributeError):
            pass
        finally:
            os.close(devnull)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def _configure_streams() -> None:
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if stream is None or isinstance(stream, _QuietStream):
            continue
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(errors="backslashreplace")
            except (ValueError, OSError):
                pass
        setattr(sys, name, _QuietStream(stream))


def _same_path(a: Path, b: Path) -> bool:
    return os.path.normcase(str(a.resolve())) == os.path.normcase(str(b.resolve()))


def _resolve_output_paths(args: argparse.Namespace, from_plan: Optional[Path]) -> tuple[Path, Path, Path]:
    output_csv = Path(args.output).resolve()
    if args.plan_json:
        plan_json = Path(args.plan_json).resolve()
    else:
        plan_json = default_plan_path(output_csv)
        if from_plan is not None and _same_path(plan_json, from_plan):
            plan_json = executed_plan_path(output_csv, args.mode)
    recon_csv = default_recon_path(output_csv)
    named = [("--output", output_csv), ("plan JSON", plan_json), ("reconciliation CSV", recon_csv)]
    if from_plan is not None:
        named.append(("--from-plan", from_plan))
    for label, value in (("--rules", args.rules), ("--apps-file", args.apps_file), ("--ca-cert", args.ca_cert)):
        if value and str(value).strip():
            named.append((label, Path(str(value).strip()).resolve()))
    for index, (label_a, path_a) in enumerate(named):
        for label_b, path_b in named[index + 1:]:
            if _same_path(path_a, path_b):
                raise UsageError(f"{label_a} and {label_b} are the same file ({path_a}); use different paths")
    return output_csv, plan_json, recon_csv


def _preflight(path: Path) -> Path:
    try:
        usable, warning = preflight_output(path)
    except OutputPathError as exc:
        raise UsageError(f"invalid output path: {exc}") from exc
    if warning:
        print(f"Warning: {warning}", file=sys.stderr)
    return usable


def _load_rules(args: argparse.Namespace) -> RuleBook:
    try:
        rules = RuleBook.from_file(args.rules)
    except (ValueError, OSError, TypeError, AttributeError, KeyError) as exc:
        raise UsageError(f"cannot load --rules {args.rules}: {type(exc).__name__}: {exc}") from exc
    if args.cpe_prefix:
        rules.cpe_prefixes = tuple(args.cpe_prefix)
    return rules


def _cve_filter(value: Optional[str]) -> frozenset[str]:
    cves = [c.strip().upper() for c in (value or "").split(",") if c.strip()]
    bad = [c for c in cves if not RE_CVE.match(c)]
    if bad:
        raise UsageError(f"--cve expects CVE ids like CVE-2024-29025, got: {', '.join(bad)[:200]}")
    return frozenset(cves)


def _build_config(args: argparse.Namespace, cache_dir: Path) -> RunConfig:
    return RunConfig(
        mode=args.mode,
        dry_run=args.dry_run,
        mitigation_action=args.mitigation_action,
        include_sandbox=args.include_sandbox,
        include_closed=args.include_closed,
        violates_policy_only=args.violates_policy,
        severity_gte=args.severity_gte,
        cve_filter=_cve_filter(args.cve),
        require_quarkus_app=args.require_quarkus_app,
        redhat_jars_only=args.redhat_jars_only,
        use_sbom=not args.no_sbom,
        include_non_matched=args.include_non_matched,
        force=args.force,
        max_mutations=args.max_mutations,
        max_workers=args.max_workers,
        page_size=args.page_size,
        comment_prefix=args.comment_prefix,
        excel_bom=args.excel_bom,
        raw_cells=args.raw_cells,
        ledger_path=cache_dir / "commented_ledger.json",
    )


def _read_apps_file(args: argparse.Namespace) -> tuple[list[str], list[str]]:
    if getattr(args, "app", None):
        return _split_targets(args.app)
    if not args.apps_file:
        return [], []
    path = Path(args.apps_file).resolve()
    if not path.is_file():
        raise UsageError(f"--apps-file not found: {path}")
    try:
        guids, names = parse_apps_file(path)
    except OSError as exc:
        raise UsageError(f"cannot read --apps-file {path}: {exc}") from exc
    if not guids and not names:
        raise UsageError(f"--apps-file contains no application entries: {path}")
    return guids, names


def _read_plan(args: argparse.Namespace, config: RunConfig) -> Optional[Path]:
    if not args.from_plan:
        return None
    path = Path(args.from_plan).resolve()
    if not path.is_file():
        raise UsageError(f"--from-plan file not found: {path}")
    try:
        plan = load_plan(path)
        check_plan_compatible(plan, config)
    except (ValueError, OSError) as exc:
        raise UsageError(f"--from-plan {path}: {exc}") from exc
    return path


def _check_cache_dir(cache_dir: Path) -> Path:
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise UsageError(f"--cache-dir {cache_dir} cannot be used as a directory: {exc.strerror or exc}") from exc
    return cache_dir


def _check_ca_bundle(ca_cert: Optional[str]) -> None:
    label, path = "--ca-cert", (ca_cert or "").strip()
    if not path:
        for name in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
            if os.environ.get(name):
                label, path = name, os.environ[name]
                break
    if not path or os.path.isdir(path):
        return
    if not os.path.isfile(path):
        raise UsageError(f"{label} {path} does not exist; point it to the CA bundle (.pem) file")
    try:
        ssl.create_default_context().load_verify_locations(cafile=path)
    except (ssl.SSLError, OSError, ValueError) as exc:
        raise UsageError(
            f"{label} {path} has no usable PEM certificate ({exc}); export the CA certificate as "
            "Base-64 encoded X.509 (PEM)"
        ) from exc


def prepare(args: argparse.Namespace) -> Prepared:
    if args.mode == "propose-and-approve" and args.max_mutations is not None and args.max_mutations < 2:
        raise UsageError("--mode propose-and-approve sends 2 writes per finding; use --max-mutations 2 or more")
    _check_ca_bundle(args.ca_cert)
    file_guids, file_names = _read_apps_file(args)
    cache_dir = _check_cache_dir(Path(args.cache_dir).resolve() if args.cache_dir else default_cache_dir())
    config = _build_config(args, cache_dir)
    from_plan = _read_plan(args, config)
    output_csv, plan_json, recon_csv = _resolve_output_paths(args, from_plan)
    rules = _load_rules(args)
    return Prepared(
        config=config,
        rules=rules,
        cache_dir=cache_dir,
        output_csv=_preflight(output_csv),
        plan_json=_preflight(plan_json),
        recon_csv=_preflight(recon_csv),
        from_plan=from_plan,
        file_guids=file_guids,
        file_names=file_names,
    )


def _connect(args: argparse.Namespace) -> tuple[VeracodeClient, str]:
    api_id, api_secret = resolve_veracode_credentials(profile=args.profile)
    base_url = detect_api_base(api_id, override_base=args.api_base)
    client = VeracodeClient(
        api_key_id=api_id,
        api_key_secret=api_secret,
        base_url=base_url,
        rate_limit_rps=args.rate_limit,
        ca_cert=args.ca_cert,
    )
    return client, base_url


def _check_identity(client: VeracodeClient, base_url: str) -> str:
    try:
        principal = client.get_principal()
    except VeracodeAuthError as exc:
        print(
            f"Veracode authentication failed ({base_url}): {exc}. "
            "Check the API ID/key, the --profile section and the account's API roles.",
            file=sys.stderr,
        )
        return f"authentication failed: {exc}"
    except VeracodeApiError as exc:
        print(f"Veracode connectivity check failed ({base_url}): {exc}", file=sys.stderr)
        return f"connectivity check failed: {exc}"
    print(f"Veracode Identity : {describe_principal(principal)}")
    return ""


def _names_missing(requested: list[str], apps: list[dict[str, Any]]) -> list[str]:
    found = {str(((a.get("profile") or {}).get("name")) or "").strip().lower() for a in apps}
    return [n for n in requested if n.lower() not in found]


def _apps_by_guid(client: VeracodeClient, guids: list[str], missing: list[str]) -> list[dict[str, Any]]:
    apps: list[dict[str, Any]] = []
    for guid in guids:
        try:
            apps.append(client.get_application(guid))
        except VeracodeApiError as exc:
            if exc.status_code != 404:
                raise
            missing.append(guid)
    return apps


def select_applications(
    client: VeracodeClient, args: argparse.Namespace, prepared: Prepared
) -> tuple[list[dict[str, Any]], list[str]]:
    missing: list[str] = []
    if args.app_guid:
        apps = _apps_by_guid(client, [args.app_guid], missing)
    elif args.apps_file or getattr(args, "app", None):
        apps = _apps_by_guid(client, prepared.file_guids, missing)
        if prepared.file_names:
            named = client.list_applications(app_names=prepared.file_names, page_size=args.page_size)
            missing.extend(_names_missing(prepared.file_names, named))
            apps.extend(named)
    else:
        apps = client.list_applications(app_names=args.app_name, page_size=args.page_size)
        if args.app_name:
            missing.extend(_names_missing(args.app_name, apps))
    unique: dict[str, dict[str, Any]] = {}
    for app in apps:
        unique.setdefault(str(app.get("guid") or "").lower(), app)
    ordered = sorted(
        unique.values(),
        key=lambda a: (str(((a.get("profile") or {}).get("name")) or "").lower(), str(a.get("guid") or "")),
    )
    if args.max_apps is not None:
        ordered = ordered[: args.max_apps]
    return ordered, missing


def _print_header(args: argparse.Namespace, prepared: Prepared, base_url: str, app_count: Optional[int]) -> None:
    config = prepared.config
    mode_label = f"{config.mode} (dry-run preview)" if (config.dry_run and config.mode != "dry-run") else config.mode
    print(f"Veracode API Base : {base_url}")
    if prepared.from_plan is not None:
        print(f"Mode              : {mode_label} (from reviewed plan: {prepared.from_plan})")
    else:
        print(f"Mode              : {mode_label} (mitigation action: {config.mitigation_action})")
        print(f"Applications      : {app_count}")
        cpes = prepared.rules.cpe_prefixes
        print(f"Red Hat CPEs      : {', '.join(cpes) if cpes else 'AUTO (SBOM + per-app detection + exact Red Hat PURLs)'}")
        print(f"SBOM Detection    : {'enabled' if config.use_sbom else 'disabled (--no-sbom)'}")
        bundled = (
            "disabled (--redhat-jars-only)"
            if config.redhat_jars_only
            else "report-only unless matched by --rules (VEX/OSV apply to Red Hat builds only)"
        )
        print(f"Bundled JARs      : {bundled}")
        print(f"Offline Evidence  : {args.offline}")


def _print_summary(summary: Optional[RunSummary], paths: dict[str, Path], missing: list[str]) -> None:
    if summary is None:
        return
    print("\nRun Summary")
    status = summary.status if not missing or summary.status != "COMPLETE" else "INCOMPLETE"
    print(f"  Status               : {status}" + (f" ({summary.detail})" if summary.detail else ""))
    print(f"  Apps Processed       : {summary.apps_processed}")
    if missing:
        print(f"  Apps Not Found       : {len(missing)}")
    print(f"  Total SCA Findings   : {summary.total_sca_findings}")
    print(f"  Evaluated Findings   : {summary.evaluated_findings}")
    print(f"  Red Hat JAR Findings : {summary.redhat_jar_findings}")
    print(f"  Matched Findings     : {summary.matched_findings}")
    print(f"  Evidence Unavailable : {summary.evidence_unavailable}")
    print(f"  Evaluation Errors    : {summary.evaluation_errors}")
    print(f"  Planned Actions      : {summary.planned_mutations}")
    print(f"  POSTs Sent           : {summary.post_attempts}")
    print(f"  Applied Mutations    : {summary.applied_mutations}")
    print(f"  Failed Mutations     : {summary.failed_mutations} ({summary.unknown_outcome_mutations} with unknown outcome)")
    print(f"  Not Attempted        : {summary.not_attempted}")
    print(f"  Skipped Findings     : {summary.skipped_findings}")
    print(f"  Context Failures     : {summary.context_failures}")
    if summary.ledger_errors:
        print("  Comment Ledger       : NOT UPDATED (see warning above)")
    print(f"  Report CSV           : {paths.get('csv', '')}")
    print(f"  Action Plan JSON     : {paths.get('plan', '')}")
    print(f"  Reconciliation CSV   : {paths.get('recon', '')}")


def _make_triager(
    args: argparse.Namespace, prepared: Prepared, client: VeracodeClient
) -> RedHatMavenScaTriager:
    cache = DiskJsonCache(prepared.cache_dir, ttl_seconds=args.cache_ttl)
    resolver = EvidenceResolver(
        rules=prepared.rules,
        cache=cache,
        offline=args.offline,
        ca_cert=args.ca_cert,
        use_legacy_vex=not args.no_legacy_vex,
    )
    try:
        triager = RedHatMavenScaTriager(client, resolver, prepared.config)
    except LedgerError as exc:
        raise UsageError(f"{exc}; fix or delete the file (comment mode relies on it to avoid duplicate comments)") from exc
    if prepared.config.mode == "comment":
        print(f"Comment Ledger    : {prepared.config.ledger_path} ({len(triager.ledger)} entries)")
    return triager


def _plan_filters_from_args(args: argparse.Namespace, prepared: Prepared) -> dict[str, Any]:
    filters: dict[str, Any] = {"app_guid_filter": args.app_guid, "app_guids_filter": None, "app_names_filter": None}
    if args.app_name:
        filters["app_names_filter"] = frozenset(n.lower() for n in args.app_name)
    elif args.apps_file or getattr(args, "app", None):
        if prepared.file_guids:
            filters["app_guids_filter"] = frozenset(g.lower() for g in prepared.file_guids)
        if prepared.file_names:
            filters["app_names_filter"] = frozenset(n.lower() for n in prepared.file_names)
    return filters


def _plan_apps_missing(args: argparse.Namespace, prepared: Prepared, plan: dict[str, Any]) -> list[str]:
    guids: set[str] = set()
    names: set[str] = set()
    for item in plan["actions"]:
        guid = str(item.get("app_guid") or "").strip()
        guids.add(guid.lower())
        names.add((str(item.get("app_name") or "").strip() or guid).lower())
    requested_guids = [args.app_guid] if args.app_guid else list(prepared.file_guids)
    requested_names = list(args.app_name or prepared.file_names)
    return [g for g in requested_guids if g.lower() not in guids] + [n for n in requested_names if n.lower() not in names]


def _execute(
    args: argparse.Namespace, prepared: Prepared, client: VeracodeClient, base_url: str, triager: RedHatMavenScaTriager
) -> Union[str, tuple[RunSummary, list[str]]]:
    if prepared.from_plan is not None:
        missing = _plan_apps_missing(args, prepared, load_plan(prepared.from_plan))
        if missing:
            print(f"Warning: requested application(s) not found in the plan: {', '.join(missing)}", file=sys.stderr)
        _print_header(args, prepared, base_url, None)
        summary, _, _ = triager.run_from_plan(
            input_plan_path=prepared.from_plan,
            output_csv=prepared.output_csv,
            plan_json=prepared.plan_json,
            recon_csv=prepared.recon_csv,
            **_plan_filters_from_args(args, prepared),
        )
        return summary, missing
    try:
        applications, missing = select_applications(client, args, prepared)
    except VeracodeApiError as exc:
        print(f"Failed to list applications: {exc}", file=sys.stderr)
        return str(exc)
    if missing:
        print(f"Warning: requested application(s) not found: {', '.join(missing)}", file=sys.stderr)
    _print_header(args, prepared, base_url, len(applications))
    summary, _, _ = triager.run(
        applications=applications,
        output_csv=prepared.output_csv,
        plan_json=prepared.plan_json,
        recon_csv=prepared.recon_csv,
    )
    return summary, missing


def _stopped(
    prepared: Prepared, triager: Optional[RedHatMavenScaTriager], context: str, detail: str, code: int
) -> int:
    if triager is not None and triager.last_summary is not None:
        _print_summary(triager.last_summary, triager.written_paths, [])
        return code
    paths = OutputPaths(csv=prepared.output_csv, plan=prepared.plan_json, recon=prepared.recon_csv)
    status = "INTERRUPTED" if code == 130 else "ABORTED"
    try:
        summary, written = write_failure_outputs(prepared.config, paths, context, status, detail)
    except OSError as exc:
        print(f"Warning: could not write the report files: {exc}", file=sys.stderr)
        return code
    _print_summary(summary, written, [])
    return code


def _run(args: argparse.Namespace, prepared: Prepared) -> int:
    try:
        client, base_url = _connect(args)
    except VeracodeAuthError as exc:
        print(f"Authentication error: {exc}", file=sys.stderr)
        return _stopped(prepared, None, "CREDENTIALS", str(exc), 1)
    except VeracodeRegionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    triager = _make_triager(args, prepared, client)
    try:
        identity_error = _check_identity(client, base_url)
        if identity_error:
            return _stopped(prepared, triager, "CONNECTIVITY", identity_error, 1)
        result = _execute(args, prepared, client, base_url, triager)
    except VeracodeAuthError as exc:
        print(f"Fatal authentication/permission error: {exc}", file=sys.stderr)
        return _stopped(prepared, triager, "RUN", str(exc), 1)
    except (KeyboardInterrupt, RunInterrupted):
        print("Interrupted by user; partial outputs written.", file=sys.stderr)
        return _stopped(prepared, triager, "RUN", "run interrupted by user", 130)
    except Exception as exc:
        print(f"Fatal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return _stopped(prepared, triager, "RUN", f"{type(exc).__name__}: {exc}", 1)
    if isinstance(result, str):
        return _stopped(prepared, triager, "APPLICATION_LIST", result, 1)
    summary, missing = result
    _print_summary(summary, triager.written_paths, missing)
    return 0 if summary.complete and not missing else 1


def _terminate(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


def _main(argv: Optional[list[str]]) -> int:
    args = build_parser().parse_args(argv)
    try:
        prepared = prepare(args)
        return _run(args, prepared)
    except UsageError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted by user.", file=sys.stderr)
        return 130


def main(argv: Optional[list[str]] = None) -> int:
    _configure_streams()
    try:
        previous = signal.signal(signal.SIGTERM, _terminate)
    except ValueError:
        previous = None
    try:
        return _main(argv)
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
