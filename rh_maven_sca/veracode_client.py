from __future__ import annotations

import configparser
import datetime as dt
import email.utils
import hashlib
import json
import os
import random
import re
import ssl
import string
import threading
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote, urlsplit

import requests
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError
from veracode_api_signing.exceptions import VeracodeAPISigningException, VeracodeCredentialsError
from veracode_api_signing.plugin_requests import RequestsAuthPluginVeracodeHMAC
from veracode_api_signing.regions import get_region_for_api_credential

from . import __version__
from .textfile import JSON_HOOKS, read_text

REGION_API_BASES: dict[str, str] = {
    "e": "https://api.veracode.eu",
    "f": "https://api.veracode.us",
    "g": "https://api.veracode.com",
}
REGION_NAME_BASES: dict[str, str] = {
    "eu": REGION_API_BASES["e"],
    "fedramp": REGION_API_BASES["f"],
    "global": REGION_API_BASES["g"],
}
PRINCIPAL_PATH = "/api/authn/v2/principal"
SELF_USER_PATH = "/api/authn/v2/users/self"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
USER_AGENT = f"Veracode-RedHat-Maven-SCA/{__version__}"
BULK_APP_LOOKUP_THRESHOLD = 5
RE_UUID = re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.IGNORECASE)

SCA_INVALID_PARAMS = frozenset({
    "include_annot",
    "violates_policy",
    "finding_category",
    "mitigated_after",
})

RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})
MAX_RETRY_AFTER = 300.0
CONNECT_TIMEOUT = 10
READ_TIMEOUT = 120
SLEEP_SLICE = 0.25
MAX_PAGES = 10_000


class VeracodeAuthError(RuntimeError):
    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class VeracodeApiError(RuntimeError):
    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class VeracodeWriteUnknownError(VeracodeApiError):
    pass


class VeracodeRegionError(ValueError):
    pass


class RunInterrupted(Exception):
    pass


class TokenBucketRateLimiter:
    def __init__(self, rate_per_sec: float) -> None:
        self.rate = max(rate_per_sec, 0.1)
        self.capacity = max(1.0, self.rate)
        self.tokens = self.capacity
        self.updated_at = time.monotonic()
        self.paused_until = 0.0
        self._lock = threading.Lock()

    def pause(self, seconds: float) -> None:
        with self._lock:
            target = time.monotonic() + max(0.0, seconds)
            if target > self.paused_until:
                self.paused_until = target

    def acquire(self, stop_event: Optional[threading.Event] = None) -> None:
        while True:
            if stop_event is not None and stop_event.is_set():
                raise RunInterrupted("Run interrupted")
            with self._lock:
                now = time.monotonic()
                if now < self.paused_until:
                    wait = self.paused_until - now
                else:
                    elapsed = now - self.updated_at
                    self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                    self.updated_at = now
                    if self.tokens >= 1.0:
                        self.tokens -= 1.0
                        return
                    wait = (1.0 - self.tokens) / self.rate
            time.sleep(min(wait, SLEEP_SLICE))


def parse_retry_after(header_value: Optional[str], default: float = 5.0) -> float:
    raw = (header_value or "").strip()
    if not raw:
        return default
    try:
        return max(0.0, float(raw))
    except ValueError:
        pass
    try:
        parsed_dt = email.utils.parsedate_to_datetime(raw)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=dt.timezone.utc)
        delta = (parsed_dt - dt.datetime.now(dt.timezone.utc)).total_seconds()
        return max(0.0, delta)
    except (TypeError, ValueError, OverflowError):
        return default


def _exception_chain(exc: BaseException) -> list[BaseException]:
    seen: set[int] = set()
    queue: list[BaseException] = [exc]
    out: list[BaseException] = []
    while queue:
        cur = queue.pop(0)
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        out.append(cur)
        linked: list[Any] = list(cur.args) + [getattr(cur, "reason", None), cur.__cause__, cur.__context__]
        queue.extend(item for item in linked if isinstance(item, BaseException))
    return out


def _is_transient_tls(exc: BaseException) -> bool:
    if any(isinstance(cur, ssl.SSLEOFError) for cur in _exception_chain(exc)):
        return True
    text = str(exc)
    return "UNEXPECTED_EOF_WHILE_READING" in text or "EOF occurred in violation" in text


def _nothing_sent(exc: BaseException) -> bool:
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return True
    if isinstance(exc, requests.exceptions.SSLError) or not isinstance(exc, requests.exceptions.ConnectionError):
        return False
    return any(isinstance(cur, (NewConnectionError, ConnectTimeoutError)) for cur in _exception_chain(exc))


def _backoff(attempt: int) -> float:
    return min(90.0, 1.5 * (2 ** (attempt - 1)) + random.uniform(0.0, 0.5))


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _name_queries(name: str) -> list[str]:
    encoded = quote(name, safe="")
    return [name] if encoded == name else [name, encoded]


def _app(app_guid: Any) -> str:
    if not isinstance(app_guid, str) or not RE_UUID.match(app_guid):
        raise VeracodeApiError(f"Invalid application GUID {repr(app_guid)[:80]}; not used in a request URL")
    return app_guid


def _credentials_file_error(exc: BaseException) -> str:
    if isinstance(exc, UnicodeDecodeError):
        return "it is not UTF-8 or UTF-16 text"
    if isinstance(exc, OSError):
        return f"{type(exc).__name__}: {exc.strerror or 'cannot read it'}"
    if isinstance(exc, configparser.MissingSectionHeaderError):
        return f"line {exc.lineno} comes before the first [profile] header"
    if isinstance(exc, configparser.DuplicateSectionError):
        return f"section [{exc.section}] appears twice (line {exc.lineno})"
    if isinstance(exc, configparser.DuplicateOptionError):
        return f"{exc.option} appears twice in [{exc.section}] (line {exc.lineno})"
    if isinstance(exc, configparser.ParsingError):
        lines = ", ".join(str(error[0]) for error in getattr(exc, "errors", []))
        return f"line {lines} is not a 'name = value' entry" if lines else "it is not an INI file"
    return f"{type(exc).__name__} while parsing it"


def _credential_shape(value: str) -> str:
    body = value.rsplit("-", 1)[-1]
    kind = "hex" if body and all(c in string.hexdigits for c in body) else "not hex"
    return f"{len(value)} characters, {kind}"


def _signing_error(api_key_id: str, api_key_secret: str) -> str:
    return (
        f"HMAC signing failed: the API key ID ({_credential_shape(api_key_id)}) or secret "
        f"({_credential_shape(api_key_secret)}) is malformed; expected a 32-character hex ID and a 128-character "
        "hex secret, each with or without its region prefix. Check for quotes, spaces or a truncated value"
    )


def _duration(seconds: float) -> str:
    if seconds >= 5400:
        return f"{seconds / 3600:.1f} hours"
    if seconds >= 90:
        return f"{seconds / 60:.0f} minutes"
    return f"{seconds:.0f} seconds"


def _clock_hint(date_header: Optional[str]) -> str:
    generic = "HMAC signatures expire after a few minutes, so also check that this computer's clock is correct"
    try:
        server_time = email.utils.parsedate_to_datetime(date_header or "")
    except (TypeError, ValueError, IndexError, OverflowError):
        return generic
    if server_time is None:
        return generic
    if server_time.tzinfo is None:
        server_time = server_time.replace(tzinfo=dt.timezone.utc)
    skew = (dt.datetime.now(dt.timezone.utc) - server_time).total_seconds()
    if abs(skew) < 60:
        return generic
    direction = "ahead of" if skew > 0 else "behind"
    return (
        f"this computer's clock is {_duration(abs(skew))} {direction} the Veracode server's clock and HMAC "
        "signatures expire after a few minutes: correct the clock and retry"
    )


def resolve_veracode_credentials(profile: str = "default") -> tuple[str, str]:
    api_id = (
        os.environ.get("VERACODE_API_KEY_ID")
        or os.environ.get("VERACODE_API_ID")
        or ""
    ).strip()
    api_secret = (
        os.environ.get("VERACODE_API_KEY_SECRET")
        or os.environ.get("VERACODE_API_KEY")
        or ""
    ).strip()
    if api_id and api_secret:
        return api_id, api_secret

    creds_path = Path.home() / ".veracode" / "credentials"
    if creds_path.is_file():
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(read_text(creds_path), source=str(creds_path))
        except (OSError, ValueError, configparser.Error) as exc:
            message = f"Cannot read the Veracode credentials file {creds_path}: {_credentials_file_error(exc)}"
            raise VeracodeAuthError(message) from None
        if parser.has_section(profile):
            api_id = parser.get(profile, "veracode_api_key_id", fallback="").strip()
            api_secret = parser.get(profile, "veracode_api_key_secret", fallback="").strip()
            if api_id and api_secret:
                return api_id, api_secret
    raise VeracodeAuthError(
        f"Veracode credentials not found in env vars or {creds_path} [{profile}]."
    )


def _checked_base(base: str, source: str) -> str:
    value = base.strip().rstrip("/")
    parts = urlsplit(value)
    host = parts.hostname or ""
    secure = parts.scheme == "https" or (parts.scheme == "http" and host in LOOPBACK_HOSTS)
    if not secure or not host or parts.query or parts.fragment:
        raise VeracodeRegionError(
            f"{source} must be an https:// URL such as https://api.veracode.com, got {base!r}"
        )
    return value


def detect_api_base(api_key_id: str, override_base: Optional[str] = None) -> str:
    if override_base:
        return _checked_base(override_base, "--api-base")
    env_base = os.environ.get("VERACODE_API_BASE", "").strip()
    if env_base:
        return _checked_base(env_base, "VERACODE_API_BASE")
    try:
        region = get_region_for_api_credential(api_key_id)
    except VeracodeCredentialsError:
        region = ""
    base = REGION_NAME_BASES.get(region)
    if not base:
        raise VeracodeRegionError(
            "The Veracode API key ID prefix does not map to a known Veracode region; "
            "check the key ID or set --api-base / VERACODE_API_BASE."
        )
    return base


class VeracodeClient:
    def __init__(
        self,
        api_key_id: str,
        api_key_secret: str,
        base_url: str,
        rate_limit_rps: float = 3.5,
        max_attempts: int = 6,
        ca_cert: Optional[str] = None,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._api_key_id = api_key_id
        self._api_key_secret = api_key_secret
        self.rate_limiter = TokenBucketRateLimiter(rate_limit_rps)
        self.max_attempts = max(1, max_attempts)
        self.verify: bool | str = ca_cert if ca_cert else True
        self._injected_session = session
        self._thread_local = threading.local()
        self.stop_event = threading.Event()

    def _get_session(self) -> requests.Session:
        if self._injected_session is not None:
            return self._injected_session
        sess = getattr(self._thread_local, "session", None)
        if sess is None:
            sess = requests.Session()
            sess.auth = RequestsAuthPluginVeracodeHMAC(
                api_key_id=self._api_key_id,
                api_key_secret=self._api_key_secret,
            )
            sess.headers.update({
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            })
            self._thread_local.session = sess
        return sess

    def _pause(self, seconds: float) -> None:
        remaining = max(0.0, seconds)
        while True:
            if self.stop_event.is_set():
                raise RunInterrupted("Run interrupted")
            if remaining <= 0:
                return
            step = min(remaining, SLEEP_SLICE)
            time.sleep(step)
            remaining -= step

    @staticmethod
    def _retry_exception(exc: requests.RequestException, is_write: bool) -> bool:
        if is_write:
            return _nothing_sent(exc)
        if isinstance(exc, requests.exceptions.SSLError):
            return _is_transient_tls(exc)
        return True

    def _retry_wait(self, resp: requests.Response, attempt: int, path: str) -> float:
        if resp.status_code != 429:
            return _backoff(attempt)
        retry_after = parse_retry_after(resp.headers.get("Retry-After"))
        if retry_after > MAX_RETRY_AFTER:
            raise VeracodeApiError(
                f"Retry-After ({retry_after}s) exceeds cap on {path}",
                status_code=429,
            )
        self.rate_limiter.pause(retry_after)
        return retry_after

    @staticmethod
    def _decode(resp: requests.Response, method: str, path: str, is_write: bool = False) -> dict[str, Any]:
        if not resp.content:
            if is_write:
                return {}
            raise VeracodeApiError(f"Empty response (HTTP {resp.status_code}) on {method} {path}",
                                   status_code=resp.status_code)
        error_cls = VeracodeWriteUnknownError if is_write else VeracodeApiError
        unknown = "; the write may have been applied" if is_write else ""
        try:
            payload = resp.json(**JSON_HOOKS)
        except (ValueError, RecursionError) as exc:
            ctype = resp.headers.get("Content-Type", "unknown")
            raise error_cls(
                f"Non-JSON response (HTTP {resp.status_code}, Content-Type {ctype}) on {method} {path}{unknown}",
                status_code=resp.status_code,
            ) from exc
        if not isinstance(payload, dict):
            raise error_cls(
                f"Unexpected JSON {type(payload).__name__} (expected an object) on {method} {path}{unknown}",
                status_code=resp.status_code,
            )
        return payload

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[dict[str, Any]] = None,
        allow_404: bool = False,
    ) -> Optional[dict[str, Any]]:
        url = f"{self.base_url}{path}"
        headers = {"Content-Type": "application/json"} if json_body is not None else None
        is_write = method.upper() != "GET"
        last_error = ""

        for attempt in range(1, self.max_attempts + 1):
            self.rate_limiter.acquire(self.stop_event)
            session = self._get_session()
            try:
                resp = session.request(
                    method=method,
                    url=url,
                    params=params,
                    json=json_body,
                    headers=headers,
                    timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
                    verify=self.verify,
                    allow_redirects=not is_write,
                )
            except VeracodeAPISigningException:
                raise VeracodeAuthError(_signing_error(self._api_key_id, self._api_key_secret)) from None
            except requests.RequestException as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if self._retry_exception(exc, is_write) and attempt < self.max_attempts:
                    self._pause(_backoff(attempt))
                    continue
                if is_write and not _nothing_sent(exc):
                    raise VeracodeWriteUnknownError(
                        f"{method} {path} outcome unknown, it may have been applied: {last_error}"
                    ) from exc
                raise VeracodeApiError(f"Request failed calling {path}: {last_error}") from exc

            status = resp.status_code
            if status in (401, 403):
                detail = f"HTTP {status} on {method} {path}: {resp.text[:400]}"
                if status == 401:
                    detail = f"{detail}; {_clock_hint(resp.headers.get('Date'))}"
                raise VeracodeAuthError(detail, status_code=status)
            if status == 404 and allow_404:
                return None
            if status in RETRYABLE_STATUS:
                last_error = f"HTTP {status}: {resp.text[:300]}"
                if is_write and status != 429:
                    error_cls = VeracodeWriteUnknownError if status >= 500 else VeracodeApiError
                    raise error_cls(
                        f"HTTP {status} on {method} {path} (not retried, it may have been applied): {resp.text[:300]}",
                        status_code=status,
                    )
                wait = self._retry_wait(resp, attempt, path)
                if attempt < self.max_attempts:
                    self._pause(wait)
                    continue
                raise VeracodeApiError(
                    f"Retries exhausted on {method} {path}: {last_error}",
                    status_code=status,
                )
            if status >= 400:
                raise VeracodeApiError(
                    f"HTTP {status} on {method} {path}: {resp.text[:500]}",
                    status_code=status,
                )
            if status >= 300:
                target = (resp.headers.get("Location") or "no Location header")[:200]
                if is_write:
                    raise VeracodeWriteUnknownError(
                        f"HTTP {status} redirect ({target}) on {method} {path} was not followed; "
                        "the write may have been applied",
                        status_code=status,
                    )
                raise VeracodeApiError(f"HTTP {status} redirect ({target}) on {method} {path}", status_code=status)
            return self._decode(resp, method, path, is_write)

        raise VeracodeApiError(f"Request failed on {method} {path}: {last_error}")

    def get_principal(self) -> dict[str, Any]:
        payload = self._request("GET", PRINCIPAL_PATH, allow_404=True)
        if payload is None:
            payload = self._request("GET", SELF_USER_PATH)
        return payload or {}

    def healthcheck(self) -> bool:
        self.get_principal()
        return True

    def _get_paginated(
        self,
        path: str,
        embedded_key: str,
        params: Optional[dict[str, Any]] = None,
        page_size: int = 500,
        allow_404: bool = False,
    ) -> tuple[list[dict[str, Any]], int, bool]:
        query = dict(params or {})
        query["size"] = min(max(page_size, 1), 500)
        page = 0
        items: list[dict[str, Any]] = []
        expected_total = 0
        seen_pages: set[str] = set()
        seen_items: set[str] = set()

        while page < MAX_PAGES:
            query["page"] = page
            payload = self._request("GET", path, params=query, allow_404=allow_404)
            if payload is None:
                return [], 0, True
            page_info = payload.get("page")
            embedded = payload.get("_embedded")
            if page == 0 and not isinstance(page_info, dict) and not isinstance(embedded, dict):
                raise VeracodeApiError(f"Response on {path} has neither a 'page' nor an '_embedded' block")
            if not isinstance(page_info, dict):
                page_info = {}
            if page == 0:
                expected_total = _as_int(page_info.get("total_elements"))
            elif "number" in page_info and _as_int(page_info.get("number"), -1) != page:
                raise VeracodeApiError(
                    f"Pagination returned page {page_info.get('number')} when page {page} was requested on {path}"
                )
            batch = (embedded if isinstance(embedded, dict) else {}).get(embedded_key) or []
            if not isinstance(batch, list):
                raise VeracodeApiError(f"Response on {path} has a non-list _embedded.{embedded_key}")
            if not batch:
                break
            signature = _digest(batch)
            if signature in seen_pages:
                raise VeracodeApiError(f"Pagination returned a repeated page (page {page}) on {path}")
            seen_pages.add(signature)
            for item in batch:
                key = _digest(item)
                if isinstance(item, dict) and key not in seen_items:
                    seen_items.add(key)
                    items.append(item)
            total_pages = _as_int(page_info.get("total_pages"), 1)
            if page + 1 >= total_pages or total_pages == 0:
                break
            page += 1

        return items, expected_total, False

    def _get_all(
        self,
        path: str,
        embedded_key: str,
        params: Optional[dict[str, Any]] = None,
        page_size: int = 500,
        allow_404: bool = False,
    ) -> list[dict[str, Any]]:
        items, expected, _ = self._get_paginated(path, embedded_key, params=params, page_size=page_size,
                                                 allow_404=allow_404)
        if len(items) != expected:
            raise VeracodeApiError(
                f"{path} returned {len(items)} distinct {embedded_key} but reported {expected}; "
                "the list changed while it was read, re-run"
            )
        return items

    def get_application(self, app_guid: str) -> dict[str, Any]:
        payload = self._request("GET", f"/appsec/v1/applications/{_app(app_guid)}")
        if not payload:
            raise VeracodeApiError(f"Application not found: {app_guid}", status_code=404)
        return payload

    def list_applications(
        self,
        app_names: Optional[list[str]] = None,
        max_apps: Optional[int] = None,
        page_size: int = 500,
    ) -> list[dict[str, Any]]:
        if app_names:
            found: dict[str, dict[str, Any]] = {}
            wanted = {name.strip().lower(): name.strip() for name in app_names if name.strip()}
            if len(wanted) > BULK_APP_LOOKUP_THRESHOLD:
                for app in self._get_all("/appsec/v1/applications", "applications", page_size=page_size):
                    profile_name = ((app.get("profile") or {}).get("name") or "").strip()
                    if profile_name.lower() in wanted:
                        found[app["guid"]] = app
            else:
                for original_name in wanted.values():
                    matched_for_name = False
                    for query_name in _name_queries(original_name):
                        apps = self._get_all(
                            "/appsec/v1/applications",
                            "applications",
                            params={"name": query_name},
                            page_size=page_size,
                        )
                        for app in apps:
                            profile_name = ((app.get("profile") or {}).get("name") or "").strip()
                            if profile_name.lower() in wanted:
                                found[app["guid"]] = app
                            if profile_name.lower() == original_name.lower():
                                matched_for_name = True
                        if matched_for_name:
                            break
            result = list(found.values())
        else:
            result = self._get_all(
                "/appsec/v1/applications",
                "applications",
                page_size=page_size,
            )

        result.sort(key=lambda a: (((a.get("profile") or {}).get("name") or "").lower(), str(a.get("guid") or "")))
        if max_apps is not None:
            result = result[:max_apps]
        return result

    def list_sandboxes(self, app_guid: str, page_size: int = 500) -> list[dict[str, Any]]:
        return self._get_all(
            f"/appsec/v1/applications/{_app(app_guid)}/sandboxes",
            "sandboxes",
            page_size=page_size,
            allow_404=True,
        )

    def list_sca_findings(
        self,
        app_guid: str,
        sandbox_guid: Optional[str] = None,
        severity_gte: Optional[int] = None,
        page_size: int = 500,
    ) -> tuple[list[dict[str, Any]], int, bool]:
        params: dict[str, Any] = {"scan_type": "SCA", "sca_scan_mode": "UPLOAD"}
        if sandbox_guid:
            params["context"] = sandbox_guid
        if severity_gte is not None:
            params["severity_gte"] = severity_gte
        params = {k: v for k, v in params.items() if k not in SCA_INVALID_PARAMS}
        return self._get_paginated(
            f"/appsec/v2/applications/{_app(app_guid)}/findings",
            "findings",
            params=params,
            page_size=page_size,
            allow_404=True,
        )

    def get_application_sbom_cyclonedx(self, app_guid: str) -> Optional[dict[str, Any]]:
        return self._request(
            "GET",
            f"/srcclr/sbom/v1/targets/{_app(app_guid)}/cyclonedx",
            params={"type": "application", "vulnerability": "false"},
            allow_404=True,
        )

    def get_sca_annotations(self, app_guid: str) -> dict[str, list[dict[str, Any]]]:
        payload = self._request(
            "GET",
            f"/srcclr/v3/applications/{_app(app_guid)}/sca_annotations",
            params={"annotation_type": "VULNERABILITY"},
            allow_404=True,
        )
        result: dict[str, list[dict[str, Any]]] = {}
        for key in ("proposed_annotations", "approved_annotations", "rejected_annotations"):
            value = (payload or {}).get(key) or []
            if not isinstance(value, list):
                raise VeracodeApiError(f"Unexpected {key} shape on GET sca_annotations for {app_guid}")
            result[key] = value
        return result

    def create_sca_annotations(
        self,
        app_guid: str,
        action: str,
        comment: str,
        targets: list[dict[str, str]],
    ) -> dict[str, Any]:
        body = {
            "action": action,
            "comment": comment,
            "annotation_type": "VULNERABILITY",
            "annotations": targets,
        }
        result = self._request(
            "POST",
            f"/srcclr/v3/applications/{_app(app_guid)}/sca_annotations",
            json_body=body,
        )
        return result or {}
