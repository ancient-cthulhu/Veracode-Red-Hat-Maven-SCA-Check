from __future__ import annotations

import configparser
import datetime as dt
import email.utils
import os
import random
import ssl
import threading
import time
from pathlib import Path
from typing import Any, Optional

import requests
from veracode_api_signing.exceptions import VeracodeAPISigningException
from veracode_api_signing.plugin_requests import RequestsAuthPluginVeracodeHMAC

REGION_API_BASES: dict[str, str] = {
    "e": "https://api.veracode.eu",
    "f": "https://api.veracode.us",
    "g": "https://api.veracode.com",
}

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


class VeracodeAuthError(RuntimeError):
    pass


class VeracodeApiError(RuntimeError):
    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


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

    def acquire(self) -> None:
        while True:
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
            time.sleep(min(wait, 1.0))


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


def _is_transient_tls(exc: BaseException) -> bool:
    cur: Optional[BaseException] = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, ssl.SSLEOFError):
            return True
        cur = cur.__cause__ or cur.__context__
    text = str(exc)
    return "UNEXPECTED_EOF_WHILE_READING" in text or "EOF occurred in violation" in text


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
        parser = configparser.ConfigParser()
        parser.read(creds_path, encoding="utf-8")
        if parser.has_section(profile):
            api_id = parser.get(profile, "veracode_api_key_id", fallback="").strip()
            api_secret = parser.get(profile, "veracode_api_key_secret", fallback="").strip()
            if api_id and api_secret:
                return api_id, api_secret
    raise VeracodeAuthError(
        f"Veracode credentials not found in env vars or {creds_path} [{profile}]."
    )


def detect_api_base(api_key_id: str, override_base: Optional[str] = None) -> str:
    if override_base:
        return override_base.rstrip("/")
    env_base = os.environ.get("VERACODE_API_BASE", "").strip()
    if env_base:
        return env_base.rstrip("/")
    if "-" in api_key_id:
        prefix = api_key_id.split("-", 1)[0]
        if len(prefix) >= 7:
            region_char = prefix[6].lower()
            if region_char in REGION_API_BASES:
                return REGION_API_BASES[region_char]
    return "https://api.veracode.com"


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
                "User-Agent": "Veracode-RedHat-Maven-SCA/1.0",
            })
            self._thread_local.session = sess
        return sess

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[dict[str, Any]] = None,
        allow_404: bool = False,
        allow_403: bool = False,
    ) -> Optional[dict[str, Any]]:
        url = f"{self.base_url}{path}"
        headers = {"Content-Type": "application/json"} if json_body is not None else None
        last_error: Optional[str] = None

        for attempt in range(1, self.max_attempts + 1):
            self.rate_limiter.acquire()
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
                )
            except VeracodeAPISigningException as exc:
                raise VeracodeAuthError(f"HMAC signing failed: {exc}") from exc
            except requests.exceptions.SSLError as exc:
                if _is_transient_tls(exc) and attempt < self.max_attempts:
                    time.sleep(min(90.0, 1.5 * (2 ** (attempt - 1)) + random.uniform(0.0, 0.5)))
                    continue
                raise VeracodeApiError(f"TLS error calling {path}: {exc}") from exc
            except requests.RequestException as exc:
                last_error = str(exc)
                if attempt < self.max_attempts:
                    time.sleep(min(90.0, 1.5 * (2 ** (attempt - 1)) + random.uniform(0.0, 0.5)))
                    continue
                raise VeracodeApiError(f"Request failed calling {path}: {last_error}") from exc

            if resp.status_code == 403 and allow_403:
                return None
            if resp.status_code in (401, 403):
                raise VeracodeAuthError(
                    f"HTTP {resp.status_code} on {method} {path}: {resp.text[:400]}"
                )
            if resp.status_code == 404 and allow_404:
                return None
            if resp.status_code in RETRYABLE_STATUS:
                last_error = f"HTTP {resp.status_code}: {resp.text[:300]}"
                if resp.status_code == 429:
                    retry_after = parse_retry_after(resp.headers.get("Retry-After"))
                    if retry_after > MAX_RETRY_AFTER:
                        raise VeracodeApiError(
                            f"Retry-After ({retry_after}s) exceeds cap on {path}",
                            status_code=429,
                        )
                    self.rate_limiter.pause(retry_after)
                    wait = retry_after
                else:
                    wait = min(90.0, 1.5 * (2 ** (attempt - 1)) + random.uniform(0.0, 0.5))
                if attempt < self.max_attempts:
                    time.sleep(wait)
                    continue
                raise VeracodeApiError(
                    f"Retries exhausted on {method} {path}: {last_error}",
                    status_code=resp.status_code,
                )
            if resp.status_code >= 400:
                raise VeracodeApiError(
                    f"HTTP {resp.status_code} on {method} {path}: {resp.text[:500]}",
                    status_code=resp.status_code,
                )
            if not resp.content:
                return {}
            return resp.json()

        raise VeracodeApiError(f"Request failed on {method} {path}: {last_error}")

    def healthcheck(self) -> bool:
        self._request("GET", "/healthcheck/status")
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
        saw_404 = False

        while page < 10_000:
            query["page"] = page
            payload = self._request("GET", path, params=query, allow_404=allow_404)
            if payload is None:
                saw_404 = True
                return [], 0, True
            page_info = payload.get("page") or {}
            if page == 0:
                expected_total = int(page_info.get("total_elements", 0))
            batch = (payload.get("_embedded") or {}).get(embedded_key) or []
            if not batch:
                break
            items.extend(batch)
            total_pages = int(page_info.get("total_pages", 1))
            if page + 1 >= total_pages or total_pages == 0:
                break
            page += 1

        return items, expected_total, saw_404

    def get_application(self, app_guid: str) -> dict[str, Any]:
        payload = self._request("GET", f"/appsec/v1/applications/{app_guid}")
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
            for original_name in wanted.values():
                apps, _, _ = self._get_paginated(
                    "/appsec/v1/applications",
                    "applications",
                    params={"name": original_name},
                    page_size=page_size,
                )
                for app in apps:
                    profile_name = ((app.get("profile") or {}).get("name") or "").strip()
                    if profile_name.lower() in wanted:
                        found[app["guid"]] = app
            result = list(found.values())
        else:
            result, _, _ = self._get_paginated(
                "/appsec/v1/applications",
                "applications",
                page_size=page_size,
            )

        result.sort(key=lambda a: ((a.get("profile") or {}).get("name") or "").lower())
        if max_apps is not None:
            result = result[:max_apps]
        return result

    def list_sandboxes(self, app_guid: str, page_size: int = 500) -> list[dict[str, Any]]:
        sandboxes, _, _ = self._get_paginated(
            f"/appsec/v1/applications/{app_guid}/sandboxes",
            "sandboxes",
            page_size=page_size,
            allow_404=True,
        )
        return sandboxes

    def list_sca_findings(
        self,
        app_guid: str,
        sandbox_guid: Optional[str] = None,
        severity_gte: Optional[int] = None,
        page_size: int = 500,
    ) -> tuple[list[dict[str, Any]], int, bool]:
        params: dict[str, Any] = {"scan_type": "SCA"}
        if sandbox_guid:
            params["context"] = sandbox_guid
        if severity_gte is not None:
            params["severity_gte"] = severity_gte
        params = {k: v for k, v in params.items() if k not in SCA_INVALID_PARAMS}
        return self._get_paginated(
            f"/appsec/v2/applications/{app_guid}/findings",
            "findings",
            params=params,
            page_size=page_size,
            allow_404=True,
        )

    def get_application_sbom_cyclonedx(self, app_guid: str) -> Optional[dict[str, Any]]:
        return self._request(
            "GET",
            f"/srcclr/sbom/v1/targets/{app_guid}/cyclonedx",
            params={"type": "application", "vulnerability": "false"},
            allow_404=True,
            allow_403=True,
        )

    def get_sca_annotations(self, app_guid: str) -> dict[str, list[dict[str, Any]]]:
        payload = self._request(
            "GET",
            f"/srcclr/v3/applications/{app_guid}/sca_annotations",
            params={"annotation_type": "VULNERABILITY"},
            allow_404=True,
        )
        if not payload:
            return {
                "proposed_annotations": [],
                "approved_annotations": [],
                "rejected_annotations": [],
            }
        return {
            "proposed_annotations": payload.get("proposed_annotations") or [],
            "approved_annotations": payload.get("approved_annotations") or [],
            "rejected_annotations": payload.get("rejected_annotations") or [],
        }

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
            f"/srcclr/v3/applications/{app_guid}/sca_annotations",
            json_body=body,
        )
        return result or {}
