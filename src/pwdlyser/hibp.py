"""HaveIBeenPwned Passwords k-anonymity API client."""

from __future__ import annotations

import urllib.error
import urllib.request
from typing import Callable

from .utils import sha1_hash

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = "Pwnage-Checker-Python-Pwdlyser"

try:
    import requests as _requests
except ImportError:  # pragma: no cover - fallback when requests is absent
    _requests = None


class HibpError(RuntimeError):
    """Raised when the HaveIBeenPwned range API fails."""


def default_http_get(url: str, timeout: float = 4.0) -> str:
    """Perform an HTTP GET using requests if available, else urllib."""
    headers = {"User-Agent": USER_AGENT}
    if _requests is not None:
        try:
            resp = _requests.get(url, headers=headers, timeout=timeout)
            resp.raise_for_status()
            return resp.text
        except _requests.RequestException as exc:
            raise HibpError(str(exc)) from exc

    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise HibpError(str(exc)) from exc


class HibpClient:
    """Cached k-anonymity client for the HaveIBeenPwned range API."""

    def __init__(
        self,
        timeout: float = 4.0,
        fetcher: Callable[[str, float], str] | None = None,
    ) -> None:
        self.timeout = timeout
        self._fetcher = fetcher or default_http_get
        self._cache: dict[str, dict[str, int]] = {}

    def check_connectivity(self) -> None:
        """Verify reachability of the HIBP API with a fixed prefix probe."""
        self.fetch_prefix("ABCDE")

    def fetch_prefix(self, prefix5: str) -> dict[str, int]:
        """Return {lowercase_suffix: count} for a 5-char SHA-1 hex prefix."""
        key = prefix5.upper()
        if key in self._cache:
            return self._cache[key]

        body = self._fetcher(HIBP_RANGE_URL.format(prefix=key), self.timeout)
        suffix_map: dict[str, int] = {}
        for line in body.replace("\r\n", "\n").splitlines():
            if ":" not in line:
                continue
            suffix_part, count_part = line.split(":", 1)
            try:
                suffix_map[suffix_part.strip().lower()] = int(count_part.strip())
            except ValueError:
                continue
        self._cache[key] = suffix_map
        return suffix_map

    def check_password(self, password: str) -> int:
        """Return breach occurrence count for password (0 if not found)."""
        digest = sha1_hash(password).lower()
        prefix, suffix = digest[:5], digest[5:]
        suffix_map = self.fetch_prefix(prefix)
        return suffix_map.get(suffix, 0)
