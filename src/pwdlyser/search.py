"""Dynamic credential search ported from Pwdlyser."""

from __future__ import annotations

from .models import Credential
from .utils import deleet_password, hashcat_mask


def search_credentials(
    credentials: list[Credential],
    query: str,
    mode: str = "password",
    variations: bool = False,
) -> list[tuple[str, str, str]]:
    """Search credentials by username or password, returning (user, pass, hashcat_mask)."""
    if not query:
        return []
    if mode not in ("password", "username"):
        raise ValueError(f"Unsupported search mode: {mode!r}")

    results: list[tuple[str, str, str]] = []
    query_lower = query.lower()

    for cred in credentials:
        matched = False
        if mode == "username":
            matched = query_lower in cred.username.lower()
        elif variations:
            matched = query_lower in deleet_password(cred.password).lower()
        else:
            matched = query in cred.password

        if matched:
            results.append((cred.username, cred.password, hashcat_mask(cred.password)))

    return results
