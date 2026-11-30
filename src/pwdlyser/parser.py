"""Input credential parsing, Hashcat $HEX[...] decoding, and AD CSV helpers."""

from __future__ import annotations

from collections import defaultdict
import csv
from pathlib import Path
import re
from typing import Iterable

from .models import (
    ADUserRecord,
    CrackingCorrelation,
    Credential,
    SecretsdumpEntry,
)
from .utils import is_history_account, match_admin_pattern, strip_domain

EMPTY_LM_HASH = "aad3b435b51404eeaad3b435b51404ee"
EMPTY_NT_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"
_HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")


def decode_hex_password(value: str) -> str:
    """Decode Hashcat $HEX[...] encoded passwords using ISO-8859-1."""
    if len(value) > 4 and value.startswith("$HEX[") and "]" in value:
        inner = value.split("[", 1)[1].split("]", 1)[0]
        try:
            return bytes.fromhex(inner).decode("iso-8859-1")
        except ValueError:
            return value
    return value


def parse_credentials_lines(
    lines: Iterable[str],
    input_format: str = "user-pass",
    ad_users: list[ADUserRecord] | None = None,
    enabled_only: bool = False,
) -> list[Credential]:
    """Parse credential lines in 'user-pass' or 'user-hash-pass' format."""
    if input_format not in ("user-pass", "user-hash-pass"):
        raise ValueError(f"Unsupported input_format: {input_format!r}")

    enabled_lookup: set[str] | None = None
    if enabled_only:
        if not ad_users:
            raise ValueError("enabled_only requires non-empty ad_users data.")
        enabled_lookup = {
            u.username.lower() for u in ad_users if u.account_status.lower() == "enabled"
        }

    delimit_hash = input_format == "user-hash-pass"
    credentials: list[Credential] = []

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line:
            continue

        if delimit_hash:
            parts = line.split(":", 2)
            if len(parts) < 3:
                raise ValueError(
                    f"Unable to split username:hash:password from line: {line!r}"
                )
            username, password = parts[0], parts[2]
        else:
            parts = line.split(":", 1)
            if len(parts) < 2:
                raise ValueError(
                    f"Unable to split username:password from line: {line!r}"
                )
            username, password = parts[0], parts[1]

        if not username:
            continue

        password = decode_hex_password(password)

        if enabled_lookup is not None:
            short_user = strip_domain(username).lower()
            if short_user not in enabled_lookup:
                continue

        credentials.append(Credential(username=username, password=password))

    return credentials


def load_credentials_file(
    path: str | Path,
    input_format: str = "user-pass",
    ad_users: list[ADUserRecord] | None = None,
    enabled_only: bool = False,
) -> list[Credential]:
    """Read and parse a credential file encoded as ISO-8859-1."""
    file_path = Path(path)
    content = file_path.read_text(encoding="iso-8859-1")
    return parse_credentials_lines(
        content.splitlines(),
        input_format=input_format,
        ad_users=ad_users,
        enabled_only=enabled_only,
    )


def load_ad_users_csv(path: str | Path) -> list[ADUserRecord]:
    """Load AD user records from a CSV or plain username list file."""
    file_path = Path(path)
    records: list[ADUserRecord] = []
    with file_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        for row in reader:
            if not row or not row[0].strip():
                continue
            if row[0].strip() == "Username" and len(row) > 1 and row[1].strip() == "Last Logon":
                continue
            if len(row) >= 5:
                records.append(
                    ADUserRecord(
                        username=row[0].strip(),
                        last_logon=_safe_int(row[1]),
                        days_since_last_set=_safe_int(row[2]),
                        account_status=row[3].strip(),
                        description=row[4].strip(),
                        cracked=False,
                    )
                )
            else:
                records.append(ADUserRecord(username=row[0].strip()))
    return records


def save_ad_users_csv(path: str | Path, ad_users: list[ADUserRecord]) -> None:
    """Save AD user records to CSV matching Pwdlyser's LoadDomainData schema."""
    file_path = Path(path)
    with file_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "Username",
                "Last Logon",
                "Days Since Last Set",
                "Account Status",
                "Description",
                "Cracked",
            ]
        )
        for user in ad_users:
            writer.writerow(
                [
                    user.username,
                    user.last_logon,
                    user.days_since_last_set,
                    user.account_status,
                    user.description,
                    str(user.cracked).lower(),
                ]
            )


def mark_cracked_ad_users(
    ad_users: list[ADUserRecord], credentials: list[Credential]
) -> None:
    """Update ADUserRecord.cracked flags in-place from parsed credentials."""
    cracked_names = {strip_domain(c.username).lower() for c in credentials}
    for user in ad_users:
        if user.username.lower() in cracked_names:
            user.cracked = True


def load_list_file(path: str | Path) -> list[str]:
    """Load non-empty lines from a text file (for admins, companies, basewords)."""
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    return [line.strip() for line in lines if line.strip()]


def _safe_int(value: str) -> int:
    try:
        return int(value.strip())
    except ValueError:
        return 0


def parse_secretsdump_lines(
    lines: Iterable[str],
    ad_users: list[ADUserRecord] | None = None,
    enabled_only: bool = False,
) -> list[SecretsdumpEntry]:
    """Parse impacket-secretsdump NTLM lines (user:rid:lm:nt:::)."""
    enabled_lookup: set[str] | None = None
    if enabled_only:
        if not ad_users:
            raise ValueError("enabled_only requires non-empty ad_users data.")
        enabled_lookup = {
            u.username.lower() for u in ad_users if u.account_status.lower() == "enabled"
        }

    entries: list[SecretsdumpEntry] = []
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line or line.startswith(("[*]", "[+]", "[-]", "[!]", "#")):
            continue
        parts = line.split(":")
        if len(parts) < 4:
            continue
        username, rid_str, lm_raw, nt_raw = parts[0], parts[1], parts[2], parts[3]
        if not username or not rid_str.isdigit():
            continue
        if not _HEX32_RE.match(nt_raw):
            continue
        lm_hash = lm_raw.lower() if _HEX32_RE.match(lm_raw) else EMPTY_LM_HASH
        nt_hash = nt_raw.lower()

        if enabled_lookup is not None:
            if strip_domain(username).lower() not in enabled_lookup:
                continue

        entries.append(
            SecretsdumpEntry(
                username=username,
                rid=int(rid_str),
                lm_hash=lm_hash,
                nt_hash=nt_hash,
            )
        )
    return entries


def load_secretsdump_file(
    path: str | Path,
    ad_users: list[ADUserRecord] | None = None,
    enabled_only: bool = False,
) -> list[SecretsdumpEntry]:
    """Load and parse an impacket-secretsdump output file."""
    content = Path(path).read_text(encoding="iso-8859-1")
    return parse_secretsdump_lines(
        content.splitlines(),
        ad_users=ad_users,
        enabled_only=enabled_only,
    )


def parse_potfile_lines(lines: Iterable[str]) -> dict[str, str]:
    """Parse Hashcat (hash:pass) and John ($NT$hash:pass) potfile lines into nt_hash -> password."""
    nt_map: dict[str, str] = {}
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line or ":" not in line:
            continue

        # John LM hashes are case-insensitive/truncated; skip them for exact NT correlation.
        if line.startswith("$LM$"):
            continue

        if line.startswith("$NT$"):
            rest = line[4:]
            hash_part, password = rest.split(":", 1)
            if _HEX32_RE.match(hash_part):
                nt_map[hash_part.lower()] = decode_hex_password(password)
            continue

        first, rest = line.split(":", 1)
        if _HEX32_RE.match(first):
            nt_map[first.lower()] = decode_hex_password(rest)
            continue

        # Also accept user:32hex_nt_hash:password lines if supplied in potfile
        if ":" in rest:
            mid, pw = rest.split(":", 1)
            if _HEX32_RE.match(mid):
                nt_map[mid.lower()] = decode_hex_password(pw)

    return nt_map


def load_potfiles(paths: Iterable[str | Path]) -> dict[str, str]:
    """Load and merge one or more Hashcat/John potfiles into a single NT hash map."""
    merged: dict[str, str] = {}
    for p in paths:
        content = Path(p).read_text(encoding="iso-8859-1")
        merged.update(parse_potfile_lines(content.splitlines()))
    return merged


def correlate_secretsdump(
    entries: list[SecretsdumpEntry],
    pot_hashes: dict[str, str],
    admin_accounts: list[str] | None = None,
    include_empty_nt: bool = False,
) -> tuple[list[Credential], CrackingCorrelation]:
    """Correlate secretsdump NTLM entries with potfiles, returning cracked credentials & stats."""
    lookup = dict(pot_hashes)
    if include_empty_nt and EMPTY_NT_HASH not in lookup:
        lookup[EMPTY_NT_HASH] = ""

    credentials: list[Credential] = []
    non_hist_total = 0
    non_hist_cracked = 0
    hist_total = 0
    hist_cracked = 0
    lm_present: list[str] = []
    empty_nt: list[str] = []
    uncracked_admins: list[str] = []
    nt_groups: dict[str, list[str]] = defaultdict(list)
    admin_patterns = [a for a in (admin_accounts or []) if a]

    for entry in entries:
        is_hist = is_history_account(entry.username)
        cracked_pw = lookup.get(entry.nt_hash)

        if is_hist:
            hist_total += 1
            if cracked_pw is not None:
                hist_cracked += 1
                credentials.append(Credential(username=entry.username, password=cracked_pw))
            continue

        non_hist_total += 1
        nt_groups[entry.nt_hash].append(entry.username)

        if entry.lm_hash != EMPTY_LM_HASH:
            lm_present.append(entry.username)
        if entry.nt_hash == EMPTY_NT_HASH:
            empty_nt.append(entry.username)

        if cracked_pw is not None:
            non_hist_cracked += 1
            credentials.append(Credential(username=entry.username, password=cracked_pw))
        elif admin_patterns and any(match_admin_pattern(entry.username, pat) for pat in admin_patterns):
            uncracked_admins.append(entry.username)

    reuse_list: list[tuple[str, int, list[str], str | None]] = []
    for nt_hash, users in nt_groups.items():
        if len(users) >= 2:
            reuse_list.append((nt_hash, len(users), users, lookup.get(nt_hash)))
    reuse_list.sort(key=lambda item: (-item[1], item[0]))

    pct = round((non_hist_cracked / non_hist_total) * 100, 2) if non_hist_total > 0 else 0.0
    correlation = CrackingCorrelation(
        total_accounts=non_hist_total,
        cracked_accounts=non_hist_cracked,
        uncracked_accounts=non_hist_total - non_hist_cracked,
        cracked_percentage=pct,
        history_total=hist_total,
        history_cracked=hist_cracked,
        lm_present_accounts=lm_present,
        empty_nt_accounts=empty_nt,
        nt_hash_reuse=reuse_list,
        uncracked_admins=uncracked_admins,
    )
    return credentials, correlation
