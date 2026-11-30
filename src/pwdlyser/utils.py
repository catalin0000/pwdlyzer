"""Shared string, regex, masking, and hashing helpers for Pwdlyser."""

from __future__ import annotations

import fnmatch
import hashlib
import math
import re

HISTORY_REGEX = re.compile(r"_history[0-9]")
LOWER_REGEX = re.compile(r"[a-z]")
UPPER_REGEX = re.compile(r"[A-Z]")
DIGIT_REGEX = re.compile(r"[0-9]")
REPEAT_REGEX = re.compile(r"(.)\1\1")
SEQUENTIAL_REGEX = re.compile(
    r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz|"
    r"012|123|234|345|456|567|678|789|987|876|765|654|543|432|321|210|"
    r"zyx|yxw|xwv|wvu|vut|uts|tsr|srq|rqp|qpo|pon|onm|nml|mlk|lkj|kji|jih|ihg|hgf|gfe|fed|edc|dcb|cba)"
)

_DELEET_TABLE = str.maketrans(
    {
        "4": "a",
        "1": "i",
        "3": "e",
        "!": "i",
        "5": "s",
        "6": "g",
        "0": "o",
        "$": "s",
        "7": "t",
        "9": "g",
        "@": "a",
        "<": "c",
        "£": "e",
        "|": "l",
        "8": "b",
        "(": "c",
        "+": "t",
        ";": "l",
        ":": "l",
    }
)


def is_history_account(username: str) -> bool:
    """Return True if the username represents an Active Directory password history entry."""
    return bool(HISTORY_REGEX.search(username))


def strip_domain(username: str) -> str:
    """Strip a DOMAIN\\ prefix from a username if present."""
    if "\\" in username:
        return username.split("\\", 1)[1]
    return username


def deleet_password(password: str) -> str:
    """Replace common leetspeak substitutions with their base letters."""
    if not password:
        return password
    return password.translate(_DELEET_TABLE)


def mask_password(pwd: str, enabled: bool = True) -> str:
    """Partially obscure a password for technical reports, matching C# PasswordMask."""
    if not enabled:
        return pwd
    length = len(pwd)
    if length == 0:
        return "*****BLANK PASSWORD*****"
    if length > 9:
        return pwd[:3] + ("*" * (length - 6)) + pwd[-3:]
    if 5 <= length <= 9:
        return pwd[:2] + ("*" * (length - 4)) + pwd[-2:]
    if length in (3, 4):
        return pwd[:1] + ("*" * (length - 2)) + pwd[-1:]
    if length == 2:
        return pwd[:1] + ("*" * (length - 1))
    return pwd


def first_letter_to_upper(text: str) -> str:
    """Uppercase only the first character of a string, preserving the rest."""
    if not text:
        return text
    if len(text) > 1:
        return text[0].upper() + text[1:]
    return text.upper()


def hashcat_mask(password: str) -> str:
    """Convert a plaintext password into a Hashcat character-class mask."""
    parts: list[str] = []
    for ch in password:
        if "a" <= ch <= "z":
            parts.append("?l")
        elif "A" <= ch <= "Z":
            parts.append("?u")
        elif "0" <= ch <= "9":
            parts.append("?d")
        else:
            parts.append("?s")
    return "".join(parts)


def hashcat_suffix_rule(suffix: str) -> str:
    """Convert a trailing suffix string into a Hashcat append rule (e.g. '1!' -> '$1$!')."""
    return "".join(f"${ch}" for ch in suffix)


def sha1_hash(text: str) -> str:
    """Return lowercase hexadecimal SHA-1 digest of UTF-8 encoded text."""
    return hashlib.sha1(text.encode("utf-8")).hexdigest()


def format_elapsed(seconds: float) -> str:
    """Format elapsed seconds as HH:MM:SS."""
    total_secs = int(seconds)
    hours, rem = divmod(total_secs, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def match_admin_pattern(username: str, pattern: str) -> bool:
    """Match a username against an exact, glob (*, ?), or 're:<regex>' admin pattern."""
    if not pattern:
        return False
    if pattern.startswith("re:"):
        regex = pattern[3:]
        target = strip_domain(username) if "\\" not in regex else username
        return bool(re.search(regex, target, re.IGNORECASE))

    temp_user = username
    temp_pat = pattern
    if "\\" in username and "\\" not in pattern:
        temp_user = strip_domain(username)
    elif "\\" not in username and "\\" in pattern:
        temp_pat = strip_domain(pattern)

    if any(ch in temp_pat for ch in "*?[]"):
        return fnmatch.fnmatchcase(temp_user.lower(), temp_pat.lower())
    return temp_user.lower() == temp_pat.lower()


def password_entropy_bits(password: str) -> float:
    """Estimate charset-pool entropy in bits (length * log2(effective_pool))."""
    if not password:
        return 0.0
    pool = 0
    if any("a" <= ch <= "z" for ch in password):
        pool += 26
    if any("A" <= ch <= "Z" for ch in password):
        pool += 26
    if any("0" <= ch <= "9" for ch in password):
        pool += 10
    if any(not ch.isalnum() for ch in password):
        pool += 33
    if pool <= 0:
        return 0.0
    return round(len(password) * math.log2(pool), 2)
