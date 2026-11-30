"""Wordlist Builder ported from Pwdlyser."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from .models import WordlistOptions
from .utils import deleet_password, first_letter_to_upper

_TRAILING_DIGITS_RE = re.compile(r"\d+$")
_LEADING_DIGITS_RE = re.compile(r"^\d+")
_NON_WORD_RE = re.compile(r"\W+")
_SPECIAL_CHARS = (
    " ", "~", "}", "|", "{", "`", "_", "^", "]", "\\", "[", "@", "?", ">",
    "=", "<", ";", ":", "/", ".", "-", ",", "+", "*", ")", "(", "'", "&",
    "%", "$", "#", '"', "!",
)


def remove_trailing_numbers(password: str) -> str:
    """Strip trailing numeric digits from a password."""
    return _TRAILING_DIGITS_RE.sub("", password)


def remove_special(password: str) -> str:
    """Remove all special punctuation and space characters from a password."""
    result = password
    for ch in _SPECIAL_CHARS:
        result = result.replace(ch, "")
    return result


def remove_trailing_special(password: str) -> str:
    """Strip non-word characters and leading digits, matching C# RemoveTrailingSpecial."""
    filtered = _NON_WORD_RE.sub("", password)
    return _LEADING_DIGITS_RE.sub("", filtered)


def build_wordlist(
    passwords: Iterable[str],
    options: WordlistOptions | None = None,
    trailing_suffixes: list[tuple[str, int]] | None = None,
) -> list[str]:
    """Generate a deduplicated wordlist by applying enabled transformation rules."""
    opts = options or WordlistOptions()
    top_suffixes = [sfx for sfx, _ in (trailing_suffixes or [])[:20]]
    seen: dict[str, None] = {}

    def add(value: str) -> None:
        if value not in seen:
            seen[value] = None

    for line in passwords:
        if opts.original:
            add(line)

        if opts.deleet:
            add(deleet_password(line))

        if opts.remove_trailing_numbers:
            add(remove_trailing_numbers(line))

        if opts.remove_trailing_special:
            add(remove_trailing_special(line))

        if opts.remove_all_special:
            add(remove_special(line))

        if opts.lowercase:
            add(deleet_password(remove_trailing_numbers(line)).lower())

        if opts.camel_case:
            add(first_letter_to_upper(deleet_password(remove_trailing_numbers(line)).lower()))

        if opts.use_prefix:
            add(opts.prefix + line)

        if opts.use_suffix:
            add(line + opts.suffix)

        if opts.freq_suffix and top_suffixes:
            for sfx in top_suffixes:
                add(line + sfx)

        if opts.recursive:
            if opts.remove_all_special and opts.deleet:
                add(deleet_password(remove_special(line)))
            if opts.remove_trailing_special and opts.deleet:
                add(deleet_password(remove_trailing_special(line)))
            if opts.remove_trailing_numbers and opts.deleet:
                add(deleet_password(remove_trailing_numbers(line)))

            if opts.use_prefix:
                if opts.deleet:
                    add(opts.prefix + deleet_password(line))
                if opts.lowercase:
                    add(opts.prefix + line.lower())
                if opts.camel_case:
                    add(opts.prefix + first_letter_to_upper(line.lower()))
                if opts.lowercase and opts.deleet:
                    add(opts.prefix + deleet_password(line.lower()))
                    add(opts.prefix + deleet_password(remove_trailing_numbers(line.lower())))
                if opts.camel_case and opts.deleet:
                    add(opts.prefix + first_letter_to_upper(deleet_password(line)))

            if opts.use_suffix:
                if opts.deleet:
                    add(deleet_password(line) + opts.suffix)
                if opts.lowercase:
                    add(line.lower() + opts.suffix)
                if opts.camel_case:
                    add(first_letter_to_upper(line.lower()) + opts.suffix)
                if opts.lowercase and opts.deleet:
                    add(deleet_password(line.lower()) + opts.suffix)
                    add(deleet_password(remove_trailing_numbers(line.lower())) + opts.suffix)
                if opts.camel_case and opts.deleet:
                    add(first_letter_to_upper(deleet_password(line)) + opts.suffix)

    return list(seen.keys())


def save_wordlist(path: str | Path, words: Iterable[str]) -> Path:
    """Write generated wordlist entries to a UTF-8 text file, one per line."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(words) + ("\n" if words else ""), encoding="utf-8")
    return out_path
