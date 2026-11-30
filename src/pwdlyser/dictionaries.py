"""Built-in dictionaries, keyboard patterns, and date/time wordlists."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import re

DEFAULT_BASEWORDS: tuple[str, ...] = (
    "password",
    "123456",
    "letmein",
    "system",
    "admin",
    "starwars",
    "football",
    "welcome",
    "abc123",
    "dragon",
    "iloveyou",
    "monkey",
    "login",
    "soccer",
    "freedom",
    "love",
    "contraseña",
    "contrasena",
    "bienvenido",
    "déjameentrar",
    "dejameentrar",
    "sistema",
    "bienvenue",
    "système",
    "systeme",
    "laissemoientrer",
    "welkom",
    "motdepasse",
    "passwort",
    "wachtwoord",
    "willkommen",
    "systeem",
    "laatmebinnen",
    "lassmichrein",
)

KEYBOARD_PATTERNS: tuple[str, ...] = (
    "1qaz2wsx",
    "!qaz2wsx",
    '!qaz"wsx',
    "qwer1234",
    "a1z2e3r4t5y6",
    "1a2z3e4r5t6y",
    "lkjhgfdsa",
    "asdfghjkl",
    "asdfgh",
    "poiuytrewq",
    "qwertyuiop",
    "qwerty",
    "q1w2e3",
    "z1x2c3",
    "1q2w3e",
    "nkoplm",
    "zaqwsx",
    "qazwsx",
    "qazxsw",
    "zxcvbn",
    "zxcdsa",
    "zaqxsw",
    "azerty",
    "dvorak",
    "plmnko",
    "mnbhjk",
    "mnbvc",
    "hjkl",
    "azert",
    "asdf",
    "lkjh",
    "qwer",
    "zxc",
    "1qaz",
    "2wsx",
    "poiu",
    "plm",
    "2468",
    "1357",
    "3579",
    "0864",
)

DATE_TIME_WORDS: tuple[str, ...] = (
    "january",
    "february",
    "march",
    "april",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
    "janvier",
    "fevrier",
    "juin",
    "juillet",
    "aout",
    "septembre",
    "octobre",
    "novembre",
    "decembre",
    "enero",
    "febrero",
    "marzo",
    "abril",
    "junio",
    "julio",
    "agosto",
    "septiembre",
    "octubre",
    "noviembre",
    "diciembre",
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
    "spring",
    "summer",
    "autumn",
    "winter",
)


def get_dictionary_path(large: bool = False) -> Path:
    """Locate the packaged dictionary file (or C# Resources fallback)."""
    filename = "langdictlarge.txt" if large else "langdict.txt"
    pkg_path = Path(__file__).resolve().parent / "data" / filename
    if pkg_path.is_file():
        return pkg_path
    fallback = Path(__file__).resolve().parent.parent.parent / "Pwdlyser" / "Pwdlyser" / "Resources" / filename
    if fallback.is_file():
        return fallback
    raise FileNotFoundError(f"Dictionary file '{filename}' not found at {pkg_path}")


@lru_cache(maxsize=2)
def load_dictionary(large: bool = False) -> tuple[str, ...]:
    """Load the built-in dictionary lines in order, stripping line endings."""
    path = get_dictionary_path(large=large)
    raw = path.read_text(encoding="utf-8", errors="replace")
    return tuple(line.rstrip("\r\n") for line in raw.splitlines() if line.strip())


_YEAR_RE = re.compile(r"(?:19[5-9]\d|20[0-3]\d)")
_MAY_DIGIT_RE = re.compile(r"(?:may\d{2,4}|\d{2,4}may)")

_KEYBOARD_ROWS: tuple[str, ...] = (
    # QWERTY alpha rows (forward & reverse generated at load)
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    # AZERTY alpha rows
    "azertyuiop",
    "qsdfghjklm",
    "wxcvbn",
    # Diagonals / columns across number+alpha rows
    "1qaz",
    "2wsx",
    "3edc",
    "4rfv",
    "5tgb",
    "6yhn",
    "7ujm",
    "8ik,",
    "9ol.",
    "0p;/",
    "zaq1",
    "xsw2",
    "cde3",
    "vfr4",
    "bgt5",
    "nhy6",
    "mju7",
)

_WALK_SUBSTRINGS_4: tuple[str, ...] = tuple(
    dict.fromkeys(
        seq[i : i + 4]
        for row in _KEYBOARD_ROWS
        for seq in (row, row[::-1])
        for i in range(len(seq) - 3)
    )
)


def find_keyboard_walk(raw_lower: str, deleeted_lower: str | None = None) -> str | None:
    """Return matching keyboard pattern from classic list or algorithmic row/diagonal walks."""
    candidates = (raw_lower,) if deleeted_lower is None or deleeted_lower == raw_lower else (raw_lower, deleeted_lower)
    for target in candidates:
        for pattern in KEYBOARD_PATTERNS:
            if pattern.lower() in target:
                return pattern
        for walk in _WALK_SUBSTRINGS_4:
            if walk in target:
                return walk
    return None


def find_date_pattern(raw_password: str, deleeted_lower: str) -> str | None:
    """Return matching date/month/season word or 4-digit year (1950-2039)."""
    for word in DATE_TIME_WORDS:
        if word in deleeted_lower:
            return word
    if _MAY_DIGIT_RE.search(deleeted_lower):
        return "may"
    year_match = _YEAR_RE.search(raw_password)
    if year_match:
        return year_match.group(0)
    return None


class DictionaryMatcher:
    """Fast substring matcher supporting minimum word length and longest/earliest selection."""

    def __init__(
        self,
        words: list[str] | tuple[str, ...],
        min_word_len: int = 1,
        prefer_longest: bool = False,
    ) -> None:
        self.prefer_longest = prefer_longest
        self.words: list[tuple[str, str]] = []
        self._index: dict[str, tuple[int, str]] = {}
        self._max_len = 0
        for raw in words:
            cleaned = raw.rstrip("\r")
            if len(cleaned) < min_word_len:
                continue
            low = cleaned.lower()
            idx = len(self.words)
            self.words.append((cleaned, low))
            if low not in self._index:
                self._index[low] = (idx, cleaned)
            if len(low) > self._max_len:
                self._max_len = len(low)

    def _is_better(
        self,
        cand_idx: int,
        cand_word: str,
        best_idx: int | None,
        best_word: str | None,
    ) -> bool:
        if best_idx is None or best_word is None:
            return True
        if self.prefer_longest:
            if len(cand_word) != len(best_word):
                return len(cand_word) > len(best_word)
        return cand_idx < best_idx

    def find_first(self, deleeted_lower: str) -> str | None:
        """Return the best dictionary word contained in deleeted_lower, or None."""
        n = len(deleeted_lower)
        if n == 0 or not self.words:
            return None

        best_idx: int | None = None
        best_word: str | None = None

        # Substring hash lookup is exact and much faster when N^2/2 < dict size.
        if (n * (n + 1)) // 2 < len(self._index):
            max_span = min(n, self._max_len)
            for i in range(n):
                end_limit = min(n, i + max_span)
                for j in range(i + 1, end_limit + 1):
                    hit = self._index.get(deleeted_lower[i:j])
                    if hit is not None:
                        idx, orig = hit
                        if self._is_better(idx, orig, best_idx, best_word):
                            best_idx = idx
                            best_word = orig
            return best_word

        for idx, (orig, low) in enumerate(self.words):
            if len(low) <= n and low in deleeted_lower:
                if self._is_better(idx, orig, best_idx, best_word):
                    best_idx = idx
                    best_word = orig
                    if not self.prefer_longest:
                        return best_word
        return best_word
