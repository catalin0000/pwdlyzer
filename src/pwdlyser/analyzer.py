"""Core password analysis engine ported from Pwdlyser."""

from __future__ import annotations

from collections import Counter, defaultdict
from time import perf_counter

from .dictionaries import (
    DEFAULT_BASEWORDS,
    DictionaryMatcher,
    find_date_pattern,
    find_keyboard_walk,
    load_dictionary,
)
from .hibp import HibpClient, HibpError
from .models import AnalysisConfig, AnalysisResults, CrackingCorrelation, Credential
from .utils import (
    DIGIT_REGEX,
    LOWER_REGEX,
    REPEAT_REGEX,
    SEQUENTIAL_REGEX,
    UPPER_REGEX,
    deleet_password,
    format_elapsed,
    hashcat_mask,
    hashcat_suffix_rule,
    is_history_account,
    match_admin_pattern,
    password_entropy_bits,
    strip_domain,
)


def _timed(fn, *args, **kwargs):
    start = perf_counter()
    value = fn(*args, **kwargs)
    return value, format_elapsed(perf_counter() - start)


def _filter_active(
    credentials: list[Credential], include_history: bool
) -> list[Credential]:
    if include_history:
        return list(credentials)
    return [c for c in credentials if not is_history_account(c.username)]


def analyze_frequency(
    active_creds: list[Credential],
) -> list[tuple[str, int]]:
    """Count occurrences of each plaintext password, descending."""
    counts = Counter(c.password for c in active_creds)
    return counts.most_common()


def analyze_suffixes(
    active_creds: list[Credential],
) -> tuple[list[tuple[str, int]], list[tuple[str, int]]]:
    """Extract trailing non-alpha suffixes and equivalent Hashcat append rules."""
    suffix_counts: Counter[str] = Counter()
    for cred in active_creds:
        pw = cred.password
        if not (LOWER_REGEX.search(pw) or UPPER_REGEX.search(pw)):
            continue
        collected: list[str] = []
        for ch in reversed(pw):
            if ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
                break
            collected.append(ch)
        if collected:
            suffix = "".join(reversed(collected))
            suffix_counts[suffix] += 1

    ordered = suffix_counts.most_common()
    rules = [(hashcat_suffix_rule(sfx), cnt) for sfx, cnt in ordered]
    return ordered, rules


def analyze_length(
    active_creds: list[Credential], min_length: int
) -> tuple[list[tuple[str, str, int]], list[tuple[int, int]]]:
    """Find passwords shorter than min_length and compute length distribution."""
    non_compliant: list[tuple[str, str, int]] = []
    length_counts: Counter[int] = Counter()

    for cred in active_creds:
        pw_len = len(cred.password)
        length_counts[pw_len] += 1
        if pw_len < min_length:
            non_compliant.append((cred.username, cred.password, pw_len))

    non_compliant.sort(key=lambda item: item[2])
    length_freq = sorted(length_counts.items(), key=lambda item: (-item[1], item[0]))
    return non_compliant, length_freq


def analyze_characters(
    active_creds: list[Credential],
) -> tuple[list[tuple[str, int]], list[tuple[str, int]], list[tuple[int, str, int]], str]:
    """Analyze character frequencies, character sets, and per-position modes."""
    if not active_creds:
        return [], [], [], ""

    char_counts: Counter[str] = Counter()
    type_counts: Counter[str] = Counter()
    pos_counts: dict[int, Counter[str]] = defaultdict(Counter)

    for cred in active_creds:
        for idx, ch in enumerate(cred.password, start=1):
            char_counts[ch] += 1
            pos_counts[idx][ch] += 1
            if "a" <= ch <= "z":
                type_counts["Lower Alpha"] += 1
            elif "A" <= ch <= "Z":
                type_counts["Upper Alpha"] += 1
            elif "0" <= ch <= "9":
                type_counts["Numeric"] += 1
            else:
                type_counts["Special"] += 1

    chars_ordered = char_counts.most_common()
    types_ordered = type_counts.most_common()
    dominant_type = types_ordered[0][0] if types_ordered else ""

    positions: list[tuple[int, str, int]] = []
    for pos in sorted(pos_counts):
        top_ch, top_cnt = pos_counts[pos].most_common(1)[0]
        positions.append((pos, top_ch, top_cnt))

    return chars_ordered, types_ordered, positions, dominant_type


def analyze_common_words(
    active_creds: list[Credential],
    config: AnalysisConfig,
) -> tuple[list[tuple[str, str, str]], list[tuple[str, int]]]:
    """Match passwords (after de-leeting) against custom or built-in dictionaries."""
    if config.use_langdict_large:
        words: list[str] | tuple[str, ...] = load_dictionary(large=True)
        min_word_len = config.dict_min_length
    elif config.use_langdict:
        words = load_dictionary(large=False)
        min_word_len = config.dict_min_length
    else:
        words = config.basewords if config.basewords is not None else DEFAULT_BASEWORDS
        min_word_len = 1

    if not words:
        return [], []

    matcher = DictionaryMatcher(
        words,
        min_word_len=min_word_len,
        prefer_longest=config.dict_longest_match,
    )
    cache: dict[str, str | None] = {}
    seen_pairs: set[tuple[str, str]] = set()
    matches: list[tuple[str, str, str]] = []
    base_counts: Counter[str] = Counter()

    for cred in active_creds:
        if not cred.password:
            continue
        deleeted_low = deleet_password(cred.password).lower()
        if deleeted_low not in cache:
            cache[deleeted_low] = matcher.find_first(deleeted_low)
        hit = cache[deleeted_low]
        if hit is not None:
            pair = (cred.username, cred.password)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            matches.append((cred.username, cred.password, hit))
            base_counts[hit] += 1

    return matches, base_counts.most_common()


def analyze_reuse(
    credentials: list[Credential],
    admin_accounts: list[str],
) -> tuple[
    list[tuple[str, str, str]],
    list[tuple[str, str, str]],
    list[tuple[str, int]],
    list[tuple[str, int, list[str]]],
]:
    """Detect password sharing: cross-user, similarly named accounts, and admin accounts."""
    non_history = [c for c in credentials if not is_history_account(c.username)]
    by_password: dict[str, list[tuple[Credential, str]]] = defaultdict(list)
    for cred in non_history:
        by_password[cred.password].append((cred, strip_domain(cred.username)))

    shared_rows: list[tuple[str, str, str]] = []
    admin_rows: list[tuple[str, str, str]] = []
    general_rows: list[tuple[str, int, list[str]]] = []
    admin_seen: set[tuple[str, str, str]] = set()
    admin_patterns = [a for a in admin_accounts if a]

    for pw, group in by_password.items():
        if len(group) < 2:
            continue
        general_rows.append((pw, len(group), [cred.username for cred, _ in group]))

        for cred1, short1 in group:
            short1_low = short1.lower()
            for cred2, short2 in group:
                short2_low = short2.lower()
                if short1_low == short2_low:
                    continue
                if len(short1) > 3 and len(short2) > 3 and short2_low in short1_low:
                    shared_rows.append((cred2.username, pw, cred1.username))
                if admin_patterns and any(
                    match_admin_pattern(cred2.username, pat) for pat in admin_patterns
                ):
                    key = (cred1.username, pw, cred2.username)
                    if key not in admin_seen:
                        admin_seen.add(key)
                        admin_rows.append(key)

    shared_rows.sort(key=lambda item: item[0].lower())
    admin_rows.sort(key=lambda item: item[0].lower())
    general_rows.sort(key=lambda item: (-item[1], item[0]))

    freq_counts: Counter[str] = Counter()
    for _, pw, _ in admin_rows:
        freq_counts[pw] += 1
    for _, pw, _ in shared_rows:
        freq_counts[pw] += 1

    return shared_rows, admin_rows, freq_counts.most_common(), general_rows


def analyze_keyboard(
    active_creds: list[Credential],
) -> tuple[list[tuple[str, str, str]], list[tuple[str, int]]]:
    """Detect QWERTY/AZERTY/DVORAK keyboard-walking patterns and row/diagonal walks."""
    matches: list[tuple[str, str, str]] = []
    freq: Counter[str] = Counter()

    for cred in active_creds:
        hit = find_keyboard_walk(
            cred.password.lower(), deleet_password(cred.password).lower()
        )
        if hit is not None:
            matches.append((cred.username, cred.password, hit))
            freq[hit] += 1

    matches.sort(key=lambda item: item[0].lower())
    return matches, freq.most_common()


def analyze_dates(
    active_creds: list[Credential],
) -> tuple[list[tuple[str, str, str]], list[tuple[str, int]]]:
    """Detect month, weekday, season words and 4-digit years in passwords."""
    matches: list[tuple[str, str, str]] = []
    freq: Counter[str] = Counter()

    for cred in active_creds:
        deleeted_low = deleet_password(cred.password).lower()
        hit = find_date_pattern(cred.password, deleeted_low)
        if hit is not None:
            matches.append((cred.username, cred.password, hit))
            freq[hit] += 1

    return matches, freq.most_common()


def analyze_company(
    active_creds: list[Credential],
    company_names: list[str],
) -> list[tuple[str, str, str]]:
    """Detect passwords containing any configured organisation/company name."""
    if not company_names:
        return []
    prepared = [(org, deleet_password(org.lower())) for org in company_names if org]
    matches: list[tuple[str, str, str]] = []

    for cred in active_creds:
        pw_deleet = deleet_password(cred.password.lower())
        for org, org_deleet in prepared:
            if org_deleet and org_deleet in pw_deleet:
                matches.append((cred.username, cred.password, org))

    return matches


def analyze_admins(
    active_creds: list[Credential],
    admin_accounts: list[str],
) -> list[tuple[str, str]]:
    """Identify compromised accounts matching exact, glob, or regex admin patterns."""
    if not admin_accounts:
        return []
    matches: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for cred in active_creds:
        if any(match_admin_pattern(cred.username, pat) for pat in admin_accounts):
            pair = (cred.username, cred.password)
            if pair not in seen:
                seen.add(pair)
                matches.append(pair)

    return matches


def analyze_usernames(active_creds: list[Credential]) -> list[tuple[str, str]]:
    """Identify passwords containing the account's username (after de-leeting)."""
    matches: list[tuple[str, str]] = []
    for cred in active_creds:
        short_user = strip_domain(cred.username)
        if not short_user:
            continue
        if short_user.lower() in deleet_password(cred.password).lower():
            matches.append((cred.username, cred.password))

    matches.sort(key=lambda item: item[0].lower())
    return matches


def analyze_history(
    credentials: list[Credential],
) -> tuple[list[tuple[str, str, int]], dict[str, list[tuple[str, str]]]]:
    """Identify accounts reusing a previous password stored in *_historyN entries."""
    history_by_base: dict[str, list[Credential]] = defaultdict(list)
    non_history: list[Credential] = []

    for cred in credentials:
        if "_history" in cred.username:
            base = cred.username.split("_history", 1)[0]
            history_by_base[base].append(cred)
        else:
            non_history.append(cred)

    if not history_by_base:
        return [], {}

    reuse_rows: list[tuple[str, str, int]] = []
    details: dict[str, list[tuple[str, str]]] = {}

    for cred in non_history:
        hist_entries = history_by_base.get(cred.username, [])
        if not hist_entries:
            continue
        details[cred.username] = sorted(
            ((h.username, h.password) for h in hist_entries),
            key=lambda item: item[0].lower(),
        )
        reuse_count = sum(1 for h in hist_entries if h.password == cred.password)
        if reuse_count > 0:
            reuse_rows.append((cred.username, cred.password, reuse_count))

    reuse_rows.sort(key=lambda item: item[2], reverse=True)
    return reuse_rows, details


def analyze_weak_passwords(active_creds: list[Credential]) -> list[tuple[str, str]]:
    """Identify weak passwords (<10 chars lacking complexity, single-class, repeats, walks, or sequences)."""
    matches: list[tuple[str, str]] = []
    for cred in active_creds:
        pw = cred.password
        has_lower = bool(LOWER_REGEX.search(pw))
        has_upper = bool(UPPER_REGEX.search(pw))
        has_digit = bool(DIGIT_REGEX.search(pw))
        has_special = any(not ch.isalnum() for ch in pw)
        classes_present = has_lower + has_upper + has_digit + has_special

        is_weak = (
            classes_present <= 1
            or (len(pw) < 10 and classes_present < 3)
            or bool(REPEAT_REGEX.search(pw))
            or bool(SEQUENTIAL_REGEX.search(pw.lower()))
            or find_keyboard_walk(pw.lower(), deleet_password(pw).lower()) is not None
        )
        if is_weak:
            matches.append((cred.username, pw))
    return matches


def analyze_entropy(active_creds: list[Credential]) -> dict[str, float]:
    """Compute charset-pool entropy summary stats across active credentials."""
    if not active_creds:
        return {}
    scores = [password_entropy_bits(c.password) for c in active_creds]
    low_count = sum(1 for s in scores if s < 45.0)
    return {
        "min_bits": min(scores),
        "max_bits": max(scores),
        "avg_bits": round(sum(scores) / len(scores), 2),
        "low_entropy_count": float(low_count),
    }


def analyze_hashcat_masks(active_creds: list[Credential]) -> list[tuple[str, int]]:
    """Count Hashcat character masks across all analysed passwords, descending."""
    counts = Counter(hashcat_mask(c.password) for c in active_creds)
    return counts.most_common()


def analyze_pwned(
    active_creds: list[Credential],
    max_checks: int,
    client: HibpClient,
) -> tuple[list[tuple[str, int]], str | None]:
    """Check the top max_checks most frequent passwords against HaveIBeenPwned."""
    if max_checks <= 0 or not active_creds:
        return [], None

    try:
        client.check_connectivity()
    except HibpError as exc:
        return [], str(exc)

    freq = Counter(c.password for c in active_creds).most_common(max_checks)
    pwned: list[tuple[str, int]] = []
    for pw, _ in freq:
        try:
            count = client.check_password(pw)
        except HibpError as exc:
            return sorted(pwned, key=lambda item: item[1], reverse=True), str(exc)
        if count > 0:
            pwned.append((pw, count))

    pwned.sort(key=lambda item: item[1], reverse=True)
    return pwned, None


def analyze_pwned_admins(
    admin_matches: list[tuple[str, str]],
    client: HibpClient,
) -> tuple[list[tuple[str, str, int]], str | None]:
    """Check compromised administrator passwords against HaveIBeenPwned."""
    if not admin_matches:
        return [], None

    try:
        client.check_connectivity()
    except HibpError as exc:
        return [], str(exc)

    pwned_admins: list[tuple[str, str, int]] = []
    for username, pw in admin_matches:
        try:
            count = client.check_password(pw)
        except HibpError as exc:
            return pwned_admins, str(exc)
        if count > 0:
            pwned_admins.append((username, pw, count))

    return pwned_admins, None


def run_analysis(
    credentials: list[Credential],
    config: AnalysisConfig | None = None,
    hibp_client: HibpClient | None = None,
    correlation: CrackingCorrelation | None = None,
) -> AnalysisResults:
    """Run all enabled Pwdlyser analyses and return structured results."""
    cfg = config or AnalysisConfig()
    total_start = perf_counter()
    active_creds = _filter_active(credentials, cfg.include_history)

    results = AnalysisResults(
        total_raw=len(credentials),
        total_analysed=len(active_creds),
        include_history=cfg.include_history,
        min_length=cfg.min_length,
        company_names=list(cfg.company_names),
        admin_accounts=list(cfg.admin_accounts),
        correlation=correlation if cfg.is_enabled("correlation") else None,
    )

    if cfg.is_enabled("frequency"):
        results.frequency, results.timings["frequency"] = _timed(
            analyze_frequency, active_creds
        )
        (
            (results.trailing_suffixes, results.trailing_suffix_rules),
            results.timings["suffix"],
        ) = _timed(analyze_suffixes, active_creds)

    if cfg.is_enabled("length"):
        (
            (results.length_non_compliant, results.length_frequency),
            results.timings["length"],
        ) = _timed(analyze_length, active_creds, cfg.min_length)
        results.bool_summary_length = len(results.length_non_compliant) > 0

    if cfg.is_enabled("character"):
        (
            (
                results.character_counts,
                results.character_type_counts,
                results.char_positions,
                results.dominant_char_type,
            ),
            results.timings["character"],
        ) = _timed(analyze_characters, active_creds)
        results.bool_summary_character = len(results.character_counts) > 0

    if cfg.is_enabled("common"):
        (
            (results.common_words, results.common_words_chart),
            results.timings["common"],
        ) = _timed(analyze_common_words, active_creds, cfg)
        results.bool_summary_common = len(results.common_words) > 0

    if cfg.is_enabled("reuse"):
        (
            (
                results.reuse_shared,
                results.reuse_admin,
                results.reuse_frequency,
                results.reuse_general,
            ),
            results.timings["reuse"],
        ) = _timed(analyze_reuse, credentials, cfg.admin_accounts)
        results.bool_summary_reuse = len(results.reuse_shared) > 0
        results.bool_summary_reuse_admin = len(results.reuse_admin) > 0

    if cfg.is_enabled("keyboard"):
        (
            (results.keyboard_patterns, results.keyboard_frequency),
            results.timings["keyboard"],
        ) = _timed(analyze_keyboard, active_creds)
        results.bool_summary_keyboard = len(results.keyboard_patterns) > 0

    if cfg.is_enabled("date"):
        (
            (results.date_passwords, results.date_frequency),
            results.timings["date"],
        ) = _timed(analyze_dates, active_creds)
        results.bool_summary_date = len(results.date_passwords) > 0

    if cfg.is_enabled("company"):
        results.company_matches, results.timings["company"] = _timed(
            analyze_company, active_creds, cfg.company_names
        )
        results.bool_summary_company = len(results.company_matches) > 0

    if cfg.is_enabled("admin"):
        results.admin_matches, results.timings["admin"] = _timed(
            analyze_admins, active_creds, cfg.admin_accounts
        )
        results.bool_summary_admin = len(results.admin_matches) > 0

    if cfg.is_enabled("username"):
        results.username_matches, results.timings["username"] = _timed(
            analyze_usernames, active_creds
        )
        results.bool_summary_user = len(results.username_matches) > 0

    if cfg.is_enabled("history"):
        (
            (results.history_reuse, results.history_details),
            results.timings["history"],
        ) = _timed(analyze_history, credentials)
        results.bool_summary_history = len(results.history_reuse) > 0

    if cfg.is_enabled("weak"):
        results.weak_passwords, results.timings["weak"] = _timed(
            analyze_weak_passwords, active_creds
        )
        results.bool_summary_weak = len(results.weak_passwords) > 0

    results.entropy_stats = analyze_entropy(active_creds)

    if cfg.is_enabled("hashcat"):
        results.hashcat_masks, results.timings["hashcat"] = _timed(
            analyze_hashcat_masks, active_creds
        )

    if cfg.is_enabled("pwned"):
        client = hibp_client or HibpClient(timeout=cfg.pwned_timeout)
        (
            (results.pwned_passwords, pwned_err),
            results.timings["pwned"],
        ) = _timed(analyze_pwned, active_creds, cfg.max_pwned_check, client)
        results.pwned_error = pwned_err
        results.bool_summary_pwned = len(results.pwned_passwords) > 0

        if cfg.admin_accounts and results.admin_matches and pwned_err is None:
            results.pwned_admins, admin_err = analyze_pwned_admins(
                results.admin_matches, client
            )
            if admin_err:
                results.pwned_error = admin_err

    results.timings["total"] = format_elapsed(perf_counter() - total_start)
    return results
