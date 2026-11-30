"""Command-line interface for Pwdlyser."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .analyzer import analyze_pwned, analyze_suffixes, run_analysis
from .hibp import HibpClient
from .models import (
    ALL_CHECKS,
    AnalysisConfig,
    AnalysisResults,
    CrackingCorrelation,
    Credential,
    ReportOptions,
    WordlistOptions,
    XmlReportSettings,
)
from .parser import (
    correlate_secretsdump,
    load_ad_users_csv,
    load_credentials_file,
    load_list_file,
    load_potfiles,
    load_secretsdump_file,
    mark_cracked_ad_users,
)
from .reports import (
    add_project_record,
    create_project_xml,
    export_results_csv_dir,
    generate_executive_summary,
    generate_recommendations,
    generate_technical_summary,
    load_project_xml,
)
from .search import search_credentials
from .utils import is_history_account
from .wordlist import build_wordlist, save_wordlist


def _merge_lists(inline: list[str] | None, file_path: str | None) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()
    for item in inline or []:
        if item and item not in seen:
            seen.add(item)
            merged.append(item)
    if file_path:
        for item in load_list_file(file_path):
            if item not in seen:
                seen.add(item)
                merged.append(item)
    return merged


def _resolve_checks(checks_arg: str | None, skip_arg: str | None, no_pwned: bool) -> set[str]:
    valid = set(ALL_CHECKS)
    if checks_arg and checks_arg.lower() != "all":
        selected = {c.strip().lower() for c in checks_arg.split(",") if c.strip()}
        unknown = selected - valid
        if unknown:
            raise ValueError(f"Unknown check(s): {', '.join(sorted(unknown))}")
    else:
        selected = set(ALL_CHECKS)

    if skip_arg:
        to_skip = {c.strip().lower() for c in skip_arg.split(",") if c.strip()}
        unknown = to_skip - valid
        if unknown:
            raise ValueError(f"Unknown skipped check(s): {', '.join(sorted(unknown))}")
        selected -= to_skip

    if no_pwned:
        selected.discard("pwned")

    return selected


def _load_xml_settings(args: argparse.Namespace) -> XmlReportSettings:
    settings = XmlReportSettings(domain=args.xml_domain or "", source=args.xml_source or "")
    if args.xml_config:
        raw = json.loads(Path(args.xml_config).read_text(encoding="utf-8"))
        for key, value in raw.items():
            if hasattr(settings, key):
                setattr(settings, key, str(value))
    return settings


def _print_console_summary(results: AnalysisResults, verbose: bool = False) -> None:
    print(
        f"Pwdlyser Analysis Complete ({results.total_analysed} analysed / "
        f"{results.total_raw} total, elapsed {results.timings.get('total', '00:00:00')})"
    )
    print("-" * 72)
    rows = [
        ("Frequency (unique passwords)", len(results.frequency), results.timings.get("frequency", "")),
        ("Trailing suffixes", len(results.trailing_suffixes), results.timings.get("suffix", "")),
        (f"Length (< {results.min_length} chars)", len(results.length_non_compliant), results.timings.get("length", "")),
        ("Unique characters", len(results.character_counts), results.timings.get("character", "")),
        ("Dictionary / base words", len(results.common_words), results.timings.get("common", "")),
        ("Reuse (cross-user groups)", len(results.reuse_general), results.timings.get("reuse", "")),
        ("Reuse (similar accounts)", len(results.reuse_shared), results.timings.get("reuse", "")),
        ("Reuse (admin accounts)", len(results.reuse_admin), results.timings.get("reuse", "")),
        ("Keyboard walking", len(results.keyboard_patterns), results.timings.get("keyboard", "")),
        ("Dates in passwords", len(results.date_passwords), results.timings.get("date", "")),
        ("Company names", len(results.company_matches), results.timings.get("company", "")),
        ("Admin accounts", len(results.admin_matches), results.timings.get("admin", "")),
        ("Username in password", len(results.username_matches), results.timings.get("username", "")),
        ("History reuse", len(results.history_reuse), results.timings.get("history", "")),
        ("Weak passwords", len(results.weak_passwords), results.timings.get("weak", "")),
        ("Hashcat masks", len(results.hashcat_masks), results.timings.get("hashcat", "")),
        ("Pwned passwords", len(results.pwned_passwords), results.timings.get("pwned", "")),
    ]
    for label, count, elapsed in rows:
        print(f"  {label:<32} {count:>8} records   {elapsed}")

    if results.entropy_stats:
        e = results.entropy_stats
        print(
            f"\n  Entropy (bits): min={e['min_bits']} avg={e['avg_bits']} "
            f"max={e['max_bits']} low(<45)={int(e['low_entropy_count'])}"
        )

    if results.correlation is not None:
        c = results.correlation
        print(
            f"\n  Cracking Correlation: {c.cracked_accounts}/{c.total_accounts} "
            f"cracked ({c.cracked_percentage}%), uncracked={c.uncracked_accounts}, "
            f"LM-present={len(c.lm_present_accounts)}, empty-NT={len(c.empty_nt_accounts)}, "
            f"shared-NT-groups={len(c.nt_hash_reuse)}"
        )

    if verbose:
        _print_verbose_sections(results)

    if results.pwned_error:
        print(f"\n[!] Pwned API notice: {results.pwned_error}", file=sys.stderr)


def _print_verbose_sections(results: AnalysisResults) -> None:
    sections: list[tuple[str, list[str]]] = [
        ("Top Passwords", [f"{p or '<BLANK>'} ({c})" for p, c in results.frequency[:10]]),
        ("Top Suffixes", [f"{s} -> {r} ({c})" for (s, c), (r, _) in zip(results.trailing_suffixes[:10], results.trailing_suffix_rules[:10])]),
        ("Top Hashcat Masks", [f"{m} ({c})" for m, c in results.hashcat_masks[:10]]),
        ("Compromised Admins", [f"{u} : {p}" for u, p in results.admin_matches]),
        ("Admin Reuse", [f"{u1} : {p} <-> {u2}" for u1, p, u2 in results.reuse_admin]),
        ("Cross-User Reuse", [f"{p} ({cnt}x): {', '.join(users[:8])}" for p, cnt, users in results.reuse_general[:20]]),
        ("Similar-Account Reuse", [f"{u1} : {p} <-> {u2}" for u1, p, u2 in results.reuse_shared[:20]]),
        ("Company Matches", [f"{u} : {p} [{o}]" for u, p, o in results.company_matches[:20]]),
        ("Username Matches", [f"{u} : {p}" for u, p in results.username_matches[:20]]),
        ("Keyboard Patterns", [f"{u} : {p} [{k}]" for u, p, k in results.keyboard_patterns[:20]]),
        ("Date Passwords", [f"{u} : {p} [{d}]" for u, p, d in results.date_passwords[:20]]),
        ("Dictionary Words", [f"{u} : {p} [{w}]" for u, p, w in results.common_words[:20]]),
        ("Length Non-Compliant", [f"{u} : {p} ({n})" for u, p, n in results.length_non_compliant[:20]]),
        ("Weak Passwords", [f"{u} : {p}" for u, p in results.weak_passwords[:20]]),
        ("History Reuse", [f"{u} : {p} ({c}x)" for u, p, c in results.history_reuse[:20]]),
        ("Pwned Passwords", [f"{p} ({c})" for p, c in results.pwned_passwords]),
        ("Pwned Admins", [f"{u} : {p} ({c})" for u, p, c in results.pwned_admins]),
    ]
    if results.correlation is not None:
        c = results.correlation
        sections.append(
            (
                "Shared NT Hash Groups",
                [
                    f"{h} ({cnt}x, {'cracked' if pw is not None else 'UNCRACKED'}): {', '.join(users[:8])}"
                    for h, cnt, users, pw in c.nt_hash_reuse[:20]
                ],
            )
        )
        sections.append(("Uncracked Admins", c.uncracked_admins))
    for title, items in sections:
        if items:
            print(f"\n[{title}]")
            for item in items:
                print(f"  - {item}")


def _cmd_analyze(args: argparse.Namespace) -> int:
    ad_users = load_ad_users_csv(args.ad_csv) if args.ad_csv else None
    admins = _merge_lists(args.admin, args.admins_file)
    companies = _merge_lists(args.company, args.companies_file)
    custom_basewords = _merge_lists(args.baseword, args.basewords_file)

    correlation: CrackingCorrelation | None = None
    secretsdump_path = args.secretsdump or (
        args.input_file if args.format == "secretsdump" else None
    )

    if secretsdump_path:
        entries = load_secretsdump_file(
            secretsdump_path,
            ad_users=ad_users,
            enabled_only=args.enabled_only,
        )
        pot_hashes = load_potfiles(args.potfile or [])
        credentials, correlation = correlate_secretsdump(
            entries,
            pot_hashes,
            admin_accounts=admins,
            include_empty_nt=args.include_empty_nt,
        )
    elif args.input_file:
        credentials = load_credentials_file(
            args.input_file,
            input_format=args.format,
            ad_users=ad_users,
            enabled_only=args.enabled_only,
        )
    else:
        raise ValueError("Provide an input_file or --secretsdump path.")

    if ad_users is not None:
        mark_cracked_ad_users(ad_users, credentials)

    enabled_checks = _resolve_checks(args.checks, args.skip, args.no_pwned)

    config = AnalysisConfig(
        min_length=args.min_length,
        include_history=args.include_history,
        company_names=companies,
        admin_accounts=admins,
        basewords=custom_basewords if custom_basewords else None,
        use_langdict=args.dict_10k,
        use_langdict_large=args.dict_large,
        dict_min_length=args.dict_min_length,
        dict_longest_match=not args.no_dict_longest,
        max_pwned_check=args.pwned_limit,
        pwned_timeout=args.pwned_timeout,
        enabled_checks=enabled_checks,
    )

    results = run_analysis(credentials, config=config, correlation=correlation)

    if args.json:
        payload = json.dumps(results.to_dict(), indent=2, ensure_ascii=False)
        if args.json == "-":
            print(payload)
        else:
            Path(args.json).write_text(payload + "\n", encoding="utf-8")
    elif not args.quiet:
        _print_console_summary(results, verbose=args.verbose)

    if args.exec_summary:
        exec_text = generate_executive_summary(
            results, ad_users=ad_users, enabled_only=args.enabled_only
        )
        Path(args.exec_summary).write_text(exec_text + "\n", encoding="utf-8")

    if args.tech_summary or args.xml_out:
        report_opts = ReportOptions(
            mask_passwords=args.mask_passwords,
            markdown=args.markdown,
            xml_output=bool(args.xml_out),
        )
        xml_cfg = _load_xml_settings(args)
        tech_text, xml_text = generate_technical_summary(
            results, options=report_opts, xml_settings=xml_cfg
        )
        if args.tech_summary:
            Path(args.tech_summary).write_text(tech_text, encoding="utf-8")
        if args.xml_out:
            Path(args.xml_out).write_text(xml_text, encoding="utf-8")

    if args.recommend_summary:
        rec_text = generate_recommendations(results)
        Path(args.recommend_summary).write_text(rec_text + "\n", encoding="utf-8")

    if args.csv_dir:
        export_results_csv_dir(results, args.csv_dir)

    if args.wordlist_out:
        wl_opts = WordlistOptions(
            use_prefix=bool(args.wordlist_prefix),
            prefix=args.wordlist_prefix or "",
            use_suffix=bool(args.wordlist_suffix),
            suffix=args.wordlist_suffix or "",
            recursive=args.wordlist_recursive,
        )
        words = build_wordlist(
            (c.password for c in credentials),
            options=wl_opts,
            trailing_suffixes=results.trailing_suffixes,
        )
        save_wordlist(args.wordlist_out, words)

    if args.project_xml:
        if correlation is not None:
            pct = int(round(correlation.cracked_percentage, 0))
        elif ad_users:
            denom = (
                sum(1 for u in ad_users if u.account_status.lower() == "enabled")
                if args.enabled_only
                else len(ad_users)
            )
            pct = int(round((results.total_raw / denom) * 100, 0)) if denom > 0 else 100
        else:
            pct = 100
        add_project_record(args.project_xml, pct, record_date=args.project_date)

    return 0


def _cmd_wordlist(args: argparse.Namespace) -> int:
    if args.from_creds:
        creds = load_credentials_file(args.input_file, input_format=args.format)
        raw_words = [c.password for c in creds]
    else:
        raw_words = Path(args.input_file).read_text(encoding="utf-8", errors="replace").splitlines()

    suffixes: list[tuple[str, int]] = []
    if args.freq_suffix:
        suffix_creds = [Credential(username="u", password=w) for w in raw_words if w]
        suffixes, _ = analyze_suffixes(suffix_creds)

    opts = WordlistOptions(
        original=not args.no_original,
        deleet=not args.no_deleet,
        remove_trailing_numbers=not args.no_numbers,
        remove_trailing_special=not args.no_special,
        remove_all_special=not args.no_special_all,
        lowercase=not args.no_lowercase,
        camel_case=not args.no_camel,
        freq_suffix=args.freq_suffix,
        use_prefix=args.prefix is not None,
        prefix=args.prefix or "",
        use_suffix=args.suffix is not None,
        suffix=args.suffix or "",
        recursive=args.recursive,
    )
    generated = build_wordlist(raw_words, options=opts, trailing_suffixes=suffixes)

    if args.output:
        save_wordlist(args.output, generated)
    else:
        for word in generated:
            print(word)
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    creds = load_credentials_file(args.input_file, input_format=args.format)
    hits = search_credentials(
        creds,
        args.query,
        mode=args.mode,
        variations=args.variations,
    )
    if args.json:
        print(
            json.dumps(
                [{"username": u, "password": p, "hashcat_mask": m} for u, p, m in hits],
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        for username, password, mask in hits:
            print(f"{username}\t{password}\t{mask}")
    return 0


def _cmd_pwned(args: argparse.Namespace) -> int:
    if args.raw_passwords:
        lines = Path(args.input_file).read_text(encoding="utf-8", errors="replace").splitlines()
        creds = [Credential(username=f"user{i}", password=pw) for i, pw in enumerate(lines) if pw]
    else:
        creds = load_credentials_file(args.input_file, input_format=args.format)
        if not args.include_history:
            creds = [c for c in creds if not is_history_account(c.username)]

    client = HibpClient(timeout=args.timeout)
    hits, err = analyze_pwned(creds, args.limit, client)
    if err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    if args.json:
        print(
            json.dumps(
                [{"password": p, "occurrences": cnt} for p, cnt in hits],
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        for pw, cnt in hits:
            print(f"{pw}\t{cnt}")
    return 0


def _cmd_project(args: argparse.Namespace) -> int:
    if args.project_action == "init":
        create_project_xml(args.xml_path)
        print(f"Created {args.xml_path}")
        return 0
    if args.project_action == "add":
        records = add_project_record(
            args.xml_path, args.percent, record_date=args.date
        )
        for rec_date, pct in records:
            print(f"{rec_date}\t{pct}%")
        return 0
    if args.project_action == "show":
        records = load_project_xml(args.xml_path)
        for rec_date, pct in records:
            print(f"{rec_date}\t{pct}%")
        return 0
    return 1


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI ArgumentParser."""
    parser = argparse.ArgumentParser(
        prog="pwdlyser",
        description="Pwdlyser password analysis toolkit (Python CLI).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # analyze
    p_analyze = sub.add_parser("analyze", help="Run password analysis on a credential dump.")
    p_analyze.add_argument(
        "input_file",
        nargs="?",
        help="Path to credential file (user:pass, user:hash:pass, or secretsdump with --format secretsdump).",
    )
    p_analyze.add_argument(
        "--format",
        choices=("user-pass", "user-hash-pass", "secretsdump"),
        default="user-pass",
        help="Input line format (default: user-pass).",
    )
    p_analyze.add_argument("--secretsdump", help="Path to impacket-secretsdump NTLM output file.")
    p_analyze.add_argument(
        "--potfile",
        action="append",
        help="Path to Hashcat or John potfile to correlate against secretsdump (repeatable).",
    )
    p_analyze.add_argument(
        "--include-empty-nt",
        action="store_true",
        help="Treat empty NT hash (31d6cfe0d16ae931b73c59d7e0c089c0) as cracked blank password.",
    )
    p_analyze.add_argument("--ad-csv", help="Optional AD user CSV file for filtering/exec stats.")
    p_analyze.add_argument(
        "--enabled-only",
        action="store_true",
        help="Only analyse accounts marked Enabled in --ad-csv.",
    )
    p_analyze.add_argument("--min-length", type=int, default=9, help="Minimum password length (default: 9).")
    p_analyze.add_argument(
        "--include-history",
        action="store_true",
        help="Include *_historyN entries in general analyses.",
    )
    p_analyze.add_argument("--admin", action="append", help="Privileged/admin username (repeatable).")
    p_analyze.add_argument("--admins-file", help="File with privileged/admin usernames (one per line).")
    p_analyze.add_argument("--company", action="append", help="Organisation/company name (repeatable).")
    p_analyze.add_argument("--companies-file", help="File with organisation names (one per line).")
    p_analyze.add_argument("--baseword", action="append", help="Custom baseword (repeatable).")
    p_analyze.add_argument("--basewords-file", help="File with custom basewords (one per line).")
    p_analyze.add_argument("--dict-10k", action="store_true", help="Use built-in langdict.txt.")
    p_analyze.add_argument("--dict-large", action="store_true", help="Use built-in langdictlarge.txt.")
    p_analyze.add_argument(
        "--dict-min-length",
        type=int,
        default=4,
        help="Minimum dictionary word length for --dict-10k/--dict-large (default: 4).",
    )
    p_analyze.add_argument(
        "--no-dict-longest",
        action="store_true",
        help="Pick earliest dictionary match instead of longest match.",
    )
    p_analyze.add_argument(
        "--checks",
        default="all",
        help=f"Comma-separated checks to run or 'all'. Choices: {', '.join(ALL_CHECKS)}",
    )
    p_analyze.add_argument("--skip", help="Comma-separated checks to skip.")
    p_analyze.add_argument("--no-pwned", action="store_true", help="Skip HaveIBeenPwned API check.")
    p_analyze.add_argument("--pwned-limit", type=int, default=10, help="Top N frequent passwords to check (default: 10).")
    p_analyze.add_argument("--pwned-timeout", type=float, default=4.0, help="HIBP HTTP timeout in seconds (default: 4.0).")
    p_analyze.add_argument("--json", help="Write full JSON results to path (use '-' for stdout).")
    p_analyze.add_argument("--exec-summary", help="Write Executive Summary to file.")
    p_analyze.add_argument("--tech-summary", help="Write Technical Summary to file.")
    p_analyze.add_argument("--recommend-summary", help="Write Recommendations Summary to file.")
    p_analyze.add_argument("--markdown", action="store_true", help="Format Technical Summary tables as Markdown.")
    p_analyze.add_argument("--mask-passwords", action="store_true", help="Mask passwords in Technical Summary.")
    p_analyze.add_argument("--xml-out", help="Write XML vulnerability report to file.")
    p_analyze.add_argument("--xml-domain", help="Hostname/domain attribute for XML output.")
    p_analyze.add_argument("--xml-source", help="Source attribute for XML output.")
    p_analyze.add_argument("--xml-config", help="JSON file mapping XmlReportSettings field names to IDs.")
    p_analyze.add_argument("--csv-dir", help="Export each analysis table as a CSV in this directory.")
    p_analyze.add_argument("--wordlist-out", help="Build and save a custom wordlist from analysed passwords.")
    p_analyze.add_argument("--wordlist-prefix", help="Prefix string for --wordlist-out.")
    p_analyze.add_argument("--wordlist-suffix", help="Suffix string for --wordlist-out.")
    p_analyze.add_argument("--wordlist-recursive", action="store_true", help="Enable recursive wordlist generation.")
    p_analyze.add_argument("--project-xml", help="Append cracked percentage record to project XML file.")
    p_analyze.add_argument("--project-date", help="Override YYYY-MM-DD date for --project-xml.")
    p_analyze.add_argument("-v", "--verbose", action="store_true", help="Print detailed findings to console.")
    p_analyze.add_argument("-q", "--quiet", action="store_true", help="Suppress console summary output.")
    p_analyze.set_defaults(func=_cmd_analyze)

    # wordlist
    p_wl = sub.add_parser("wordlist", help="Build a custom wordlist from a file.")
    p_wl.add_argument("input_file", help="Path to password/dictionary list (or credential file with --from-creds).")
    p_wl.add_argument("--from-creds", action="store_true", help="Parse input as credential dump instead of raw lines.")
    p_wl.add_argument("--format", choices=("user-pass", "user-hash-pass"), default="user-pass")
    p_wl.add_argument("--no-original", action="store_true", help="Do not include original words.")
    p_wl.add_argument("--no-deleet", action="store_true", help="Do not de-leet words.")
    p_wl.add_argument("--no-numbers", action="store_true", help="Do not strip trailing numbers.")
    p_wl.add_argument("--no-special", action="store_true", help="Do not strip trailing/non-word specials.")
    p_wl.add_argument("--no-special-all", action="store_true", help="Do not strip all special characters.")
    p_wl.add_argument("--no-lowercase", action="store_true", help="Do not output lowercase de-leeted variants.")
    p_wl.add_argument("--no-camel", action="store_true", help="Do not output capitalized variants.")
    p_wl.add_argument("--freq-suffix", action="store_true", help="Append top 20 identified trailing suffixes.")
    p_wl.add_argument("--prefix", help="Prepend a fixed prefix string.")
    p_wl.add_argument("--suffix", help="Append a fixed suffix string.")
    p_wl.add_argument("--recursive", action="store_true", help="Apply recursive combinations.")
    p_wl.add_argument("-o", "--output", help="Output file path (default: stdout).")
    p_wl.set_defaults(func=_cmd_wordlist)

    # search
    p_search = sub.add_parser("search", help="Search parsed credentials and show Hashcat masks.")
    p_search.add_argument("input_file", help="Path to credential file.")
    p_search.add_argument("query", help="Substring to search for.")
    p_search.add_argument("--format", choices=("user-pass", "user-hash-pass"), default="user-pass")
    p_search.add_argument("--mode", choices=("password", "username"), default="password")
    p_search.add_argument("--variations", action="store_true", help="Match de-leeted password variations.")
    p_search.add_argument("--json", action="store_true", help="Output JSON.")
    p_search.set_defaults(func=_cmd_search)

    # pwned
    p_pwned = sub.add_parser("pwned", help="Check top passwords against HaveIBeenPwned API.")
    p_pwned.add_argument("input_file", help="Path to credential file (or password list with --raw-passwords).")
    p_pwned.add_argument("--raw-passwords", action="store_true", help="Treat each line as a raw password.")
    p_pwned.add_argument("--format", choices=("user-pass", "user-hash-pass"), default="user-pass")
    p_pwned.add_argument("--limit", type=int, default=10, help="Top N frequent passwords to check.")
    p_pwned.add_argument("--include-history", action="store_true", help="Include *_historyN entries.")
    p_pwned.add_argument("--timeout", type=float, default=4.0, help="HTTP timeout in seconds.")
    p_pwned.add_argument("--json", action="store_true", help="Output JSON.")
    p_pwned.set_defaults(func=_cmd_pwned)

    # project
    p_proj = sub.add_parser("project", help="Manage pwdlyser-total.xml over-time tracking files.")
    proj_sub = p_proj.add_subparsers(dest="project_action", required=True)
    p_init = proj_sub.add_parser("init", help="Create a new project XML file.")
    p_init.add_argument("xml_path")
    p_add = proj_sub.add_parser("add", help="Add a cracked-percentage record.")
    p_add.add_argument("xml_path")
    p_add.add_argument("--percent", type=int, required=True)
    p_add.add_argument("--date", help="Date string (YYYY-MM-DD, default today).")
    p_show = proj_sub.add_parser("show", help="Show records in a project XML file.")
    p_show.add_argument("xml_path")
    p_proj.set_defaults(func=_cmd_project)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
