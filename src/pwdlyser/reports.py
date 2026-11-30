"""Executive, technical, recommendations, XML, CSV, and over-time reporting."""

from __future__ import annotations

import csv
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path
from xml.dom import minidom
from xml.sax.saxutils import escape as xml_escape

from .models import (
    ADUserRecord,
    AnalysisResults,
    ReportOptions,
    XmlReportSettings,
)
from .utils import first_letter_to_upper, mask_password


def _pct_label(count: int, total: int) -> str:
    if total <= 0:
        return "0"
    rounded = int(round((count / total) * 100, 0))
    return "< 1" if rounded == 0 else str(rounded)


def _join_names_title(names: list[str]) -> str:
    if not names:
        return ""
    if len(names) == 1:
        return first_letter_to_upper(names[0])
    # Preserve C# ordering where items are prepended with ", "
    joined = ""
    for name in names:
        joined = f"{first_letter_to_upper(name)}, {joined}"
    return joined


def _render_section_rows(
    intro: str,
    md_header: tuple[str, ...],
    rows: list[tuple[str, ...]],
    markdown: bool,
    plain_formatter,
) -> str:
    lines = [intro]
    if markdown:
        lines.append("")
        lines.append("| " + " | ".join(md_header) + " |")
        lines.append("| " + " | ".join("--------" for _ in md_header) + " |")
        for row in rows:
            lines.append("| " + " | ".join(row) + " |")
    else:
        for row in rows:
            lines.append(plain_formatter(row))
    lines.append("")
    lines.append("")
    return "\n".join(lines)


def generate_executive_summary(
    results: AnalysisResults,
    ad_users: list[ADUserRecord] | None = None,
    enabled_only: bool = False,
) -> str:
    """Generate the management-ready Executive Summary text."""
    total = results.total_analysed
    exec_enabled_str = ""
    if results.correlation is not None and results.correlation.total_accounts > 0:
        corr = results.correlation
        pct = int(round(corr.cracked_percentage, 0))
        exec_enabled_str = (
            f"This amounts to {pct}% ({corr.cracked_accounts} of {corr.total_accounts}) "
            "of the extracted domain accounts that were able to be computed into plaintext."
        )
    elif ad_users and len(ad_users) > total:
        if enabled_only:
            denom = sum(1 for u in ad_users if "Enabled" in u.account_status)
            if denom > 0:
                pct = int(round((total / denom) * 100, 0))
                exec_enabled_str = (
                    f"This amounts to {pct}% of the {denom} total enabled domain "
                    "user accounts that were able to be computed into plaintext."
                )
        else:
            denom = len(ad_users)
            pct = int(round((total / denom) * 100, 0))
            exec_enabled_str = (
                f"This amounts to {pct}% of the {denom} total domain "
                "user accounts that were able to be computed into plaintext."
            )

    parts: list[str] = [
        "A password audit was performed against the extracted password hashes. "
        "Password cracking methods and tools were used to enumerate the plaintext "
        "passwords, and as such not all of the passwords were able to be identified "
        f"within a reasonable time frame. In total, there were {total} username and "
        f"plaintext password combinations that were obtained and have been analysed. "
        f"{exec_enabled_str}".rstrip()
    ]

    # Top 10 password frequency
    if results.frequency:
        top_pw, top_cnt = results.frequency[0]
        if top_cnt > 1:
            freq_lines = [
                "As part of the password audit, the top 10 most commonly used "
                "passwords within the organisation have been compiled. This list has "
                "been broken up with the most frequently used passwords and the "
                "numeric value of the total passwords for each: "
            ]
            for pw, cnt in results.frequency[:10]:
                label = pw if pw else "*****BLANK PASSWORD*****"
                freq_lines.append(f"- {label} : {cnt} : {_pct_label(cnt, total)}%")
            parts.append("\n".join(freq_lines))
        else:
            parts.append(
                "As part of the password audit, the top 10 most commonly used "
                "passwords within the organisation have been compiled. Throughout "
                "the list of passwords that were analysed there were no multiple "
                "occurrences of passwords, highlighting that each user account has "
                "a unique password. This does not mean that uncracked passwords also "
                "share unique passwords, and as such an analysis of the hashes should "
                "also be reviewed."
            )

    # Company Name
    if results.company_names:
        multi_org = _join_names_title(results.company_names)
        if results.bool_summary_company:
            parts.append(
                f"The organisation name, or a variation of the name (such as an "
                f"abbreviation) '{multi_org}' was found to appear within "
                f"{len(results.company_matches)} of the passwords that were able to "
                "be obtained during the password audit. For any system or administrative "
                "user accounts that have a variation of the company name as their "
                "password it is highly recommended that the passwords are changed to "
                "prevent targeted guessing attacks."
            )
        else:
            parts.append(
                f"The organisation name, or a variation of the name (such as an "
                f"abbreviation) '{multi_org}' was not found to appear within any of "
                "the passwords that were able to be obtained during the password audit. "
                "This demonstrates that staff members and other users have been educated "
                "sufficiently to the risks of using a variation of the organisation name "
                "within their passwords."
            )

    # Common base words
    if results.bool_summary_common:
        cnt = len(results.common_words)
        verb = "was" if cnt == 1 else "were"
        parts.append(
            "One of the most common weaknesses relating to passwords is where users "
            "and administrators utilise passwords that are a variation of commonly used "
            "passwords, base dictionary words, names, and even phrases. Overall, there "
            f"{verb} {cnt} passwords that were found to have a variation of one of "
            "these common words or phrases. Some of these passwords are based on the "
            "words 'password', 'qwerty', 'starwars', 'system', 'admin', 'letmein', "
            "and 'iloveyou'."
        )

    # Keyboard walking
    kb_cnt = len(results.keyboard_patterns)
    if results.bool_summary_keyboard:
        verb = "was" if kb_cnt == 1 else "were"
        parts.append(
            "As part of the wider password analysis each password was assessed and "
            "compared to common keyboard patterns. These keyboard patterns were defined "
            "by the QWERTY, AZERTY, or DVORAK layouts and are noted where a password is "
            "made up of characters in close proximity such as 'qwer', 'zxcvbn', and "
            "'qazwsx' as an example. This is known as 'keyboard walking'. In total "
            f"there {verb} {kb_cnt} passwords in use that had at least one of these "
            "or other variations."
        )
    else:
        parts.append(
            "As part of the wider password analysis each user account password was "
            "assessed and compared to common keyboard patterns. These keyboard patterns "
            "were defined by the QWERTY, AZERTY, or DVORAK layouts and are noted to be "
            "where a password is made up of characters in close proximity such as where "
            "users have used 'qwer', 'zxcvbn', and 'qazwsx' as an example. This is "
            "known as 'keyboard walking'. The results of this part of the audit revealed "
            "that there were no verifiable instances of user accounts being set with a "
            "common keyboard walking pattern."
        )

    # Usernames in passwords
    if results.bool_summary_user:
        cnt = len(results.username_matches)
        verb = "was" if cnt == 1 else "were"
        parts.append(
            f"There {verb} {cnt} passwords that were identified as using a password "
            "that was a variation of the username. This includes additional prefixed or "
            "suffixed characters, substitutions within the word (i.e. 3 instead of e), "
            "or the username as it appears. Penetration testers, and more importantly "
            "attackers, will often check system or administrative accounts that have a "
            "variation of the username set as the password and as such it is critical "
            "that organisations do not use this convention for password security."
        )
    else:
        parts.append(
            "There were no instances that were identified where user accounts were "
            "using a password that was a variation of the username. This area of "
            "analysis focuses on passwords that have additional prefixed or suffixed "
            "characters, substitutions within the word (i.e. 3 instead of e), but also "
            "includes verifying whether the username has directly been set as the "
            "password. Penetration testers, and more importantly attackers will often "
            "check system or administrative accounts that have a variation of the "
            "username set as the password, and as such it is critical that "
            "organisations do not use this convention for password security."
        )

    # Password reuse / sharing
    if results.bool_summary_reuse or results.bool_summary_reuse_admin:
        if results.bool_summary_reuse:
            cnt = len(results.reuse_shared)
            verb = "was" if cnt == 1 else "were"
            acct = "account" if cnt == 1 else "accounts"
            parts.append(
                f"There {verb} {cnt} user {acct} that were found to share the same "
                "password between similarly named accounts. These are believed to be "
                "service accounts or individual user accounts that are operated by the "
                "same user. Password re-use should be investigated as when a password "
                "is reused between a low privileged and a high privileged account it can "
                "lead to a compromise of systems that the high privileged account is "
                "authorised to access."
            )
        if results.reuse_admin:
            cnt = len(results.reuse_admin)
            verb = "was" if cnt == 1 else "were"
            acct = "account" if cnt == 1 else "accounts"
            parts.append(
                f"During the audit there {verb} {cnt} user {acct} that were identified "
                "as sharing the same password as other administrative accounts. This can "
                "often be an indication that service or administrative accounts are not "
                "being set with strong and unique passwords."
            )

    # Dates
    if results.bool_summary_date:
        cnt = len(results.date_passwords)
        parts.append(
            "Users often utilise dates and times when creating their passwords. This "
            "usually appears in a basic form, such as 'Tuesday123', 'Summer2018', "
            "'January18', etc. As part of this audit it was possible to discover "
            f"{cnt} passwords using a variation of these basic dates/times. Depending "
            "upon the simplicity of the passwords it may be trivial for an attacker to "
            "brute force these and gain access to enabled user accounts."
        )
    else:
        parts.append(
            "Users often utilise dates and times when creating their passwords. This "
            "usually appears in a basic form, such as 'Tuesday123', 'Summer2018', "
            "'January18', etc. There were no instances where user accounts used "
            "passwords that contained a form of the date (e.g. day of the week, month, "
            "season, etc)."
        )

    # History reuse
    if results.bool_summary_history:
        cnt = len(results.history_reuse)
        verb = "was" if cnt == 1 else "were"
        acct = "account" if cnt == 1 else "accounts"
        parts.append(
            "This audit included a review of historical Active Directory passwords. "
            "These user accounts are suffixed with '_history' and are numbered "
            "incrementally from the most recent password to the oldest stored in Active "
            "Directory (for example user1, user1_history0, user1_history1, etc). In "
            f"total there {verb} {cnt} user {acct} that {verb} found to re-use a "
            "previous password."
        )

    # Character analysis entropy
    if results.bool_summary_character:
        char_cnt = len(results.character_counts)
        if char_cnt >= 85:
            entropy_text = (
                "This character-set was found to be largely varied, likely indicating "
                "that users utilise uppercase, lowercase, numeric, and special "
                "characters. The larger the character variance the potentially more "
                "random and complex the user password."
            )
        elif char_cnt > 36:
            entropy_text = (
                "The passwords that were identified were found to be using a mixture "
                "of uppercase, lowercase, numeric, and special characters although there "
                "is room for further improvement in the variety of characters that are "
                "used. Users should be educated to include different special characters "
                "within their passwords, which would considerably increase the total "
                "entropy and reduce the likelihood of their passwords being compromised "
                "in the event of a malicious attack or data breach."
            )
        else:
            entropy_text = (
                "Users do not appear to be using a large variance of available "
                "characters within their passwords, which greatly reduces the potential "
                "entropy and increases the likelihood that a malicious attacker could "
                "compromise a password in the event of a brute-force or offline-based "
                "cracking attack. Depending upon the total percentage of passwords that "
                "were able to be obtained for the analysis aspect this could indicate "
                "that poor password practices are being followed throughout the "
                "organisation."
            )
        parts.append(
            f"Following character analysis of the entire password list, which was "
            f"comprised of a total number of {char_cnt} different characters from "
            f"various character-sets, the majority of users were mainly found to "
            f"utilise {results.dominant_char_type} characters. {entropy_text}"
        )

    # Pwned Passwords
    if results.bool_summary_pwned:
        parts.append(
            "Password cracking attacks are most often catalysed by the use of "
            "'wordlists', also known as a dictionary attack, wherein a list of words, "
            "phrases, or more commonly previously discovered passwords are used to "
            "compare and compute the password hashes to a plaintext counterpart. "
            "Further analysis performed against the most frequently used passwords as "
            "a result of this wider password analysis showed that there were a number "
            "of passwords that were known to have been compromised in publicly "
            "released data breaches."
        )

    if results.pwned_admins:
        cnt = len(results.pwned_admins)
        verb = "was" if cnt == 1 else "were"
        parts.append(
            f"Additionally, there {verb} {cnt} administrative user accounts that were "
            "found to be using passwords that have previously been seen in data leaks. "
            "The risk of administrative accounts using these passwords is that it would "
            "be trivial for an attacker to compromise the respective accounts using "
            "publicly available wordlists that have been created as a result of these "
            "data breaches."
        )

    # Administrators
    if results.bool_summary_admin:
        cnt = len(results.admin_matches)
        verb = "was" if cnt == 1 else "were"
        acct = "account" if cnt == 1 else "accounts"
        parts.append(
            f"Finally, there {verb} {cnt} administrative {acct} (built-in "
            "Administrators, Domain Admins, Enterprise Admins, etc.) that "
            f"{verb} able to be compromised through password cracking. Administrative "
            "user accounts (including service accounts with administrative permissions) "
            "should use unique, strong passwords. Using a password manager for these "
            "accounts would ensure that long, random passwords can be easily used and "
            "would therefore greatly increase the security posture of these user accounts."
        )

    if results.correlation is not None:
        corr = results.correlation
        if corr.lm_present_accounts:
            parts.append(
                f"In addition, {len(corr.lm_present_accounts)} accounts were found to "
                "have legacy LM hashes stored alongside NT hashes, which are trivial "
                "to crack offline and should be disabled via policy and rotated."
            )
        reused_hashes = [r for r in corr.nt_hash_reuse if r[3] is None]
        if reused_hashes:
            parts.append(
                f"Hash correlation across the full secretsdump also identified "
                f"{len(reused_hashes)} uncracked NT hash groups shared across multiple "
                "user accounts, indicating password reuse even among uncracked accounts."
            )

    return "\n\n".join(parts)


def generate_technical_summary(
    results: AnalysisResults,
    options: ReportOptions | None = None,
    xml_settings: XmlReportSettings | None = None,
) -> tuple[str, str]:
    """Generate the Technical Summary text (plain or Markdown) and XML report."""
    opts = options or ReportOptions()
    xml_cfg = xml_settings or XmlReportSettings()
    md = opts.markdown
    mask = opts.mask_passwords
    total = results.total_analysed

    tech_sections: list[str] = []
    xml_vulns: list[tuple[str, str]] = []

    overview = (
        "A password audit was performed against the extracted password hashes. "
        "Password cracking methods and tools were used to enumerate the plaintext "
        "password counterparts, and as such not all of the passwords were able to be "
        f"identified. In total, there were {total} username and password combinations "
        "that were obtained and have been analysed.\n\n"
    )
    tech_sections.append(overview)
    xml_vulns.append((xml_cfg.vuln_id_overview, overview))

    # Cracking Correlation section (secretsdump + potfiles)
    if results.correlation is not None:
        corr = results.correlation
        corr_rows = [
            ("Total Accounts", str(corr.total_accounts)),
            ("Cracked Accounts", f"{corr.cracked_accounts} ({corr.cracked_percentage}%)"),
            ("Uncracked Accounts", str(corr.uncracked_accounts)),
            ("Accounts With Legacy LM Hash", str(len(corr.lm_present_accounts))),
            ("Accounts With Empty NT Hash", str(len(corr.empty_nt_accounts))),
            ("Shared NT Hash Groups", str(len(corr.nt_hash_reuse))),
        ]
        corr_block = _render_section_rows(
            "Hash correlation summary comparing the extracted NTLM dump against supplied potfile(s): ",
            ("Metric", "Value"),
            corr_rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )
        if corr.nt_hash_reuse:
            nt_rows = [
                (
                    h,
                    str(cnt),
                    ", ".join(users[:10]) + (" ..." if len(users) > 10 else ""),
                    mask_password(pw, mask) if pw is not None else "<UNCRACKED>",
                )
                for h, cnt, users, pw in corr.nt_hash_reuse
            ]
            corr_block += _render_section_rows(
                "NT hashes shared across multiple accounts (including uncracked accounts): ",
                ("NT Hash", "Accounts", "Usernames", "Password"),
                nt_rows,
                md,
                lambda r: f"- {r[0]} ({r[1]} accounts: {r[2]}) : {r[3]}",
            )
        tech_sections.append(corr_block)

    # Cross-account general reuse
    if results.reuse_general:
        gen_rows = [
            (
                mask_password(pw, mask),
                str(cnt),
                ", ".join(users[:10]) + (" ..." if len(users) > 10 else ""),
            )
            for pw, cnt, users in results.reuse_general[:25]
        ]
        tech_sections.append(
            _render_section_rows(
                "Passwords shared across multiple distinct user accounts: ",
                ("Password", "Accounts", "Usernames"),
                gen_rows,
                md,
                lambda r: f"- {r[0]} ({r[1]} accounts) : {r[2]}",
            )
        )

    # Character & Password Frequency section
    char_freq_block = ""
    if results.character_counts:
        top_chars = [(ch, str(cnt)) for ch, cnt in results.character_counts[:20]]
        char_freq_block += _render_section_rows(
            f"The top 20 characters used out of {total} passwords and the total number "
            "of instances (character and total number of instances): ",
            ("Characters", "Times Seen"),
            top_chars,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )

    if results.character_type_counts:
        type_rows = [(t, str(cnt)) for t, cnt in results.character_type_counts]
        char_freq_block += _render_section_rows(
            f"From the {total} passwords that were assessed the overall usage of each "
            "different character-type used within passwords has been assessed and is "
            "broken down as follows: ",
            ("Character Type", "Times Seen"),
            type_rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )

    if results.frequency and results.frequency[0][1] > 1:
        freq_rows = []
        for pw, cnt in results.frequency[:15]:
            label = pw if pw else "*****BLANK PASSWORD*****"
            freq_rows.append((label, str(cnt), f"{_pct_label(cnt, total)}%"))
        char_freq_block += _render_section_rows(
            "As part of the password audit, the top 15 most commonly used passwords "
            "within the organisation has been compiled. This list has been broken up "
            "with the most frequently used passwords and the numeric value of the total "
            "passwords for each: ",
            ("Password", "Times Seen", "Percentage of Total"),
            freq_rows,
            md,
            lambda r: f"- {r[0]} : {r[1]} : {r[2]}",
        )

    if char_freq_block:
        tech_sections.append(char_freq_block)
        xml_vulns.append((xml_cfg.vuln_id_char_freq, char_freq_block))

    # Length section
    length_block = ""
    if results.length_frequency:
        len_rows = [
            (str(length), str(cnt), f"{_pct_label(cnt, total)}%")
            for length, cnt in results.length_frequency[:10]
        ]
        length_block += _render_section_rows(
            "The following is a top 10 descending list of the most popular password "
            "lengths and their representative amount of the total passwords that were "
            "analysed (total count and percentage): ",
            ("Password Length", "Times Seen", "Percentage of Total"),
            len_rows,
            md,
            lambda r: f"- Length : {r[0]} : {r[1]} : {r[2]}",
        )

    if results.length_non_compliant:
        nc_rows = [
            (user, mask_password(pw, mask))
            for user, pw, _ in results.length_non_compliant
        ]
        length_block += _render_section_rows(
            f"The length of the following user accounts have passwords set that do not "
            f"meet the minimum of {results.min_length} characters: ",
            ("Username", "Password"),
            nc_rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )

    if length_block:
        tech_sections.append(length_block)
        xml_vulns.append((xml_cfg.vuln_id_length, length_block))

    # Username in password
    if results.username_matches:
        user_rows = [(u, mask_password(p, mask)) for u, p in results.username_matches]
        block = _render_section_rows(
            "The following user accounts were found to have the username, or a "
            "variation of the username, set as the password: ",
            ("Username", "Password"),
            user_rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )
        tech_sections.append(block)
        xml_vulns.append((xml_cfg.vuln_id_username, block))

    # Reuse (similar accounts + admin reuse)
    reuse_block = ""
    if results.reuse_shared:
        rows = [
            (u1, mask_password(p, mask), u2) for u1, p, u2 in results.reuse_shared
        ]
        reuse_block += _render_section_rows(
            "The following accounts were found to share the same password between "
            "similarly named accounts. These are believed to be service accounts or "
            "individual user accounts that are operated by the same user. Password "
            "re-use should be investigated as when a password is reused between a low "
            "privileged and a high privileged account it can lead to a compromise of "
            "systems that the high privileged account is authorised to access: ",
            ("Username", "Password", "Shared with Username"),
            rows,
            md,
            lambda r: f"- {r[0]} : {r[1]} - Shared with: {r[2]}",
        )

    if results.reuse_admin:
        rows = [(u1, mask_password(p, mask), u2) for u1, p, u2 in results.reuse_admin]
        reuse_block += _render_section_rows(
            "The following accounts were found to share the same password between low "
            "privileged and high-privileged administrative accounts: ",
            ("Username", "Password", "Shared with Username"),
            rows,
            md,
            lambda r: f"- {r[0]} : {r[1]} - Shared with: {r[2]}",
        )

    if reuse_block:
        tech_sections.append(reuse_block)
        xml_vulns.append((xml_cfg.vuln_id_reuse, reuse_block))

    # Admin accounts
    if results.admin_matches:
        rows = [(u, mask_password(p, mask)) for u, p in results.admin_matches]
        block = _render_section_rows(
            "The following user accounts were identified as service accounts or user "
            "accounts with Domain Administrator privileges (Domain Admins, Enterprise "
            "Admins, built-in Administrators, etc.) and were found to use passwords "
            "that were not sufficiently strong enough for the delegated account privileges: ",
            ("Username", "Password"),
            rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )
        tech_sections.append(block)
        xml_vulns.append((xml_cfg.vuln_id_admins, block))

    # Company Name
    if results.company_matches and results.company_names:
        multi_org = _join_names_title(results.company_names)
        sample_org = first_letter_to_upper(results.company_names[0])
        rows = [(u, mask_password(p, mask)) for u, p, _ in results.company_matches]
        block = _render_section_rows(
            f"The organisation name '{multi_org}', or a variation (such as "
            f"'{sample_org}2017!') was found within the following "
            f"{len(results.company_matches)} passwords: ",
            ("Username", "Password"),
            rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )
        tech_sections.append(block)
        xml_vulns.append((xml_cfg.vuln_id_company, block))

    # Common basewords
    if results.common_words:
        rows = [(u, mask_password(p, mask)) for u, p, _ in results.common_words]
        block = _render_section_rows(
            "The following user accounts were found to have a password that was a "
            "variation of the most common user passwords, which can include 'password', "
            "'letmein', '123456', 'admin', 'iloveyou', 'friday', or 'qwerty': ",
            ("Username", "Password"),
            rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )
        tech_sections.append(block)
        xml_vulns.append((xml_cfg.vuln_id_dict, block))

    # Dates
    if results.date_passwords:
        rows = [(u, mask_password(p, mask)) for u, p, _ in results.date_passwords]
        block = _render_section_rows(
            "The following user accounts were found to have a password that was a "
            "variation of a day or date (e.g. Monday01, September2016, or Janvier08!): ",
            ("Username", "Password"),
            rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )
        tech_sections.append(block)
        xml_vulns.append((xml_cfg.vuln_id_date, block))

    # Keyboard
    if results.keyboard_patterns:
        rows = [(u, mask_password(p, mask)) for u, p, _ in results.keyboard_patterns]
        block = _render_section_rows(
            "The following user accounts were identified as having passwords that "
            "utilise common keyboard walking patterns such as qwer, zxcvbn, qazwsx, "
            "asdf, q1w2e3, a1z2e3r4t5y6, etc: ",
            ("Username", "Password"),
            rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )
        tech_sections.append(block)
        xml_vulns.append((xml_cfg.vuln_id_keyboard, block))

    # Pwned & Pwned Admins
    pwned_block = ""
    if results.pwned_passwords:
        rows = [(p, str(cnt)) for p, cnt in results.pwned_passwords]
        pwned_block += _render_section_rows(
            "Each of the following passwords, which were extracted from the most "
            "frequently used passwords in the analysis results, were identified as "
            "being compromised in previous data breaches that have been made public. "
            "The number of times that these have been seen in a data leak is listed "
            "next to the password: ",
            ("Password", "Times Seen"),
            rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )

    if results.pwned_admins:
        rows = [
            (u, mask_password(p, mask), str(cnt)) for u, p, cnt in results.pwned_admins
        ]
        pwned_block += _render_section_rows(
            "Additionally, each of the following Administrative user accounts were "
            "identified as being compromised in previous data breaches that have been "
            "made public. The number of times that these have been seen in a data leak "
            "is listed next to the username and password: ",
            ("Username", "Password", "Times Seen"),
            rows,
            md,
            lambda r: f"- {r[0]} : {r[1]} : {r[2]}",
        )

    if pwned_block:
        tech_sections.append(pwned_block)
        xml_vulns.append((xml_cfg.vuln_id_pwned, pwned_block))

    # Weak passwords
    if results.weak_passwords:
        rows = [(u, mask_password(p, mask)) for u, p in results.weak_passwords]
        block = _render_section_rows(
            "The following user accounts and associated passwords were found to be "
            "insufficiently strong. This area of analysis is broadly generic and aims "
            "to cover the majority of the passwords that do not conform to basic "
            "complexity rules or policy driven password requirements: ",
            ("Username", "Password"),
            rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )
        tech_sections.append(block)
        xml_vulns.append((xml_cfg.vuln_id_weak, block))

    # History reuse
    if results.history_reuse:
        rows = [(u, mask_password(p, mask)) for u, p, _ in results.history_reuse]
        block = _render_section_rows(
            "This audit included a review of historical Active Directory passwords. "
            "These user accounts are suffixed with '_history' and are numbered "
            "incrementally from the most recent password to the oldest stored in Active "
            "Directory (for example user1, user1_history0, user1_history1, etc). The "
            "following user accounts were found to re-use a previous password as their "
            "current user account password:",
            ("Username", "Password"),
            rows,
            md,
            lambda r: f"- {r[0]} : {r[1]}",
        )
        tech_sections.append(block)
        xml_vulns.append((xml_cfg.vuln_id_history, block))

    xml_text = build_vulnerability_xml(xml_cfg, xml_vulns)
    return "".join(tech_sections).rstrip() + "\n", xml_text


def build_vulnerability_xml(
    xml_cfg: XmlReportSettings,
    vulnerabilities: list[tuple[str, str]],
) -> str:
    """Build pretty-printed vulnerability XML matching Pwdlyser's XML schema."""
    vuln_nodes = []
    for vuln_id, info in vulnerabilities:
        vuln_nodes.append(
            f'<vulnerability id="{xml_escape(vuln_id)}">'
            f"<information>\n{xml_escape(info)}\n</information>"
            "</vulnerability>"
        )

    raw_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<items source="{xml_escape(xml_cfg.source)}" version="1.0">'
        f'<item ipaddress="" hostname="{xml_escape(xml_cfg.domain)}">'
        "<services>"
        '<service name="" port="" protocol="tcp">'
        "<vulnerabilities>"
        + "".join(vuln_nodes)
        + "</vulnerabilities>"
        "</service>"
        "</services>"
        "</item>"
        "</items>"
    )
    parsed = minidom.parseString(raw_xml.encode("utf-8"))
    return parsed.toprettyxml(indent="  ", encoding="utf-8").decode("utf-8")


def generate_recommendations(results: AnalysisResults) -> str:
    """Generate tailored remediation recommendations from analysis findings."""
    sections: list[str] = []

    if results.admin_matches or results.pwned_admins:
        para = []
        if results.admin_matches:
            para.append(
                "The administrator accounts that were identified as having weak "
                "passwords should have their respective passwords changed and the "
                "password policy surrounding administrative or otherwise highly "
                "privileged user accounts should be further strengthened. As a "
                "general suggestion a separate password policy could be configured to "
                "require a minimum password length of 15 or more characters."
            )
        if results.pwned_admins:
            para.append(
                "Similarly, the administrator accounts that were found to use "
                "passwords that were previously seen in publicly-disclosed data-leaks "
                "should be changed."
            )
        sections.append(" ".join(para))

    if results.common_words:
        sections.append(
            "Mitigating the use of commonly used passwords or those that are based "
            "upon plaintext dictionary words is a difficult control to implement via "
            "technical means. User education through security awareness training is a "
            "key recommendation to improve the overall security posture. However, "
            "there are third-party integrations that could be used to perform "
            "validation checks for keywords, dictionary lists, or industry recognised "
            "insecure passwords."
        )

    if results.company_matches:
        sections.append(
            "The use of the organisation/company name within passwords is a commonly "
            "observed practice with end-users. Similar to the use of dictionary-based "
            "words both user education towards stronger password security and technical "
            "controls can be implemented, with the latter using the organisation name "
            "as a basis for keyword validation."
        )

    if results.reuse_shared:
        sections.append(
            "User accounts that utilise privilege separation are often designated via "
            'human-readable suffixes, for example "user1" and "user1_da". Where the '
            "identified accounts were found to share a password with a similarly named "
            "account it is highly recommended to enforce a stronger password policy for "
            "the higher-privileged accounts as a technical mitigation."
        )

    return "\n\n".join(sections)


def create_project_xml(path: str | Path) -> None:
    """Create a fresh pwdlyser-total.xml over-time tracking file."""
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<DocumentElement>\n"
        '  <Item date="1970-01-01" total="0" />\n'
        "</DocumentElement>\n",
        encoding="utf-8",
    )


def load_project_xml(path: str | Path) -> list[tuple[str, int]]:
    """Load (date, percentage) records from a pwdlyser-total.xml file."""
    file_path = Path(path)
    if not file_path.exists():
        create_project_xml(file_path)
    tree = ET.parse(file_path)
    root = tree.getroot()
    records: list[tuple[str, int]] = []
    for item in root.findall("Item"):
        rec_date = item.attrib.get("date", "")
        total_raw = item.attrib.get("total", "0")
        try:
            total_val = int(round(float(total_raw)))
        except ValueError:
            total_val = 0
        records.append((rec_date, total_val))
    return records


def add_project_record(
    path: str | Path,
    total_percent: int,
    record_date: str | None = None,
) -> list[tuple[str, int]]:
    """Append a date/percentage entry to pwdlyser-total.xml, replacing placeholder."""
    file_path = Path(path)
    records = load_project_xml(file_path)
    if len(records) == 1 and records[0][0] == "1970-01-01":
        records.clear()

    entry_date = record_date or date.today().isoformat()
    records.append((entry_date, int(total_percent)))

    root = ET.Element("DocumentElement")
    for rec_date, pct in records:
        ET.SubElement(root, "Item", {"date": rec_date, "total": str(pct)})

    xml_str = minidom.parseString(ET.tostring(root, encoding="utf-8")).toprettyxml(
        indent="  ", encoding="utf-8"
    )
    file_path.write_bytes(xml_str)
    return records


def export_results_csv_dir(results: AnalysisResults, out_dir: str | Path) -> list[Path]:
    """Export all populated analysis tables to individual CSV files."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)

    tables: list[tuple[str, list[str], list[tuple]]] = [
        ("frequency.csv", ["Password", "Occurrences"], results.frequency),
        ("trailing_suffixes.csv", ["Suffix", "Occurrences"], results.trailing_suffixes),
        ("hashcat_suffix_rules.csv", ["Hashcat Rule", "Occurrences"], results.trailing_suffix_rules),
        ("length_non_compliant.csv", ["Username", "Password", "Length"], results.length_non_compliant),
        ("length_frequency.csv", ["Length", "Occurrences"], results.length_frequency),
        ("characters.csv", ["Character", "Occurrences"], results.character_counts),
        ("character_types.csv", ["Character Type", "Occurrences"], results.character_type_counts),
        ("char_positions.csv", ["Position", "Character", "Occurrences"], results.char_positions),
        ("common_words.csv", ["Username", "Password", "Base Word"], results.common_words),
        ("reuse_general.csv", ["Password", "Account Count", "Usernames"], [
            (pw, cnt, ";".join(users)) for pw, cnt, users in results.reuse_general
        ]),
        ("reuse_shared.csv", ["Username", "Password", "Shared Account"], results.reuse_shared),
        ("reuse_admin.csv", ["Username", "Password", "Admin Account"], results.reuse_admin),
        ("keyboard.csv", ["Username", "Password", "Keyboard Pattern"], results.keyboard_patterns),
        ("dates.csv", ["Username", "Password", "Base Word"], results.date_passwords),
        ("company.csv", ["Username", "Password", "Company Name"], results.company_matches),
        ("admins.csv", ["Username", "Password"], results.admin_matches),
        ("usernames.csv", ["Username", "Password"], results.username_matches),
        ("history_reuse.csv", ["Username", "Current Password", "Reuse Occurrences"], results.history_reuse),
        ("weak_passwords.csv", ["Username", "Password"], results.weak_passwords),
        ("pwned_passwords.csv", ["Password", "Occurrences"], results.pwned_passwords),
        ("pwned_admins.csv", ["Username", "Password", "Occurrences"], results.pwned_admins),
        ("hashcat_masks.csv", ["Hashcat Mask", "Occurrences"], results.hashcat_masks),
    ]

    if results.correlation is not None:
        corr = results.correlation
        tables.append(
            (
                "nt_hash_reuse.csv",
                ["NT Hash", "Account Count", "Usernames", "Cracked Password"],
                [
                    (h, cnt, ";".join(users), pw if pw is not None else "")
                    for h, cnt, users, pw in corr.nt_hash_reuse
                ],
            )
        )
        tables.append(
            (
                "correlation_summary.csv",
                ["Metric", "Value"],
                [
                    ("total_accounts", corr.total_accounts),
                    ("cracked_accounts", corr.cracked_accounts),
                    ("uncracked_accounts", corr.uncracked_accounts),
                    ("cracked_percentage", corr.cracked_percentage),
                    ("history_total", corr.history_total),
                    ("history_cracked", corr.history_cracked),
                    ("lm_present_count", len(corr.lm_present_accounts)),
                    ("empty_nt_count", len(corr.empty_nt_accounts)),
                ],
            )
        )

    written: list[Path] = []
    for filename, headers, rows in tables:
        out_path = target / filename
        with out_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(headers)
            writer.writerows(rows)
        written.append(out_path)
    return written
