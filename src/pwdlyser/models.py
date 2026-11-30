"""Data models for Pwdlyser."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


ALL_CHECKS: tuple[str, ...] = (
    "frequency",
    "length",
    "character",
    "common",
    "reuse",
    "keyboard",
    "date",
    "company",
    "admin",
    "username",
    "history",
    "weak",
    "pwned",
    "hashcat",
    "correlation",
)


@dataclass(frozen=True)
class Credential:
    """A parsed username and plaintext password pair."""

    username: str
    password: str


@dataclass(frozen=True)
class SecretsdumpEntry:
    """A single NTLM account entry parsed from secretsdump output."""

    username: str
    rid: int
    lm_hash: str
    nt_hash: str


@dataclass
class CrackingCorrelation:
    """Correlation metrics across secretsdump hashes and Hashcat/John potfiles."""

    total_accounts: int = 0
    cracked_accounts: int = 0
    uncracked_accounts: int = 0
    cracked_percentage: float = 0.0
    history_total: int = 0
    history_cracked: int = 0
    lm_present_accounts: list[str] = field(default_factory=list)
    empty_nt_accounts: list[str] = field(default_factory=list)
    nt_hash_reuse: list[tuple[str, int, list[str], str | None]] = field(default_factory=list)
    uncracked_admins: list[str] = field(default_factory=list)


@dataclass
class ADUserRecord:
    """Active Directory user metadata loaded from CSV or external export."""

    username: str
    last_logon: int = 0
    days_since_last_set: int = 0
    account_status: str = ""
    description: str = ""
    cracked: bool = False


@dataclass
class AnalysisConfig:
    """Configuration options controlling which analyses run and their thresholds."""

    min_length: int = 9
    include_history: bool = False
    company_names: list[str] = field(default_factory=list)
    admin_accounts: list[str] = field(default_factory=list)
    basewords: list[str] | None = None
    use_langdict: bool = False
    use_langdict_large: bool = False
    dict_min_length: int = 4
    dict_longest_match: bool = True
    max_pwned_check: int = 10
    pwned_timeout: float = 4.0
    enabled_checks: set[str] | None = None

    def is_enabled(self, check_name: str) -> bool:
        """Return whether a given analysis check is enabled."""
        if self.enabled_checks is None:
            return True
        return check_name in self.enabled_checks


@dataclass
class XmlReportSettings:
    """Vulnerability IDs and metadata used when generating XML output."""

    domain: str = ""
    source: str = ""
    vuln_id_overview: str = ""
    vuln_id_length: str = ""
    vuln_id_username: str = ""
    vuln_id_company: str = ""
    vuln_id_dict: str = ""
    vuln_id_reuse: str = ""
    vuln_id_keyboard: str = ""
    vuln_id_date: str = ""
    vuln_id_char_freq: str = ""
    vuln_id_history: str = ""
    vuln_id_weak: str = ""
    vuln_id_pwned: str = ""
    vuln_id_admins: str = ""


@dataclass
class ReportOptions:
    """Options for executive, technical, recommendations, and XML summaries."""

    enable_executive: bool = True
    enable_technical: bool = True
    enable_recommendations: bool = True
    mask_passwords: bool = False
    markdown: bool = False
    xml_output: bool = False
    ad_enabled_only_in_exec: bool = False


@dataclass
class WordlistOptions:
    """Options controlling Wordlist Builder transformations."""

    original: bool = True
    deleet: bool = True
    remove_trailing_numbers: bool = True
    remove_trailing_special: bool = True
    remove_all_special: bool = True
    lowercase: bool = True
    camel_case: bool = True
    freq_suffix: bool = True
    use_prefix: bool = False
    prefix: str = ""
    use_suffix: bool = False
    suffix: str = ""
    recursive: bool = False


@dataclass
class AnalysisResults:
    """Structured results produced by running Pwdlyser analysis checks."""

    total_raw: int = 0
    total_analysed: int = 0
    include_history: bool = False
    min_length: int = 9
    company_names: list[str] = field(default_factory=list)
    admin_accounts: list[str] = field(default_factory=list)

    # Tables (lists of dicts/tuples represented as clean records for JSON and display)
    frequency: list[tuple[str, int]] = field(default_factory=list)
    trailing_suffixes: list[tuple[str, int]] = field(default_factory=list)
    trailing_suffix_rules: list[tuple[str, int]] = field(default_factory=list)

    length_non_compliant: list[tuple[str, str, int]] = field(default_factory=list)
    length_frequency: list[tuple[int, int]] = field(default_factory=list)

    character_counts: list[tuple[str, int]] = field(default_factory=list)
    character_type_counts: list[tuple[str, int]] = field(default_factory=list)
    char_positions: list[tuple[int, str, int]] = field(default_factory=list)
    dominant_char_type: str = ""

    common_words: list[tuple[str, str, str]] = field(default_factory=list)
    common_words_chart: list[tuple[str, int]] = field(default_factory=list)

    reuse_shared: list[tuple[str, str, str]] = field(default_factory=list)
    reuse_general: list[tuple[str, int, list[str]]] = field(default_factory=list)
    reuse_admin: list[tuple[str, str, str]] = field(default_factory=list)
    reuse_frequency: list[tuple[str, int]] = field(default_factory=list)

    keyboard_patterns: list[tuple[str, str, str]] = field(default_factory=list)
    keyboard_frequency: list[tuple[str, int]] = field(default_factory=list)

    date_passwords: list[tuple[str, str, str]] = field(default_factory=list)
    date_frequency: list[tuple[str, int]] = field(default_factory=list)

    company_matches: list[tuple[str, str, str]] = field(default_factory=list)
    admin_matches: list[tuple[str, str]] = field(default_factory=list)
    username_matches: list[tuple[str, str]] = field(default_factory=list)

    history_reuse: list[tuple[str, str, int]] = field(default_factory=list)
    history_details: dict[str, list[tuple[str, str]]] = field(default_factory=dict)

    weak_passwords: list[tuple[str, str]] = field(default_factory=list)

    pwned_passwords: list[tuple[str, int]] = field(default_factory=list)
    pwned_admins: list[tuple[str, str, int]] = field(default_factory=list)
    pwned_error: str | None = None

    hashcat_masks: list[tuple[str, int]] = field(default_factory=list)
    entropy_stats: dict[str, float] = field(default_factory=dict)
    correlation: CrackingCorrelation | None = None

    timings: dict[str, str] = field(default_factory=dict)

    # Summary booleans mirroring C# state
    bool_summary_admin: bool = False
    bool_summary_length: bool = False
    bool_summary_company: bool = False
    bool_summary_common: bool = False
    bool_summary_user: bool = False
    bool_summary_keyboard: bool = False
    bool_summary_reuse: bool = False
    bool_summary_reuse_admin: bool = False
    bool_summary_date: bool = False
    bool_summary_history: bool = False
    bool_summary_character: bool = False
    bool_summary_pwned: bool = False
    bool_summary_weak: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Convert analysis results to a JSON-serializable dictionary."""
        return asdict(self)
