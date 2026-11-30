"""Pwdlyser - Python port of the Pwdlyser password analysis toolkit."""

from .analyzer import run_analysis
from .hibp import HibpClient, HibpError
from .models import (
    ALL_CHECKS,
    ADUserRecord,
    AnalysisConfig,
    AnalysisResults,
    CrackingCorrelation,
    Credential,
    ReportOptions,
    SecretsdumpEntry,
    WordlistOptions,
    XmlReportSettings,
)
from .parser import (
    EMPTY_LM_HASH,
    EMPTY_NT_HASH,
    correlate_secretsdump,
    decode_hex_password,
    load_ad_users_csv,
    load_credentials_file,
    load_list_file,
    load_potfiles,
    load_secretsdump_file,
    mark_cracked_ad_users,
    parse_credentials_lines,
    parse_potfile_lines,
    parse_secretsdump_lines,
    save_ad_users_csv,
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
from .wordlist import build_wordlist, save_wordlist

__version__ = "0.1.0"

__all__ = [
    "ALL_CHECKS",
    "ADUserRecord",
    "AnalysisConfig",
    "AnalysisResults",
    "CrackingCorrelation",
    "Credential",
    "EMPTY_LM_HASH",
    "EMPTY_NT_HASH",
    "HibpClient",
    "HibpError",
    "ReportOptions",
    "SecretsdumpEntry",
    "WordlistOptions",
    "XmlReportSettings",
    "add_project_record",
    "build_wordlist",
    "correlate_secretsdump",
    "create_project_xml",
    "decode_hex_password",
    "export_results_csv_dir",
    "generate_executive_summary",
    "generate_recommendations",
    "generate_technical_summary",
    "load_ad_users_csv",
    "load_credentials_file",
    "load_list_file",
    "load_potfiles",
    "load_project_xml",
    "load_secretsdump_file",
    "mark_cracked_ad_users",
    "parse_credentials_lines",
    "parse_potfile_lines",
    "parse_secretsdump_lines",
    "run_analysis",
    "save_ad_users_csv",
    "save_wordlist",
    "search_credentials",
]
