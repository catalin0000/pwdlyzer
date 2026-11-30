# pwdlyzer

Python CLI and library port of Pwdlyser (Password Analyser) for auditing cracked plaintext credential dumps (Active Directory, databases, Hashcat/John outputs, etc.).

## Installation

Requires Python 3.10+ and `requests` (automatically falls back to stdlib `urllib.request` if `requests` is unavailable).

```bash
pip install -e .
```

Or run directly from the repository without installing:

```powershell
$env:PYTHONPATH = "src"
python -m pwdlyser --help
```

```bash
PYTHONPATH=src python3 -m pwdlyser --help
```

---

## Input Formats

- **`user-pass`** (default): `username:password` (splits on first `:`, so passwords containing `:` are preserved)
- **`user-hash-pass`**: `username:hash:password` (splits on first two `:`)
- **`secretsdump` + Hashcat/John potfiles** (`--secretsdump` or `--format secretsdump` with `--potfile`):
  - Parses `impacket-secretsdump` NTLM lines (`domain\user:rid:lm:nt:::`, including `_historyN` lines while skipping banner/Kerberos/DPAPI lines)
  - Merges one or more repeatable `--potfile` files in **Hashcat** (`hash:plaintext`, `user:hash:plaintext`, `$HEX[...]`) and/or **John the Ripper** (`$NT$hash:plaintext`) formats
  - Computes cracked vs uncracked counts and %, legacy LM hash presence, empty NT hashes (`31d6cfe0d16ae931b73c59d7e0c089c0`), shared NT hash groups (even for uncracked accounts), and uncracked admin accounts
- **Encoding & Hashcat `$HEX[...]`**: Reads files as `ISO-8859-1` and automatically decodes Hashcat `$HEX[...]` password strings
- **History accounts**: Accounts matching `_history[0-9]` are excluded from general checks by default (`--include-history` includes them) while still analysed by the `history` reuse check
- **Optional AD user CSV** (`--ad-csv`): Supports Pwdlyser CSV exports (`Username,Last Logon,Days Since Last Set,Account Status,Description,Cracked`) or single-column username lists for `--enabled-only` filtering and domain coverage percentages in Executive Summary / project tracking (no live LDAP connection required)

---

## Analysis Checks

All 14 checks run by default during `analyze`. Use `--checks` (comma-separated) or `--skip` to select specific checks:

| Check name | Description |
|---|---|
| `frequency` | Password occurrence counts + trailing non-alpha suffixes (e.g. `123`, `!`) and Hashcat append rules (`$1$2$3`) |
| `length` | Passwords below `--min-length` (default `9`) and overall length frequency distribution |
| `character` | Individual character frequencies, charset breakdown (`Lower Alpha`, `Upper Alpha`, `Numeric`, `Special`), and most common character per position |
| `common` | De-leeted substring matching against built-in default basewords, custom `--baseword`/`--basewords-file`, `--dict-10k` (`langdict.txt`, 8,888 words), or `--dict-large` (`langdictlarge.txt`, 554,030 words). Built-in dicts enforce `--dict-min-length` (default `4`) and prefer longest match (`--no-dict-longest` for earliest-in-list) |
| `reuse` | Cross-user identical password sharing (`reuse_general`), similarly named accounts (`reuse_shared`), and sharing with `--admin` accounts (`reuse_admin`) |
| `keyboard` | Static + algorithmic QWERTY/AZERTY/DVORAK row & diagonal keyboard-walking patterns (forward & reverse, with de-leeting) |
| `date` | Month, weekday, and season words in English/French/Spanish plus 4-digit years (`1950`–`2039`) |
| `company` | Configured `--company` / `--companies-file` names (with de-leeting) |
| `admin` | Compromised accounts matching `--admin` / `--admins-file` — supports exact names, globs (`*_adm`, `svc_*`), and regex (`re:^adm_`) with `DOMAIN\` stripping |
| `username` | Passwords containing the account's own username (with de-leeting and `DOMAIN\` stripping) |
| `history` | Current passwords matching an account's `_historyN` entries + per-user history map |
| `weak` | Short passwords (`< 10` chars) with `< 3` character classes, single-class passwords of any length, 3+ repeated chars, 3+ sequential chars, or keyboard walks; also computes min/avg/max charset-pool entropy bits |
| `pwned` | HaveIBeenPwned k-anonymity SHA-1 prefix API check on top `--pwned-limit` frequent passwords and any matched admin accounts (`--no-pwned` disables) |
| `hashcat` | Hashcat mask frequency (`?u`, `?l`, `?d`, `?s`) |
| `correlation` | Secretsdump + potfile cracking coverage, LM hash presence, empty NT hashes, uncracked NT hash reuse, and uncracked admin tracking |

---

## CLI Commands

### 1. `analyze` — Run Password Analysis & Generate Reports

Correlate an `impacket-secretsdump` dump with both Hashcat and John potfiles:

```bash
pwdlyser analyze --secretsdump ntds.dit \
  --potfile hashcat.potfile --potfile john.pot \
  --admin "*_adm" --admin "da_*" --admin "re:^svc_" \
  --company Acme \
  --dict-10k \
  --no-pwned \
  -v
```

Or run directly on `user:pass` / `user:hash:pass` files:

```bash
pwdlyser analyze creds.txt \
  --format user-hash-pass \
  --admin Administrator --admins-file admins.txt \
  --company Acme --companies-file companies.txt \
  --min-length 10 \
  --dict-10k \
  --no-pwned
```

Export all report formats in one run:

```bash
pwdlyser analyze creds.txt \
  --admins-file admins.txt \
  --company Acme \
  --json results.json \
  --exec-summary exec.txt \
  --tech-summary tech.md --markdown --mask-passwords \
  --recommend-summary rec.txt \
  --xml-out report.xml --xml-domain corp.local --xml-source Pwdlyser \
  --csv-dir out_csv \
  --wordlist-out custom_wordlist.txt --wordlist-recursive \
  --project-xml pwdlyser-total.xml
```

Key options:
- Input/filtering: `--format {user-pass,user-hash-pass,secretsdump}`, `--secretsdump PATH`, `--potfile PATH` (repeatable), `--include-empty-nt`, `--ad-csv PATH`, `--enabled-only`, `--min-length N`, `--include-history`
- Lists/dictionaries: `--admin` (exact, glob, or `re:...`), `--admins-file`, `--company`, `--companies-file`, `--baseword`, `--basewords-file`, `--dict-10k`, `--dict-large`, `--dict-min-length N` (default `4`), `--no-dict-longest`
- Check control: `--checks`, `--skip`, `--no-pwned`, `--pwned-limit N` (default `10`), `--pwned-timeout SEC` (default `4.0`)
- Outputs:
  - `--json PATH` (`-` for stdout) — full structured results and timings
  - `--exec-summary PATH` — management-ready Executive Summary
  - `--tech-summary PATH` — Technical Summary (`--markdown` for Markdown tables, `--mask-passwords` to obscure passwords)
  - `--recommend-summary PATH` — tailored remediation recommendations
  - `--xml-out PATH` — vulnerability XML (`--xml-domain`, `--xml-source`, `--xml-config JSON_PATH`)
  - `--csv-dir DIR` — exports every analysis table (`frequency.csv`, `hashcat_masks.csv`, `admins.csv`, etc.)
  - `--wordlist-out PATH` — builds a deduplicated wordlist using analysed passwords and top 20 trailing suffixes (`--wordlist-prefix`, `--wordlist-suffix`, `--wordlist-recursive`)
  - `--project-xml PATH` (`--project-date YYYY-MM-DD`) — appends cracked percentage to over-time tracking XML
  - `-v` / `--verbose` — print detailed findings per category to the console
  - `-q` / `--quiet` — suppress console summary table

`--xml-config` accepts a JSON file mapping `XmlReportSettings` fields (`domain`, `source`, `vuln_id_overview`, `vuln_id_length`, `vuln_id_username`, `vuln_id_company`, `vuln_id_dict`, `vuln_id_reuse`, `vuln_id_keyboard`, `vuln_id_date`, `vuln_id_char_freq`, `vuln_id_history`, `vuln_id_weak`, `vuln_id_pwned`, `vuln_id_admins`) to custom IDs.

### 2. `wordlist` — Standalone Wordlist Builder

Generates a deduplicated wordlist from a raw password list or credential dump (`--from-creds`):

```bash
pwdlyser wordlist passwords.txt --recursive --prefix "Corp" --suffix "!" -o custom.txt
pwdlyser wordlist creds.txt --from-creds --format user-hash-pass --no-original -o basewords.txt
```

Enabled by default (disable individually with `--no-original`, `--no-deleet`, `--no-numbers`, `--no-special`, `--no-special-all`, `--no-lowercase`, `--no-camel`):
- Original words, de-leeted variants, trailing-number stripping, trailing/non-word special stripping, all-special stripping, lowercase de-leeted, capitalized de-leeted
- Optional `--freq-suffix` (append top 20 trailing suffixes), `--prefix`, `--suffix`, and `--recursive` cross-combinations

### 3. `search` — Search Credentials & Inspect Hashcat Masks

Search usernames or passwords (exact or de-leeted case-insensitive `--variations`) and output `(username, password, hashcat_mask)`:

```bash
pwdlyser search creds.txt Summer --variations
pwdlyser search creds.txt _adm --mode username --json
```

### 4. `pwned` — Standalone HaveIBeenPwned Check

Checks the top `--limit` most frequent passwords against the HIBP k-anonymity range API (only the first 5 characters of the SHA-1 hash are transmitted):

```bash
pwdlyser pwned creds.txt --limit 25 --json
pwdlyser pwned raw_passwords.txt --raw-passwords
```

### 5. `project` — Over-Time Tracking XML (`pwdlyser-total.xml`)

Manage historical cracked-percentage tracking files compatible with Pwdlyser XML format:

```bash
pwdlyser project init pwdlyser-total.xml
pwdlyser project add pwdlyser-total.xml --percent 42 --date 2026-11-30
pwdlyser project show pwdlyser-total.xml
```

---

## Python Library API

```python
from pwdlyser import (
    AnalysisConfig,
    ReportOptions,
    build_wordlist,
    generate_executive_summary,
    generate_recommendations,
    generate_technical_summary,
    load_credentials_file,
    run_analysis,
    search_credentials,
)

creds = load_credentials_file("creds.txt", input_format="user-pass")
config = AnalysisConfig(
    min_length=9,
    company_names=["Acme"],
    admin_accounts=["Administrator"],
    enabled_checks={"frequency", "length", "character", "common", "reuse", "admin", "weak", "hashcat"},
)
results = run_analysis(creds, config=config)

exec_summary = generate_executive_summary(results)
tech_summary, xml_report = generate_technical_summary(
    results, options=ReportOptions(markdown=True, mask_passwords=True)
)
recommendations = generate_recommendations(results)
wordlist = build_wordlist((c.password for c in creds), trailing_suffixes=results.trailing_suffixes)
hits = search_credentials(creds, "password", mode="password", variations=True)
```

---

## Running Tests

```bash
python -m unittest discover -s tests -t . -v
```
