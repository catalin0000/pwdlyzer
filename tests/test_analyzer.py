"""Tests for all Pwdlyser analysis modules and HIBP integration."""

import unittest

from pwdlyser.analyzer import run_analysis
from pwdlyser.dictionaries import DictionaryMatcher, load_dictionary
from pwdlyser.hibp import HibpClient, HibpError
from pwdlyser.models import AnalysisConfig, Credential
from pwdlyser.utils import hashcat_mask, sha1_hash


class AnalyzerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sample_creds = [
            Credential("CORP\\alice", "P@ssw0rd1!"),
            Credential("alice_adm", "P@ssw0rd1!"),
            Credential("bob", "Summer2024!"),
            Credential("charlie", "qwerty123"),
            Credential("dave", "AcmeCorp2024"),
            Credential("eve", "eve123"),
            Credential("frank", "Ab1!"),
            Credential("grace", "StrongPass!99"),
            Credential("grace_history0", "StrongPass!99"),
            Credential("grace_history1", "OldPass!88"),
            Credential("heidi", "A" * 45 + "1!"),
        ]

    def test_core_analyses_without_history(self) -> None:
        cfg = AnalysisConfig(
            min_length=9,
            include_history=False,
            company_names=["Acme"],
            admin_accounts=["alice_adm"],
            enabled_checks={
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
                "hashcat",
            },
        )
        res = run_analysis(self.sample_creds, config=cfg)

        # History rows excluded from general count (11 total - 2 history = 9)
        self.assertEqual(res.total_raw, 11)
        self.assertEqual(res.total_analysed, 9)

        # Frequency
        self.assertEqual(res.frequency[0], ("P@ssw0rd1!", 2))

        # Suffixes: "1!" (4x: P@ssw0rd1! x2, Ab1!, A*45+1!), "2024!", "123" (2x), "2024", "99"
        suffix_dict = dict(res.trailing_suffixes)
        self.assertEqual(suffix_dict["1!"], 4)
        self.assertEqual(suffix_dict["123"], 2)
        rule_dict = dict(res.trailing_suffix_rules)
        self.assertEqual(rule_dict["$1$!"], 4)

        # Length (< 9): eve123 (6), Ab1! (4)
        self.assertEqual(
            res.length_non_compliant,
            [("frank", "Ab1!", 4), ("eve", "eve123", 6)],
        )

        # Char positions go beyond 42 chars cleanly
        self.assertEqual(res.char_positions[-1][0], 47)
        self.assertEqual(res.char_positions[-1][1], "!")

        # Common basewords
        common_users = {u: base for u, _, base in res.common_words}
        self.assertEqual(common_users["CORP\\alice"], "password")
        self.assertEqual(common_users["alice_adm"], "password")

        # Reuse: alice & alice_adm share P@ssw0rd1!, and alice_adm is admin
        self.assertTrue(any(u1 == "CORP\\alice" and u2 == "alice_adm" for u1, _, u2 in res.reuse_shared))
        self.assertTrue(any(u1 == "CORP\\alice" and adm == "alice_adm" for u1, _, adm in res.reuse_admin))

        # Keyboard
        self.assertEqual(res.keyboard_patterns, [("charlie", "qwerty123", "qwerty")])

        # Date (month/season + 4-digit year detection)
        self.assertEqual(
            res.date_passwords,
            [
                ("bob", "Summer2024!", "summer"),
                ("dave", "AcmeCorp2024", "2024"),
            ],
        )

        # Company
        self.assertEqual(res.company_matches, [("dave", "AcmeCorp2024", "Acme")])

        # Admin
        self.assertEqual(res.admin_matches, [("alice_adm", "P@ssw0rd1!")])

        # Username in password
        self.assertEqual(res.username_matches, [("eve", "eve123")])

        # History reuse
        self.assertEqual(res.history_reuse, [("grace", "StrongPass!99", 1)])
        self.assertIn("grace", res.history_details)

        # Weak passwords: ensure StrongPass!99 (>=10) and Ab1! (4 classes, no seq/repeat) not flagged
        weak_users = [u for u, _ in res.weak_passwords]
        self.assertIn("charlie", weak_users)
        self.assertIn("eve", weak_users)
        self.assertNotIn("frank", weak_users)
        self.assertNotIn("grace", weak_users)
        self.assertNotIn("bob", weak_users)

        # Hashcat masks
        self.assertEqual(hashcat_mask("Ab-1!"), "?u?l?s?d?s")
        self.assertTrue(len(res.hashcat_masks) > 0)

    def test_weak_password_resets_per_row(self) -> None:
        creds = [
            Credential("u1", "aaa"),        # weak (repeat + <3 classes)
            Credential("u2", "Zx9!Kq7@m"),  # 9 chars, 4 classes, no repeat, no seq -> NOT weak
        ]
        res = run_analysis(creds, AnalysisConfig(enabled_checks={"weak"}))
        self.assertEqual(res.weak_passwords, [("u1", "aaa")])

    def test_history_underscore_username_and_domain_admin_reuse(self) -> None:
        creds = [
            Credential("john_doe", "Shared!2024"),
            Credential("john_doe_history0", "Shared!2024"),
            Credential("CORP\\svc_admin", "Shared!2024"),
        ]
        cfg = AnalysisConfig(
            admin_accounts=["CORP\\svc_admin"],
            enabled_checks={"history", "reuse"},
        )
        res = run_analysis(creds, cfg)
        self.assertEqual(res.history_reuse, [("john_doe", "Shared!2024", 1)])
        self.assertTrue(
            any(u1 == "john_doe" and adm == "CORP\\svc_admin" for u1, _, adm in res.reuse_admin)
        )

    def test_langdict_10k_and_large_matcher_equivalence(self) -> None:
        creds = [
            Credential("u1", "MySuperPassword99"),
            Credential("u2", "XyZ987!Qqz"),
        ]
        res_10k = run_analysis(
            creds,
            AnalysisConfig(use_langdict=True, enabled_checks={"common"}),
        )
        self.assertTrue(len(res_10k.common_words) >= 1)

        large_words = load_dictionary(large=True)
        matcher = DictionaryMatcher(large_words)
        pw_low = "mysuperpassword99"
        expected = next((w for w in large_words if w.lower() in pw_low), None)
        self.assertEqual(matcher.find_first(pw_low), expected)

    def test_pwned_analysis_with_mock_hibp(self) -> None:
        target = "P@ssw0rd1!"
        digest = sha1_hash(target).upper()
        prefix, suffix = digest[:5], digest[5:]
        calls: list[str] = []

        def fake_fetch(url: str, timeout: float) -> str:
            calls.append(url)
            if url.endswith("/ABCDE"):
                return "00000:1\r\n"
            if url.endswith(f"/{prefix}"):
                return f"{suffix}:42\r\nFFFFFF:1\r\n"
            return ""

        client = HibpClient(fetcher=fake_fetch)
        creds = [
            Credential("alice", target),
            Credential("alice", target),
            Credential("admin1", target),
            Credential("bob", "UniqueNotPwned99!"),
        ]
        cfg = AnalysisConfig(
            admin_accounts=["admin1"],
            max_pwned_check=5,
            enabled_checks={"admin", "pwned"},
        )
        res = run_analysis(creds, config=cfg, hibp_client=client)
        self.assertIsNone(res.pwned_error)
        self.assertEqual(res.pwned_passwords, [(target, 42)])
        self.assertEqual(res.pwned_admins, [("admin1", target, 42)])
        # Prefix cached across pwned and pwned_admins
        self.assertEqual(sum(1 for c in calls if c.endswith(f"/{prefix}")), 1)

    def test_pwned_error_handled_gracefully(self) -> None:
        def failing_fetch(url: str, timeout: float) -> str:
            raise HibpError("network down")

        client = HibpClient(fetcher=failing_fetch)
        res = run_analysis(
            [Credential("u1", "pass123")],
            config=AnalysisConfig(enabled_checks={"pwned"}),
            hibp_client=client,
        )
        self.assertEqual(res.pwned_passwords, [])
        self.assertIn("network down", res.pwned_error or "")


if __name__ == "__main__":
    unittest.main()
