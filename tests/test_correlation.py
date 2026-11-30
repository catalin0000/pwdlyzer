"""Tests for secretsdump + Hashcat/John potfile correlation and signal-quality upgrades."""

import tempfile
import unittest
from pathlib import Path

from pwdlyser.analyzer import run_analysis
from pwdlyser.cli import main
from pwdlyser.models import AnalysisConfig, Credential
from pwdlyser.parser import (
    EMPTY_LM_HASH,
    EMPTY_NT_HASH,
    correlate_secretsdump,
    load_potfiles,
    load_secretsdump_file,
    parse_potfile_lines,
    parse_secretsdump_lines,
)
from pwdlyser.reports import (
    export_results_csv_dir,
    generate_executive_summary,
    generate_technical_summary,
)


class CorrelationAndAccuracyTests(unittest.TestCase):
    def test_secretsdump_and_mixed_hashcat_john_potfiles(self) -> None:
        dump_lines = [
            "Impacket v0.11.0 - Copyright 2023 Fortra",
            "[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)",
            "[*] Using the DRSUAPI method to get NTDS.DIT secrets",
            f"CORP\\alice:1001:{EMPTY_LM_HASH}:a4f49c406510bdcab6824ee7c30fd852:::",
            f"CORP\\bob:1002:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::",
            "CORP\\legacy:1003:01fc5a6be7bc6929aad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::",
            f"CORP\\blank:1004:{EMPTY_LM_HASH}:{EMPTY_NT_HASH}:::",
            f"CORP\\svc_adm:1005:{EMPTY_LM_HASH}:deadbeefdeadbeefdeadbeefdeadbeef:::",
            f"CORP\\da_shared:1006:{EMPTY_LM_HASH}:cafebabecafebabecafebabecafebabe:::",
            f"CORP\\uncracked2:1007:{EMPTY_LM_HASH}:cafebabecafebabecafebabecafebabe:::",
            f"CORP\\alice_history0:1001:{EMPTY_LM_HASH}:a4f49c406510bdcab6824ee7c30fd852:::",
            "CORP\\alice:aes256-cts-hmac-sha1-96:0123456789abcdef",
            "[*] Kerberos keys grabbed",
        ]
        entries = parse_secretsdump_lines(dump_lines)
        self.assertEqual(len(entries), 8)

        hashcat_pot = [
            "a4f49c406510bdcab6824ee7c30fd852:Password1!",
            "01fc5a6be7bc6929aad3b435b51404ee:$HEX[4c4d50415353]",
        ]
        john_pot = [
            "$LM$01fc5a6be7bc6929aad3b435b51404ee:LMPASS",
            "$NT$8846f7eaee8fb117ad06bdd830b7586c:P@ss:123",
        ]
        pot_map = {}
        pot_map.update(parse_potfile_lines(hashcat_pot))
        pot_map.update(parse_potfile_lines(john_pot))

        creds, corr = correlate_secretsdump(
            entries,
            pot_map,
            admin_accounts=["*_adm", "da_*"],
            include_empty_nt=True,
        )
        # 7 non-history accounts: alice, bob, legacy, blank (empty NT), plus alice_history0
        self.assertEqual(corr.total_accounts, 7)
        self.assertEqual(corr.cracked_accounts, 4)
        self.assertEqual(corr.uncracked_accounts, 3)
        self.assertEqual(corr.cracked_percentage, 57.14)
        self.assertEqual(corr.history_total, 1)
        self.assertEqual(corr.history_cracked, 1)
        self.assertEqual(corr.lm_present_accounts, ["CORP\\legacy"])
        self.assertEqual(corr.empty_nt_accounts, ["CORP\\blank"])
        self.assertEqual(corr.uncracked_admins, ["CORP\\svc_adm", "CORP\\da_shared"])

        # Shared NT hash groups include both cracked (bob & legacy) and uncracked (da_shared & uncracked2)
        self.assertEqual(len(corr.nt_hash_reuse), 2)
        uncracked_group = next(g for g in corr.nt_hash_reuse if g[3] is None)
        self.assertEqual(uncracked_group[1], 2)
        self.assertEqual(uncracked_group[2], ["CORP\\da_shared", "CORP\\uncracked2"])

        res = run_analysis(
            creds,
            AnalysisConfig(admin_accounts=["*_adm", "da_*"], enabled_checks={"frequency", "reuse", "history", "admin", "correlation"}),
            correlation=corr,
        )
        # Cross-user general reuse picks up bob & legacy sharing P@ss:123 even though usernames differ
        self.assertEqual(len(res.reuse_general), 1)
        self.assertEqual(res.reuse_general[0][0], "P@ss:123")
        self.assertEqual(res.reuse_general[0][1], 2)

        exec_txt = generate_executive_summary(res)
        self.assertIn("57% (4 of 7)", exec_txt)
        self.assertIn("legacy LM hashes", exec_txt)
        self.assertIn("uncracked NT hash groups", exec_txt)

        tech_txt, _ = generate_technical_summary(res)
        self.assertIn("NT hashes shared across multiple accounts", tech_txt)
        self.assertIn("<UNCRACKED>", tech_txt)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            dump_file = tmp_dir / "ntds.txt"
            hc_file = tmp_dir / "hashcat.pot"
            jtr_file = tmp_dir / "john.pot"
            dump_file.write_text("\n".join(dump_lines), encoding="utf-8")
            hc_file.write_text("\n".join(hashcat_pot), encoding="utf-8")
            jtr_file.write_text("\n".join(john_pot), encoding="utf-8")

            loaded_dump = load_secretsdump_file(dump_file)
            loaded_pots = load_potfiles([hc_file, jtr_file])
            self.assertEqual(len(loaded_dump), 8)
            self.assertIn("8846f7eaee8fb117ad06bdd830b7586c", loaded_pots)

            csv_dir = tmp_dir / "csv"
            export_results_csv_dir(res, csv_dir)
            self.assertTrue((csv_dir / "nt_hash_reuse.csv").is_file())
            self.assertTrue((csv_dir / "correlation_summary.csv").is_file())
            self.assertTrue((csv_dir / "reuse_general.csv").is_file())

            proj_xml = tmp_dir / "proj.xml"
            rc = main(
                [
                    "analyze",
                    "--secretsdump",
                    str(dump_file),
                    "--potfile",
                    str(hc_file),
                    "--potfile",
                    str(jtr_file),
                    "--admin",
                    "*_adm",
                    "--include-empty-nt",
                    "--no-pwned",
                    "--project-xml",
                    str(proj_xml),
                    "--quiet",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertIn('total="57"', proj_xml.read_text(encoding="utf-8"))

    def test_accuracy_upgrades_dict_keyboard_dates_admins_weak_entropy(self) -> None:
        creds = [
            # Algorithmic keyboard walk (diagonal 4rfv, not in old static 41-list)
            Credential("u_walk", "4rfv5tgb!"),
            # Algorithmic reverse row walk (poiuyt) + long single-class weak password
            Credential("u_single", "aaaaaaaaaaaa"),
            # 4-digit year detection without month word
            Credential("u_year", "MyToken2025!"),
            # Wildcard & regex admin matching
            Credential("CORP\\svc_sql", "S3cur3!Pass99"),
            Credential("CORP\\bob_da", "S3cur3!Pass99"),
            # Built-in 10k dict should prefer longest match ("password") and ignore <4-char words
            Credential("u_dict", "MyPassword99"),
        ]
        cfg = AnalysisConfig(
            use_langdict=True,
            dict_min_length=4,
            dict_longest_match=True,
            admin_accounts=["*_da", "re:^svc_"],
            enabled_checks={
                "common",
                "keyboard",
                "date",
                "admin",
                "weak",
            },
        )
        res = run_analysis(creds, cfg)

        self.assertTrue(any(u == "u_walk" for u, _, _ in res.keyboard_patterns))
        self.assertEqual(res.date_passwords, [("u_year", "MyToken2025!", "2025")])
        self.assertEqual(
            sorted(u for u, _ in res.admin_matches),
            ["CORP\\bob_da", "CORP\\svc_sql"],
        )
        weak_users = [u for u, _ in res.weak_passwords]
        self.assertIn("u_walk", weak_users)
        self.assertIn("u_single", weak_users)
        self.assertNotIn("CORP\\svc_sql", weak_users)

        dict_map = {u: w for u, _, w in res.common_words}
        self.assertEqual(dict_map["u_dict"], "password")
        self.assertGreater(res.entropy_stats["avg_bits"], 0.0)


if __name__ == "__main__":
    unittest.main()
