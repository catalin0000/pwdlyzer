"""End-to-end CLI tests for `python -m pwdlyser`."""

import json
import tempfile
import unittest
from io import StringIO
from contextlib import redirect_stdout
from pathlib import Path

from pwdlyser.cli import main


class CliTests(unittest.TestCase):
    def test_analyze_wordlist_search_and_project_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            creds_file = tmp_dir / "creds.txt"
            creds_file.write_text(
                "alice:Password1!\n"
                "alice_adm:Password1!\n"
                "bob:Summer2024\n"
                "charlie:qwerty\n",
                encoding="iso-8859-1",
            )

            json_out = tmp_dir / "out.json"
            exec_out = tmp_dir / "exec.txt"
            tech_out = tmp_dir / "tech.md"
            rec_out = tmp_dir / "rec.txt"
            xml_out = tmp_dir / "report.xml"
            wl_out = tmp_dir / "wordlist.txt"
            proj_xml = tmp_dir / "project.xml"
            csv_dir = tmp_dir / "csvs"

            rc = main(
                [
                    "analyze",
                    str(creds_file),
                    "--admin",
                    "alice_adm",
                    "--company",
                    "Acme",
                    "--no-pwned",
                    "--json",
                    str(json_out),
                    "--exec-summary",
                    str(exec_out),
                    "--tech-summary",
                    str(tech_out),
                    "--markdown",
                    "--mask-passwords",
                    "--recommend-summary",
                    str(rec_out),
                    "--xml-out",
                    str(xml_out),
                    "--xml-domain",
                    "corp.local",
                    "--csv-dir",
                    str(csv_dir),
                    "--wordlist-out",
                    str(wl_out),
                    "--project-xml",
                    str(proj_xml),
                    "--project-date",
                    "2026-11-30",
                    "--quiet",
                ]
            )
            self.assertEqual(rc, 0)

            data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(data["total_analysed"], 4)
            self.assertEqual(data["admin_matches"], [["alice_adm", "Password1!"]])
            self.assertTrue(exec_out.is_file())
            self.assertTrue(tech_out.is_file())
            self.assertTrue(rec_out.is_file())
            self.assertTrue(xml_out.is_file())
            self.assertTrue(wl_out.is_file())
            self.assertTrue((csv_dir / "hashcat_masks.csv").is_file())
            self.assertIn("2026-11-30", proj_xml.read_text(encoding="utf-8"))

            # Standalone search subcommand
            buf = StringIO()
            with redirect_stdout(buf):
                rc_search = main(
                    ["search", str(creds_file), "password", "--variations", "--json"]
                )
            self.assertEqual(rc_search, 0)
            search_data = json.loads(buf.getvalue())
            self.assertEqual(len(search_data), 2)

            # Standalone wordlist subcommand with --freq-suffix
            wl2 = tmp_dir / "wl2.txt"
            rc_wl = main(
                [
                    "wordlist",
                    str(creds_file),
                    "--from-creds",
                    "--freq-suffix",
                    "--recursive",
                    "-o",
                    str(wl2),
                ]
            )
            self.assertEqual(rc_wl, 0)
            wl2_lines = wl2.read_text(encoding="utf-8").splitlines()
            self.assertIn("summer", wl2_lines)
            self.assertIn("qwerty1!", wl2_lines)

            # Verbose console analyze output
            buf_v = StringIO()
            with redirect_stdout(buf_v):
                rc_v = main(
                    [
                        "analyze",
                        str(creds_file),
                        "--admin",
                        "alice_adm",
                        "--no-pwned",
                        "--verbose",
                    ]
                )
            self.assertEqual(rc_v, 0)
            self.assertIn("[Compromised Admins]", buf_v.getvalue())

            # Standalone project show subcommand
            buf2 = StringIO()
            with redirect_stdout(buf2):
                rc_proj = main(["project", "show", str(proj_xml)])
            self.assertEqual(rc_proj, 0)
            self.assertIn("2026-11-30\t100%", buf2.getvalue())


if __name__ == "__main__":
    unittest.main()
