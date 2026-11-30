"""Tests for Executive, Technical, Recommendations, XML, CSV, and Project tracking."""

import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from pwdlyser.analyzer import run_analysis
from pwdlyser.models import (
    ADUserRecord,
    AnalysisConfig,
    Credential,
    ReportOptions,
    XmlReportSettings,
)
from pwdlyser.reports import (
    add_project_record,
    create_project_xml,
    export_results_csv_dir,
    generate_executive_summary,
    generate_recommendations,
    generate_technical_summary,
    load_project_xml,
)


class ReportsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.creds = [
            Credential("admin1", "Password123!"),
            Credential("user1", "Password123!"),
            Credential("user2", "Summer2024"),
            Credential("user3", "Acme1234"),
            Credential("user3_history0", "Acme1234"),
            Credential("user4", "qwerty"),
            Credential("user5", "user5!"),
        ]
        self.cfg = AnalysisConfig(
            min_length=9,
            company_names=["Acme"],
            admin_accounts=["admin1"],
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
        self.results = run_analysis(self.creds, self.cfg)

    def test_executive_and_recommendations_summaries(self) -> None:
        ad_users = [
            ADUserRecord(f"u{i}", account_status="Enabled") for i in range(20)
        ]
        exec_text = generate_executive_summary(
            self.results, ad_users=ad_users, enabled_only=True
        )
        self.assertIn("6 username and plaintext password combinations", exec_text)
        self.assertIn("30% of the 20 total enabled domain user accounts", exec_text)
        self.assertIn("Password123!", exec_text)
        self.assertIn("Acme", exec_text)

        rec_text = generate_recommendations(self.results)
        self.assertIn("administrator accounts", rec_text)
        self.assertIn("dictionary words", rec_text)
        self.assertIn("organisation/company name", rec_text)

    def test_technical_markdown_masked_and_xml(self) -> None:
        opts = ReportOptions(markdown=True, mask_passwords=True, xml_output=True)
        xml_cfg = XmlReportSettings(
            domain="corp.local",
            source="PwdlyserTest",
            vuln_id_overview="100",
            vuln_id_admins="200",
        )
        tech_text, xml_text = generate_technical_summary(
            self.results, options=opts, xml_settings=xml_cfg
        )
        self.assertIn("| Username | Password |", tech_text)
        # "Password123!" (12 chars) -> "Pas******23!"
        self.assertIn("Pas******23!", tech_text)

        root = ET.fromstring(xml_text)
        self.assertEqual(root.attrib["source"], "PwdlyserTest")
        item = root.find("item")
        self.assertIsNotNone(item)
        self.assertEqual(item.attrib["hostname"], "corp.local")
        vulns = root.findall(".//vulnerability")
        self.assertTrue(len(vulns) >= 5)

    def test_project_xml_and_csv_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "pwdlyser-total.xml"
            create_project_xml(xml_path)
            initial = load_project_xml(xml_path)
            self.assertEqual(initial, [("1970-01-01", 0)])

            updated = add_project_record(xml_path, 45, record_date="2026-11-30")
            self.assertEqual(updated, [("2026-11-30", 45)])

            csv_dir = Path(tmp) / "csvs"
            written = export_results_csv_dir(self.results, csv_dir)
            self.assertTrue(any(p.name == "frequency.csv" for p in written))
            self.assertTrue((csv_dir / "admins.csv").is_file())


if __name__ == "__main__":
    unittest.main()
