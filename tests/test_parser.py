"""Tests for input credential parsing and AD CSV helpers."""

import tempfile
import unittest
from pathlib import Path

from pwdlyser.models import ADUserRecord, Credential
from pwdlyser.parser import (
    decode_hex_password,
    load_ad_users_csv,
    load_credentials_file,
    mark_cracked_ad_users,
    parse_credentials_lines,
    save_ad_users_csv,
)


class ParserTests(unittest.TestCase):
    def test_decode_hex_password(self) -> None:
        # "P@ss:1" -> 504073733a31
        self.assertEqual(decode_hex_password("$HEX[504073733a31]"), "P@ss:1")
        # ISO-8859-1 byte 0xa3 ('£')
        self.assertEqual(decode_hex_password("$HEX[a3313233]"), "£123")
        self.assertEqual(decode_hex_password("PlainPass"), "PlainPass")
        self.assertEqual(decode_hex_password("$HEX[nothex]"), "$HEX[nothex]")

    def test_parse_user_pass_and_colons_in_password(self) -> None:
        lines = [
            "alice:Pass:With:Colons",
            "DOMAIN\\bob:$HEX[506173733a31]",
            ":ignored_empty_user",
            "",
        ]
        creds = parse_credentials_lines(lines, input_format="user-pass")
        self.assertEqual(
            creds,
            [
                Credential("alice", "Pass:With:Colons"),
                Credential("DOMAIN\\bob", "Pass:1"),
            ],
        )

    def test_parse_user_hash_pass(self) -> None:
        lines = [
            "alice:aad3b435b51404eeaad3b435b51404ee:Summer2024!",
            "bob:31d6cfe0d16ae931b73c59d7e0c089c0:Pass:123",
        ]
        creds = parse_credentials_lines(lines, input_format="user-hash-pass")
        self.assertEqual(
            creds,
            [
                Credential("alice", "Summer2024!"),
                Credential("bob", "Pass:123"),
            ],
        )

    def test_enabled_only_filtering_and_ad_csv_roundtrip(self) -> None:
        ad_users = [
            ADUserRecord("alice", 10, 5, "Enabled", "Eng", False),
            ADUserRecord("bob", 20, 40, "Disabled", "Temp", False),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "ad.csv"
            save_ad_users_csv(csv_path, ad_users)
            loaded = load_ad_users_csv(csv_path)
            self.assertEqual(len(loaded), 2)
            self.assertEqual(loaded[0].account_status, "Enabled")

            creds = parse_credentials_lines(
                ["CORP\\alice:Pw1!", "bob:Pw2!"],
                ad_users=loaded,
                enabled_only=True,
            )
            self.assertEqual(creds, [Credential("CORP\\alice", "Pw1!")])
            mark_cracked_ad_users(loaded, creds)
            self.assertTrue(loaded[0].cracked)
            self.assertFalse(loaded[1].cracked)

    def test_load_credentials_file_iso_8859_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "creds.txt"
            p.write_bytes("u1:£123\n".encode("iso-8859-1"))
            creds = load_credentials_file(p)
            self.assertEqual(creds, [Credential("u1", "£123")])


if __name__ == "__main__":
    unittest.main()
