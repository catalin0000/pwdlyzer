"""Tests for Wordlist Builder and Dynamic Search."""

import unittest

from pwdlyser.models import Credential, WordlistOptions
from pwdlyser.search import search_credentials
from pwdlyser.wordlist import (
    build_wordlist,
    remove_special,
    remove_trailing_numbers,
    remove_trailing_special,
)


class WordlistAndSearchTests(unittest.TestCase):
    def test_wordlist_helpers_and_builder(self) -> None:
        self.assertEqual(remove_trailing_numbers("Pass123"), "Pass")
        self.assertEqual(remove_special("P@ss-w0rd!"), "Pssw0rd")
        self.assertEqual(remove_trailing_special("12Pass-word!"), "Password")

        opts = WordlistOptions(
            original=True,
            deleet=True,
            remove_trailing_numbers=True,
            remove_trailing_special=True,
            remove_all_special=True,
            lowercase=True,
            camel_case=True,
            freq_suffix=True,
            use_prefix=True,
            prefix="Pre_",
            use_suffix=True,
            suffix="_End",
            recursive=True,
        )
        words = build_wordlist(
            ["P@ss123!"],
            options=opts,
            trailing_suffixes=[("2024!", 5)],
        )
        self.assertIn("P@ss123!", words)
        self.assertIn("Passi2ei", words)
        self.assertIn("Pss123", words)
        self.assertIn("P@ss123!2024!", words)
        self.assertIn("Pre_Passi2ei", words)
        self.assertIn("Passi2ei_End", words)
        # Deduplicated
        self.assertEqual(len(words), len(set(words)))

    def test_search_credentials(self) -> None:
        creds = [
            Credential("alice", "P@ssw0rd!"),
            Credential("bob_adm", "Summer2024"),
        ]
        # Exact password mode is case-sensitive
        self.assertEqual(search_credentials(creds, "summer", mode="password", variations=False), [])
        # Variations mode de-leets and matches case-insensitively
        hits = search_credentials(creds, "password", mode="password", variations=True)
        self.assertEqual(hits, [("alice", "P@ssw0rd!", "?u?s?l?l?l?d?l?l?s")])
        # Username mode
        user_hits = search_credentials(creds, "ADM", mode="username")
        self.assertEqual(user_hits, [("bob_adm", "Summer2024", "?u?l?l?l?l?l?d?d?d?d")])


if __name__ == "__main__":
    unittest.main()
