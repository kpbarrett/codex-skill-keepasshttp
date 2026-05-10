from __future__ import annotations

import json
import unittest
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from read_secret import KeepassHTTPError, format_output  # noqa: E402


class FormatOutputTests(unittest.TestCase):
    def test_default_safe_count_output(self) -> None:
        entries = [{"title": "Example", "login": "user", "password": "secret", "uuid": "1"}]

        self.assertEqual(format_output(entries, "count", first=False), "1")

    def test_json_output_is_explicit_and_includes_entries(self) -> None:
        entries = [{"title": "Example", "login": "user", "password": "secret", "uuid": "1"}]

        output = json.loads(format_output(entries, "json", first=False))

        self.assertEqual(output["count"], 1)
        self.assertEqual(output["entries"], entries)

    def test_multiple_single_field_matches_require_first(self) -> None:
        entries = [
            {"title": "One", "login": "one", "password": "secret1", "uuid": "1"},
            {"title": "Two", "login": "two", "password": "secret2", "uuid": "2"},
        ]

        with self.assertRaises(KeepassHTTPError):
            format_output(entries, "login", first=False)

        self.assertEqual(format_output(entries, "login", first=True), "one")


if __name__ == "__main__":
    unittest.main()
