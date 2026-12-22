"""Регрессии по первому поиску и отказам из пояснительной записки."""
import contextlib
import io
import unittest

from defense import EXAMPLE, check, describe, load_run, present


class DefenseTests(unittest.TestCase):
    def setUp(self):
        self.data = load_run(EXAMPLE / "source", "star-03")

    def test_paper_example(self):
        text = describe(self.data)
        for part in ("cc8ffa509555", "n01, n05, n11", "n16, n12, n19",
                     "n02, n14, n11", "от n11, n14", "n01 -> n04 -> n18 -> n19",
                     "n01 -> n04 -> n10 -> n19", "69.007 мс", "32 уникальных"):
            self.assertIn(part, text)

    def test_contact_already_known(self):
        t = next(x for x in self.data["lookups"] if x["lookup_id"] == self.data["controls"][0])
        b = self.data["tables"][t["initiator"]]["buckets"][0]
        b["contacts"][0]["id"] = t["target"]
        with self.assertRaises(ValueError):
            describe(self.data)

    def test_conflicting_referrer(self):
        t = next(x for x in self.data["lookups"] if x["lookup_id"] == self.data["controls"][-1])
        t["discovered"][t["target"]] = None
        with self.assertRaises(ValueError):
            describe(self.data)

    def test_all_runs_checked(self):
        result = check(EXAMPLE).verification
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            present(EXAMPLE / "source", result)
        self.assertIn("Запусков 10, поисков 300", out.getvalue())
        self.assertNotIn("star-01.", out.getvalue())
