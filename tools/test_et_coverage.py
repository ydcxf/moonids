"""Smoke-test the offline survey against a wholly synthetic archive."""
from io import BytesIO
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import et_coverage as survey


def archive(path, entries):
    with tarfile.open(path, "w:gz") as output:
        for name, data in entries:
            entry = tarfile.TarInfo(name)
            if data is None:
                entry.type = tarfile.SYMTYPE
                entry.linkname = "does-not-exist"
                output.addfile(entry)
            else:
                entry.size = len(data)
                output.addfile(entry, BytesIO(data))


class SurveyTests(unittest.TestCase):
    def test_check_and_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "example.tar.gz"
            archive(path, [
                ("rules/demo.rules", (survey.ROOT / "examples/demo.rules").read_bytes()),
                ("rules/empty.rules", b" # ignored rule\n\n"),
                ("rules/other.rules", b"alert udp any any -> any 7 (sid:1; \\\nexample.unsupported;)\n"
                 b"alert udp any any -> any 8 (content:\"x\"; depth:0; sid:2;)\n"),
                ("rules/LICENSE", b"unrelated"),
            ])
            report = survey.run(path, "wasm")
            self.assertEqual(report["files"], 3)
            self.assertEqual(report["active"], 5)
            self.assertEqual(report["parsed_rules"], 5)
            self.assertEqual(report["compiled_rules"], 3)
            self.assertEqual(report["rules_using_unsupported_features"], 1)
            self.assertEqual(report["rejected_rules"], 1)
            self.assertEqual(report["unsupported_keywords"], {"example.unsupported": 1})
            self.assertEqual(report["compiled_percent"], 60.0)
            self.assertEqual(len(report["sha256"]), 64)

    def test_rejects_unexpected_digest_before_processing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "example.tar.gz"
            path.write_bytes(b"not an archive")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                survey.run(path, "wasm", "0" * 64)

    def test_rejects_unsafe_or_empty_inputs(self):
        fixtures = [[], [("rules/a.rules", None)], [("../../a.rules", b"x")],
                    [("rules/a.rules", b""), ("rules/a.rules", b"")],
                    [("rules/empty.rules", b"# no active entries")]]
        for entries in fixtures:
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "example.tar.gz"
                archive(path, entries)
                with self.assertRaises(ValueError):
                    survey.run(path, "wasm")

    def test_independent_active_count(self):
        self.assertEqual(survey.active_count(b" # comment\nalert \\\r\n tcp \\\nany\n \n drop tcp\n"), 2)
        with self.assertRaisesRegex(ValueError, "continuation"):
            survey.active_count(b"alert \\")


if __name__ == "__main__":
    unittest.main()
