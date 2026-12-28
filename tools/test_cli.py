"""Exercise the built Wasm CLI, including failures and stdout/stderr separation."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
WASM = ROOT / "_build/wasm/release/build/cmd/main/main.wasm"
PACKETS = ROOT / "examples/offline.json"
RULES = ROOT / "examples/offline.rules"


class CliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="moonids-cli-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def invoke(self, expected, *args):
        proc = subprocess.run(["moonrun", WASM, "--", *args], cwd=ROOT, text=True,
                              encoding="utf-8", capture_output=True)
        self.assertEqual(proc.returncode, expected, proc.stderr)
        return proc

    def test_unsupported_rule_is_atomic(self):
        path = self.root / "partial.rules"
        path.write_text('alert tcp any any -> any any (content:"GET"; missing.field; sid:1;)\n'
                        'alert udp any any -> any any (content:"MB"; sid:2;)\n', encoding="utf-8")
        bad = self.invoke(1, "run", path, PACKETS)
        self.assertIn("unsupported", bad.stderr)
        self.assertEqual(bad.stdout, "")
        good = self.invoke(0, "run", path, PACKETS, "--skip-unsupported")
        self.assertIn("missing.field", good.stderr)
        self.assertEqual([json.loads(row)["alert"]["signature_id"]
                          for row in good.stdout.splitlines()], [2, 2])

    def test_duplicate_sid_cannot_be_skipped(self):
        path = self.root / "duplicate.rules"
        path.write_text('alert tcp any any -> any any (content:"GET"; sid:1;)\n' * 2, encoding="utf-8")
        bad = self.invoke(1, "check", path, "--skip-unsupported")
        self.assertIn("duplicate sid", bad.stderr)

    def test_no_partial_alerts_before_a_bad_packet(self):
        data = json.loads(PACKETS.read_text(encoding="utf-8"))
        data[-1]["src_ip"] = "not-an-address"
        path = self.root / "invalid.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        bad = self.invoke(1, "run", RULES, path)
        self.assertEqual(bad.stdout, "")
        self.assertIn("moonids:", bad.stderr)

    def test_truncation_and_repeated_flags(self):
        path = self.root / "truncated.pcap"
        path.write_bytes(b"\xd4\xc3\xb2\xa1")
        bad = self.invoke(2, "run", RULES, path)
        self.assertIn("truncated", bad.stderr)
        self.invoke(2, "run", RULES, PACKETS, "--summary", "--summary")
        self.invoke(2, "explain", RULES, PACKETS, "--sid", "0")
        self.invoke(1, "explain", RULES, PACKETS, "--sid", "777")

    def test_generated_replay_without_reference_engine(self):
        dest = self.root / "fixtures"
        subprocess.run([sys.executable, ROOT / "tools/differential.py", "--generate-only",
                        "--out", dest], cwd=ROOT, check=True, stdout=subprocess.PIPE)
        result = self.invoke(0, "run", dest / "cases.rules", dest / "all.pcap")
        rows = map(json.loads, result.stdout.splitlines())
        actual = [[max(a["src_port"], a["dest_port"]), a["alert"]["signature_id"]] for a in rows]
        expected = json.loads((dest / "expected.json").read_text(encoding="ascii"))
        self.assertGreater(len(expected), 0)
        self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
