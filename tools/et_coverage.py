"""Measure syntax and compilation coverage of a local ET Open 7 archive.

No rule text is executed, downloaded or printed. The external archive stays
outside the checkout. The report describes one digest and one variable profile.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
PROFILE = "examples/et-vars.json"
COUNTS = ("parsed_rules", "syntax_errors", "compiled_rules",
          "rules_using_unsupported_features", "rejected_rules")
DETAILS = ("unsupported_keywords", "unsupported_protocols",
           "unsupported_actions", "error_counts")


def active_count(data):
    """Independent count for ET's line-oriented files, including continuations."""
    total = 0
    continued = False
    for line in data.splitlines():
        line = line.strip()
        if not continued:
            if not line or line.startswith(b"#"):
                continue
            total += 1
        continued = line.endswith(b"\\")
    if continued:
        raise ValueError("Unterminated line continuation")
    return total


def copy_rules(archive, directory):
    entries, seen = {}, set()
    total_size = 0
    with tarfile.open(fileobj=archive, mode="r|gz") as bundle:
        for member in bundle:
            if not member.name.endswith(".rules"):
                continue
            if not member.isfile() or not re.fullmatch(r"rules/[\w.-]+\.rules", member.name):
                raise ValueError("Unexpected rule archive entry")
            if member.name in seen:
                raise ValueError("Duplicate rule archive entry")
            seen.add(member.name)
            total_size += member.size
            if len(seen) > 256 or not 0 <= member.size <= 64 << 20 or total_size > 256 << 20:
                raise ValueError("Rule archive exceeds the survey limits")
            # Never use the archive's own paths as output filenames.
            dest = directory / f"{len(seen):03d}.rules"
            with bundle.extractfile(member) as source:
                data = source.read()
            entries[dest] = active_count(data)
            dest.write_bytes(data)
    if not sum(entries.values()):
        raise ValueError("No active rules")
    return entries


def run(path, target, expected_digest=None):
    with tempfile.TemporaryDirectory(prefix="moonids-et-") as tmp:
        with path.open("rb") as archive:
            digest = hashlib.sha256()
            for chunk in iter(lambda: archive.read(1 << 20), b""):
                digest.update(chunk)
            actual = digest.hexdigest()
            if expected_digest and actual != expected_digest.lower():
                raise ValueError(f"Archive SHA-256 differs: {actual}")
            archive.seek(0)
            entries = copy_rules(archive, Path(tmp).resolve())
        command = ["moon", "run", "cmd/main", "--target", target, "--release", "--",
                   "check", "--coverage", "--vars", PROFILE, *map(str, entries)]
        result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE,
                                text=True, encoding="utf-8", check=True)
        totals = Counter()
        details = {key: Counter() for key in DETAILS}
        files = len(entries)
        active = sum(entries.values())
        for line in result.stdout.splitlines():
            row = json.loads(line)
            count = entries.pop(Path(row["file"]), None)
            categorized = sum(row[k] for k in COUNTS[2:])
            if row["syntax_errors"] or row["parsed_rules"] != count or count != categorized:
                raise ValueError(f"Count mismatch for {row['file']}")
            totals.update({k: row[k] for k in COUNTS})
            for key, counter in details.items():
                counter.update(row[key])
        if entries:
            raise ValueError("Incomplete survey output")
        return {"sha256": actual, "profile": PROFILE, "files": files, "active": active,
                **totals, "compiled_percent": round(100 * totals["compiled_rules"] / active, 2),
                **{k: dict(v.most_common()) for k, v in details.items()}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Local emerging.rules.tar.gz")
    parser.add_argument("--sha256", help="Reject a different snapshot before reading rules")
    parser.add_argument("--target", choices=["native", "wasm"], default="wasm")
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.archive, args.target, args.sha256), indent=2))
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Coverage check failed: {exc}\n")
