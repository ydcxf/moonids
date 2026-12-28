"""Build MoonIDS character sets from the unmodified Unicode 16 UCD.

Pass a local copy of https://www.unicode.org/Public/zipped/16.0.0/UCD.zip.
The library uses the generated tables without a network connection, Python,
a host regexp engine or an OS locale. See licenses/Unicode.txt.
"""
import argparse
from base64 import b64encode
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

DIGEST = "c86dd81f2b14a43b0cc064aa5f89aa7241386801e35c59c7984e579832634eb2"
END = 0x110000


def key(text):
    return "".join(c for c in text.lower() if c not in " -_\t")


def fields(z, path):
    for line in z.read(path + ".txt").decode().splitlines():
        row = line.partition("#")[0].strip()
        if row:
            yield [cell.strip() for cell in row.split(";")]


def bounds(text):
    span = text.split("..")
    return int(span[0], 16), int(span[-1], 16) + 1


def merge(spans):
    result = []
    for lo, hi in sorted(spans):
        if result and lo <= result[-1][1]:
            result[-1] = result[-1][0], max(result[-1][1], hi)
        else:
            result.append((lo, hi))
    return result


def complement(spans):
    prev = 0
    for lo, hi in merge(spans):
        if prev < lo:
            yield prev, lo
        prev = hi
    if prev < END:
        yield prev, END


def aliases(z):
    props, scripts, bidi = {}, {}, {}
    for names in fields(z, "PropertyAliases"):
        props[names[1]] = {key(n) for n in names}
    for family, short, name, *other in fields(z, "PropertyValueAliases"):
        if family == "sc":
            scripts[short] = {key(n) for n in [short, name, *other]}
        if family == "bc":
            bidi[name] = short
    return props, scripts, bidi


def collect(z):
    props, scripts, bidi = aliases(z)
    data = defaultdict(list)
    for span, gc in fields(z, "extracted/DerivedGeneralCategory"):
        bounds_ = bounds(span)
        for name in (gc, gc[0]):
            data[key(name)].append(bounds_)
        if gc in ("Lu", "Ll", "Lt"):
            data["lc"].append(bounds_)
        if gc[0] in "LN":
            data["xan"].append(bounds_)
        if gc[0] in "LN" or gc in ("Mn", "Pc"):
            data["xwd"].append(bounds_)
    data["l&"] = data["lc"]
    data["xsp"] = data["xps"] = data["z"] + [(9, 14), (133, 134)]
    data["xuc"] = [(36, 37), (64, 65), (96, 97), (160, 0xD800), (0xE000, END)]
    data["ascii"] = [(0, 128)]
    data["any"] = [(0, END)]
    for filename in ("PropList", "DerivedCoreProperties", "emoji/emoji-data",
                     "extracted/DerivedBinaryProperties"):
        for span, name, *other in fields(z, filename):
            if name == "InCB":
                data["incb:" + key(other[0])].append(bounds(span))
            elif name not in {"Grapheme_Link", "Hyphen"} and not name.startswith("Other_"):
                for alias in props.get(name, {key(name)}):
                    data[alias].append(bounds(span))
    for span, name in fields(z, "auxiliary/GraphemeBreakProperty"):
        data["gcb:" + key(name)].append(bounds(span))

    # Unassigned positions inherit the regional defaults for bidi class.
    bidi_values = bytearray(END)
    ids = {name: i for i, name in enumerate(sorted(bidi.values()))}

    def assign(span, bc):
        lo, hi = bounds(span)
        bidi_values[lo:hi] = bytes([ids[bc]]) * (hi - lo)

    for line in z.read("extracted/DerivedBidiClass.txt").decode().splitlines():
        if line.startswith("# @missing: "):
            span, longname = line.split(": ", 1)[1].split("; ")
            assign(span, bidi[longname])
    for span, bc in fields(z, "extracted/DerivedBidiClass"):
        assign(span, bc)
    keys = sorted(ids)
    lo = 0
    for n in range(1, END + 1):
        if n == END or bidi_values[lo] != bidi_values[n]:
            data["bc:" + keys[bidi_values[lo]].lower()].append((lo, n))
            lo = n

    # Bare script names use Script_Extensions. Script=... is exact.
    primary = defaultdict(list)
    lookup = {alias: s for s, names in scripts.items() for alias in names}
    for span, script in fields(z, "Scripts"):
        primary[lookup[key(script)]].append(bounds(span))
    primary["Zzzz"] = list(complement(s for v in primary.values() for s in v))
    extra = defaultdict(list)
    for span, names in fields(z, "ScriptExtensions"):
        for short in names.split():
            extra[short].append(bounds(span))
    for short, spans in primary.items():
        for alias in scripts[short]:
            data["sc:" + alias] = spans
            data["scx:" + alias] = data[alias] = spans + extra[short]
    folds = defaultdict(set)
    for code, status, mapped, *_ in fields(z, "CaseFolding"):
        if status in ("C", "S"):
            target = int(mapped, 16)
            folds[target].update((int(code, 16), target))
    return data, folds


def pack(data, folds):
    # Unsigned LEB128. Identical aliases share an ordered interval set.
    out = bytearray()

    def put(n):
        assert n >= 0
        while n > 127:
            out.append(128 | (n & 127))
            n >>= 7
        out.append(n)

    unique = defaultdict(list)
    for name, spans in sorted(data.items()):
        unique[tuple(merge(spans))].append(name)
    put(len(unique))
    for ranges, names in unique.items():
        put(len(names))
        for name in names:
            put(len(name))
            out.extend(name.encode("ascii"))
        put(len(ranges))
        stop = 0
        for lo, hi in ranges:
            put(lo - stop)
            put(hi - lo)
            stop = hi
    put(len(folds))
    for _, chars in sorted(folds.items()):
        put(len(chars))
        for cp in sorted(chars):
            put(cp)
    return b64encode(out).decode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if sha256(args.archive.read_bytes()).hexdigest() != DIGEST:
        raise SystemExit("Expected the official Unicode 16.0.0 UCD.zip")
    with ZipFile(args.archive) as db:
        text = pack(*collect(db))
    body = ("///|\n// Generated by tools/unicode_tables.py from UCD 16.0.0.\n"
            "// Unicode, Inc. See licenses/Unicode.txt for copyright and permissions.\n"
            "let packed_unicode : String =\n")
    body += "".join("  #|" + text[i:i+112] + "\n" for i in range(0, len(text), 112))
    dest = Path(__file__).resolve().parents[1] / "rx" / "ucd_generated.mbt"
    if args.check:
        if dest.read_text(encoding="ascii") != body:
            raise SystemExit("Unicode tables differ")
    else:
        dest.write_text(body, encoding="ascii", newline="\n")


if __name__ == "__main__":
    main()
