"""Compare all captured byte offsets and successful marks against libpcre2-8.

Only Python loads the reference library. Generate MoonBit tests in a throwaway
copy of the rx package, without modifying the checkout or the released module.
"""

import argparse
import ctypes as c
import ctypes.util
import json
from pathlib import Path
import os
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--target", choices=["wasm", "native", "wasm-gc", "js"], default="wasm")
parser.add_argument(
    "--library", default=os.environ.get("PCRE_LIB") or ctypes.util.find_library("pcre2-8")
)
args = parser.parse_args()
if not args.library:
    parser.error("provide libpcre2-8 with --library")
lib = c.CDLL(args.library)
ptr, word, sp, addr = c.c_void_p, c.c_uint32, c.c_size_t, c.c_char_p


def fn(name, res, *args):
    f = getattr(lib, "pcre2_" + name + "_8")
    f.restype = res
    f.argtypes = args
    return f


compile = fn("compile", ptr, addr, sp, word, ptr, ptr, ptr)
drop = fn("code_free", None, ptr)
create = fn("match_data_create_from_pattern", ptr, ptr, ptr)
release = fn("match_data_free", None, ptr)
run = fn("match", c.c_int, ptr, addr, sp, sp, word, ptr, ptr)
vec = fn("get_ovector_pointer", c.POINTER(sp), ptr)
vec_count = fn("get_ovector_count", word, ptr)
get_mark = fn("get_mark", addr, ptr)
message = fn("get_error_message", c.c_int, c.c_int, addr, sp)


def search(p, s=b"", start=0, flags=0, context=None):
    if isinstance(p, str):
        p = p.encode()
    if isinstance(s, str):
        s = s.encode()
    err = c.c_int()
    pos = sp()
    obj = compile(p, len(p), flags, c.byref(err), c.byref(pos), None)
    if not obj:
        buffer = c.create_string_buffer(260)
        message(err.value, buffer, 260)
        return ("bad", pos.value, buffer.value.decode())
    result = create(obj, None)
    try:
        n = run(obj, s, len(s), start, 0, result, context)
        if n == -1:
            return None
        if n < 0:
            return ("error", n)
        offsets = vec(result)
        groups = [
            None if i >= n or offsets[2 * i] == sp(-1).value
            else tuple(offsets[2 * i : 2 * i + 2])
            for i in range(vec_count(result))
        ]
        label = get_mark(result)
        return groups, label.decode() if label is not None else None
    finally:
        release(result)
        drop(obj)


# Test-only view of the public PCRE2-8 callout block, through version 1.
# The runtime never loads this library. Only read fields needed by the probe.
class CalloutBlock(c.Structure):
    _fields_ = [
        ("version", word),
        ("number", word),
        ("capture_top", word),
        ("capture_last", word),
        ("offset_vector", ptr),
        ("mark", ptr),
        ("subject", ptr),
        ("subject_length", sp),
        ("start_match", sp),
        ("current_position", sp),
        ("pattern_position", sp),
        ("next_item_length", sp),
        ("callout_string_offset", sp),
        ("callout_string_length", sp),
        ("callout_string", ptr),
    ]


CALLBACK = c.CFUNCTYPE(c.c_int, c.POINTER(CalloutBlock), ptr)
make_context = fn("match_context_create", ptr, ptr)
set_callout = fn("set_callout", c.c_int, ptr, CALLBACK, ptr)
drop_context = fn("match_context_free", None, ptr)


def observe_callouts(pattern, subject, code):
    events = []

    @CALLBACK
    def visit(block, _):
        b = block.contents
        text = c.string_at(b.callout_string, b.callout_string_length) if b.callout_string else None
        events.append((b.number, text, b.start_match, b.current_position, b.pattern_position))
        return code

    ctx = make_context(None)
    if not ctx:
        raise MemoryError("cannot allocate match context")
    try:
        if set_callout(ctx, visit, None):
            raise ValueError("cannot install reference callback")
        result = search(pattern, subject, context=ctx)
        if code < 0:
            if result != ("error", code):
                raise ValueError((pattern, code, result))
            result = None
        if result is not None and not isinstance(result[0], list):
            raise ValueError((pattern, result))
        return result[0][0] if result is not None else None, events
    finally:
        drop_context(ctx)


def callout_cases():
    # Use anchored inputs so start-of-match optimizations cannot skip attempts.
    return [
        (r"^Bo(?C7)ok$", "Book", 0),
        (r"^Bo(?C'check')ok$", "Book", 0),
        (r"^Bo(?C'it''s')ok$", "Book", 0),
        (r"^(?C)Book$", "Book", 0),
        (r"^(?C0)Book$", "Book", 0),
        (r"^(?C{hello}}a})Book$", "Book", 0),
        (r"^B(?C42)ook|^Book$", "Book", 1),
        (r"^B(?C42)ook|^Book$", "Book", -37),
        (r"^(?(?C1)(?=B)Book|List)$", "Book", 1),
        (r"^(?(?C1)(?=B)Book|List)$", "List", 1),
        (r"^(?(?C1)(?=B)Book|List)$", "List", 0),
        (r"^(?=(B)(?C3))Book$", "Book", 0),
        (r"^(?(DEFINE)(?<part>B(?C1)oo))(?&part)k$", "Book", 0),
        (r"^B\K(?C2)oo(?C3)k$", "Book", 0),
        (r"(*UTF)^书(?C'书')架$", "书架", 0),
        (r"^Bo(*MARK:x)(?C4)ok$", "Book", 0),
        (r"^Bo(?C'')ok$", "Book", 0),
        (r"^B(?C1)o(?C2)ok$", "Book", 1),
        (r"^(B)(oo)?(?C9)k$", "Book", 0),
        (r"^B(?C3)o(?C1)ok$", "Book", 0),
        (r"^B(?C1)(?C2)ook$", "Book", 0),
        (r"(?x)^B (?C1)   oo k$", "Book", 0),
        (r"^(?=B(?C1)oo)Book|^Book$", "Book", 1),
        (r"^B(?C3)bo|^Bo(?C4)ok$", "Book", 0),
        (r"^(?C255)Book$", "Book", 0),
        (r"^B(?C#section#)ook$", "Book", 0),
        (r"^B(?C'书')ook$", "Book", 0),
        (r"^B(?C1)ook|^Book$", "Book", 1),
        (r"^Bo(?C{foo})ok$", "Book", -37),
        (r"^(?C7)(?:(?=B)Book|List)$", "Book", 0),
    ]


def backtracking_examples():
    # Hold the call and assertion contexts constant while varying the verb.
    templates = [
        r"^(?(DEFINE)(?<word>B(*{verb})X))(?:(?&word)|Book)$",
        r"^(?(DEFINE)(?<word>B(*{verb})X|Book))(?&word)$",
        r"^(?(DEFINE)(?<word>B(*{verb})|Book))(?:(?&word)k|Book)$",
        r"^(?=(?:B(*{verb})X|Book))Book$|^Bo",
        r"^(?>B(*{verb})X|Book)$|^Bo",
        r"^(?!(?:B(*{verb})X|Book))Book$|^Bo",
        r"^(?(?=B(*{verb})X)X|Book)$|^Bo",
        r"^(?(DEFINE)(?<word>o(*{verb})X|Book))B?(?&word)$",
    ]
    for verb in ("COMMIT", "PRUNE", "SKIP", "THEN"):
        for pattern in templates:
            yield pattern.format(verb=verb), "Book"


# PCRE2 documents undefined behavior if \C splits a UTF character. For
# this class, 10.42 and 10.45 demonstrably return different end offsets.
# Track these probes separately; do not count them as portable matches.
BYTE_THEN_CLASS = r"(*UTF)^\C[\s\S]"
SPLIT_UTF = ("书架", "书架42", "한漢")


def probe_split_utf():
    spans = [search(BYTE_THEN_CLASS, s) for s in SPLIT_UTF]
    print(f"Nonportable split-UTF probes (excluded from totals): {spans}", flush=True)
    end = {(10, 42): 2, (10, 45): 3}.get(version)
    if end is not None and spans != [([(0, end)], None)] * len(SPLIT_UTF):
        raise ValueError(("split-UTF behavior changed", version, spans))


def comparisons():
    # Each expression has a targeted example in addition to shared near-misses.
    examples = [
        (r"^Book[[:digit:]]+$", "Book42"),
        (r"^Book\p{L}+$", "BookA"),
        (r"(?<!List)(?<=Book)\d", "Book7"),
        (r"Book(?=7)(?!X)", "Book7"),
        (r"(?i)book(?-i:A)", "BookA"),
        (r"(?sx) Book . 7", "Book\n7"),
        (r"^(Book|List)-\1$", "Book-Book"),
        (r"(?<item>B.)\g<item>\k'item'", "BaBbBa"),
        (r"(?J)^(?:(?<t>Book)|(?<t>List))\k<t>$", "ListList"),
        (r"(?|(Book)|(List))-\g{-1}", "List-List"),
        (r"^(?(DEFINE)(?<tag>[A-Z]+))(?&tag)$", "ABC"),
        (r"(?+1)([A-Z])(?-1)", "ABC"),
        (r"(?U)o+", "Book"),
        (r"^Bo++(o|k)$", "Book"),
        (r"^(?>cat|catalog)7$", "cat7"),
        (r"\((?:[^()]|(?R))*\)", "(a(b)c)"),
        (r"^(Book)?(?(1)7|8)$", "Book7"),
        (r"^(?(?=(Book))\1|List)$", "Book"),
        (r"^(?<t>(?(R&t)B|A(?&t)))$", "AB"),
        (r"Bo\Kok", "Book"),
        (r"(*CRLF)(?m)^List", "Book\r\nList"),
        (r"(*ANYCRLF)a.b", "axb"),
        (r"\R", "\r\n"),
        (r"(*UTF)\X", "👩\u200d💻"),
        (r"(*UTF)(*UCP)\w+", "书架42"),
        (r"(*UTF)\p{sc:Han}+", "书架42"),
        (r"(*UTF)(?i)k", "K"),
        (r"(*UTF)\N{U+4E66}", "书"),
        # Lookarounds and atomic groups inside recursive calls.
        (r"^(?(DEFINE)(?<word>(?>(?(R)Book|List))))(?&word)$", "Book"),
        (r"^(?(DEFINE)(?<word>(?=(?(R)Book|List))[A-Za-z]+))(?&word)$", "Book"),
        (r"^(?(DEFINE)(?<word>(?(R)Book|List)))(?&word)$", "Book"),
        (r"^(?(DEFINE)(?<word>(?>(?(R&word)Book|List))))(?&word)$", "Book"),
        (r"^(?=(?<name>Book))\k<name>-(?&name)$", "Book-Book"),
        (r"^\((?:[^()]++|(?R))*\)$", "(Book)"),
        (r"\((?:[^()]++|(?R))*\)", "(Book(List))"),
        (r"^(?(?=B)(?>Bo)ok|List)$", "Book"),
        (r"(?i)^(?<item>book)\s++\k<item>$", "BOOK Book"),
        (r"(?m)^Book\RList$", "Book\nList"),
        (r"^(?(DEFINE)(?<word>(?(?=(?(R)Book|List))Book|List)))(?&word)$", "Book"),
        (r"^(?(DEFINE)(?<word>(?!(?(R)List|Book))Book))(?&word)$", "Book"),
        (r"^(?(DEFINE)(?<outer>(?>(?&inner)(?(R&outer)k|Z)))(?<inner>(?>(?(R&inner)Boo|Foo))))(?&outer)(?(R)z|)$", "Book"),
        *backtracking_examples(),
        (r"^(?(DEFINE)(?<outer>(?&inner)|Book)(?<inner>B(*SKIP)X))(?&outer)$", "Book"),
        (r"^(?(DEFINE)(?<word>B(*MARK:here)o(*SKIP:here)X))(?&word)$|^Book", "Book"),
        (r"^(?(DEFINE)(?<word>(?>B(*COMMIT)X)))(?&word)$|^Book", "Book"),
        (r"^(?(DEFINE)(?<word>B(*PRUNE)X))(?&word)|Bo(*PRUNE)X|Book", "Book"),
        (r"^(?(DEFINE)(?<word>B(*THEN)X))(?&word)|Bo(*COMMIT)X|Book", "Book"),
        (r"^(?*B(*THEN)X)Book$|^Bo", "Book"),
        (r"^(?>B(*THEN)X)Book$|^Bo", "Book"),
        (r"(?=B(*SKIP)X)Book|o", "Book"),
        (r"(?=B(*COMMIT)X)Book|o", "Book"),
        (r"(?=B(*PRUNE)X)Book|o", "Book"),
        (r"^(?=B(*COMMIT))Bz|Book", "Book"),
        (r"^(?(?C1)(?=B)Book|List)$", "Book"),
        (r"^(?(?C'check')(*pla:B)Book|List)$", "List"),
        (r"^(?(DEFINE)(?<word>Book|List))(?&word)$", "List"),
        (r"(?(VERSION>=10)Book|List)", "Book"),
        (r"(?(VERSION=10)Book|List)", "List"),
        (r"(?<VERSION>Book)(?(VERSION)7|8)", "Book7"),
        (r"(Book)(?(01)7|8)", "Book7"),
        (r"^(?<t>(?(R01)B|A(?&t)))$", "AB"),
        # Extended comments, Unicode whitespace and equals in leading groups.
        ("(*CR)(?x)^Bo# comment\rok$", "Book"),
        ("(*CRLF)(?x)^Bo# comment\nok$", "Book"),
        ("(*ANYCRLF)(?x)^Bo#\rok$", "Book"),
        ("(*NUL)(?x)^Bo#\u0000ok$", "Book"),
        ("(*ANY)(?x)^Bo#\u000bok$", "Book"),
        ("(*UTF)(*ANY)(?x)^Bo#\u2028ok$", "Book"),
        ("(*UTF)(?x)^Bo\u2028ok$", "Book"),
        ("(?x)^Bo\u000bok$", "Book"),
        ("(*UTF)(?x)^Bo\u0085ok$", "Book"),
        ("(*UTF)(?x)^Bo\u200eok$", "Book"),
        ("(*UTF)(?x)^Bo\u00a0ok$", "Book"),
        ("(*UTF)(?x)^Bo\u200bok$", "Book"),
        ("(*UTF)(?x)^Bo\u200fok$", "Book"),
        ("(*UTF)(?x)^Bo\u2029ok$", "Book"),
        ("(?x)^Bo\u0085ok$", "Book"),
        (r"(*pla:Book=)Book=", "Book="),
        (r"(*atomic:A=B)", "A=B"),
        (r"(*MARK:a=b)Book", "Book"),
        (r"(*LIMIT_MATCH=50)(*pla:B=)B=", "B="),
        ("(*CRLF)(?x)^Bo# note\r\nok$", "Book"),
        ("(*UTF)(?x)^Bo#\u2028ok$", "Book"),
        (r"(?x)^Bo\#ok$", "Bo#ok"),
        (r"(?x)^Bo[#]ok$", "Bo#ok"),
        (r"\bBook\b", "Book"),
        # Group zero may have a reset start, including through a subroutine.
        (r"(*NOTEMPTY)^Book\K$", "Book"),
        (r"(*NOTEMPTY_ATSTART)^Book\K$", "Book"),
        (r"(*NOTEMPTY)^Book\K$|^Bo", "Book"),
        (r"(*NOTEMPTY)^Book\K(*ACCEPT)", "Book"),
        (r"(*NOTEMPTY)^(?>Book\K)(*ACCEPT)", "Book"),
        (r"(*NOTEMPTY)^(?(DEFINE)(?<word>Book\K))(?&word)$", "Book"),
        (r"(*NOTEMPTY)^(?(DEFINE)(?<word>Book\K))(?&word)$|^Bo", "Book"),
        (r"^(?=(?&part))Book$(?(DEFINE)(?<part>B\Koo))", "Book"),
        (r"^(?=(?&part))B(?(DEFINE)(?<part>Bo\Ko))", "Book"),
        (r"^(?=(?&part))(?(DEFINE)(?<part>Bo\Ko))", "Book"),
        (r"^(?!(?&part))Book$(?(DEFINE)(?<part>B\Kxx))", "Book"),
        (r"^(?(?=(?&part))Book|List)$(?(DEFINE)(?<part>Bo\Ko))", "Book"),
        (r"^(?(DEFINE)(?<word>B\Koo))(?&word)k$", "Book"),
        (r"^(?(DEFINE)(?<word>B\Koo))(?&word)X|^Book", "Book"),
        (r"^(?(DEFINE)(?<word>(?>(?(R)B\Koo|X))))(?&word)k$", "Book"),
        (r"^(?(DEFINE)(?<word>B\Koo(*ACCEPT)X))(?&word)k$", "Book"),
        (r"^(?*(?&part))Book$(?(DEFINE)(?<part>Bo\Ko))", "Book"),
        (r"(*UTF)^(?(DEFINE)(?<word>(*atomic:(?(R)Bo\Ko|X))))(?&word)k$", "Book"),
        (r"(?(DEFINE)(?<part>Bo\Ko))(?<=(?&part))k", "Book"),
        (r"^(?(DEFINE)(?<part>Bo\Ko))(?=(?&part))Book$", "Book"),
        (r"^(?=(?&part))Book$(?(DEFINE)(?<part>Bo\Koo|B))", "Book"),
        (r"(*NOTEMPTY)(?:B\K|o)", "Book"),
        (r"(*NOTEMPTY)Bo\Kok", "Book"),
        (r"(*NOTEMPTY)(?:B\K|Book)", "Book"),
        (r"(*NOTEMPTY_ATSTART)(?:B\K|Book)", "Book"),
        (r"(?<=(?&tag))7(?(DEFINE)(?<tag>Book))", "Book7"),
        (r"(?<=(?1))7(Book)", "Book7Book"),
        (r"(?<=(?+1))7(Book)", "Book7Book"),
        (r"(?<!\g<1>)7(Book)", "List7Book"),
        (r"(?<=(?(?=B)Book|List))7", "Book7"),
        (r"(?<=(?(?=B)Book))7", "Book7"),
        (r"^(B)?ook(?<=(?(1)ook|ist))7", "Book7"),
        (r"(?<=(?(DEFINE)(?<test>Book))(?&test))7", "Book7"),
        (r"(?<=(?<=(?&tag))7)X(?(DEFINE)(?<tag>Book))", "Book7X"),
        (r"(?<=(?:Book|List))7", "Book7"),
        (r"(?<=\1)7(Book)", "Book7Book"),
        (r"(?<=(?(DEFINE)Book))7", "Book7"),
        (r"(?<=(?&tag))7(?(DEFINE)(?<tag>Book|List))", "List7"),
        (r"(?|(Book)|(List))(?<=(?1))7", "Book7"),
        (r"(?<=(?&tag))7(?(DEFINE)(?<tag>(?(?=B)Book|List)))", "Book7"),
        (r"(?<=(?(DEFINE)Bo+))7", "Book7"),
        (r"^(Book)\g{01}$", "BookBook"),
        (r"^(Book)\g01$", "BookBook"),
        (r"^(Book)\g<01>$", "BookBook"),
        (r"^(Book)\g'01'$", "BookBook"),
        (r"^(Book)(?01)$", "BookBook"),
        (r"^(Book)(?001)$", "BookBook"),
        (r"^(Book)\g{-01}$", "BookBook"),
        (r"^(Book)\g{-1}$", "BookBook"),
        (r"^(Book)\g{1}$", "BookBook"),
        (r"^(?<tag>Book)\g{tag}$", "BookBook"),
        (r"^(?<tag>Book)\k{tag}$", "BookBook"),
        (r"(?<tag>Book)(?P=tag)", "BookBook"),
        (r"^((?&word))(?<word>Book)$", "BookBook"),
        (r"^(?1)(Book)$", "BookBook"),
        (r"^(?01)(Book)$", "BookBook"),
        (r"^(Book)\g-01$", "BookBook"),
        (r"^(Book)(?-01)$", "BookBook"),
        (r"^(Book)\g<-1>$", "BookBook"),
        (r"Book(*MARK:end)", "Book"),
        (r"(?>(B)(*MARK:bo))ook", "Book"),
        (r"^(?=(B)(*MARK:look))Book$", "Book"),
        (r"(?!(X)(*MARK:negative))Book", "Book"),
        (r"^(?(DEFINE)(?<sub>(B)(*MARK:in)))(?&sub)ook$", "Book"),
        (r"B(*MARK:outer)(?>o(*MARK:in))ok", "Book"),
        (r"B(*MARK:outer)(?=o(*MARK:in))ook", "Book"),
        (r"B(*MARK:outer)(?!o(*MARK:fail)X)ook", "Book"),
        (r"B(*PRUNE:cut)ook", "Book"),
        (r"B(*THEN:cut)ook", "Book"),
        (r"B(*COMMIT:cut)ook", "Book"),
        (r"B(*SKIP:cut)ook", "Book"),
        (r"B(*ACCEPT:end)ook", "Book"),
        (r"B(*FAIL:end)|Book", "Book"),
        (r"B(*:m)ook", "Book"),
        (r"(*UTF)B(*MARK:书)ook", "Book"),
        (r"(?<first>B)(?=(?<second>oo))(?<tail>ook)", "Book"),
        (r"(?<opt>List)?(?<word>Book)(?<suffix>7)?", "Book"),
        (r"(B(o(o)?)?k)+", "Book"),
        (r"(B(oo(*ACCEPT))k)", "Book"),
        (r"(?|(Bo)ok|(Li)st)", "Book"),
        (r"(?<word>Bo)(?&word)?ok", "Book"),
        (r"^(?:(B)|(Boo))k$", "Book"),
        (r"^(?=(B(*MARK:a)))B(*SKIP:a)X|Book", "Book"),
        (r"^(?>B(*MARK:a))o(*SKIP:a)X|Book", "Book"),
        (r"^(?(DEFINE)(?<sub>B(*MARK:a)))(?&sub)o(*SKIP:a)X|Book", "Book"),
        (r"B(*PRUNE:x)o(*SKIP:x)X|Book", "Book"),
        (r"B(*THEN:x)o(*SKIP:x)X|Book", "Book"),
        (r"B(*COMMIT:x)o(*SKIP:x)X|Book", "Book"),
        (r"B(*MARK:x)(?>o(*SKIP:x)X)|Book", "Book"),
        (r"B(*MARK:x)(?=o(*SKIP:x)X)|Book", "Book"),
        (r"^(?(?=Bo(*MARK:y))Book|List)$", "Book"),
        (r"B(*MARK:x)(?=(oo))ook", "Book"),
        (r"B(*MARK:x)(?&sub)ok(?(DEFINE)(?<sub>o))", "Book"),
        (r"B(*MARK:x)(?&sub)ok(?(DEFINE)(?<sub>o(*MARK:y)))", "Book"),
        (r"B(*MARK:x)(?=o(*MARK:y))ook", "Book"),
        (r"B(*MARK:x)(?=o(*MARK:y))o(*SKIP:y)X|Book", "Book"),
        (r"B(*MARK:x)(?=o(*MARK:y))o(*SKIP:x)X|Book", "Book"),
        (r"B(*MARK:x)(?>o(*MARK:y))o(*SKIP:y)X|Book", "Book"),
        (r"B(*MARK:x)(?>o(*MARK:y))o(*SKIP:x)X|Book", "Book"),
        (r"B(*MARK:x)(*ACCEPT)", "Book"),
        (r"B(*MARK:x)(*ACCEPT:z)", "Book"),
        (r"B(*MARK:x)(*PRUNE)ook", "Book"),
        (r"(?J)^(?:(?<t>Book)|(?<t>List))\K(?<n>[0-9]+)$", "List42"),
        (r"(*UTF)(?<title>书)(?<empty>)(?<extra>7)?", "A书"),
        (r"Bo\E+k", "Book"),
        (r"Bo\Q\E+k", "Book"),
        (r"B\Eook", "Book"),
        (r"Bo\E{2}k", "Book"),
        (r"B\Qoo\E\E+k", "Boook"),
        (r"^\QBook\E$", "Book"),
        (r"[\Eo]", "Book"),
        (r"[o\E]", "Book"),
        (r"[\Qab\E-z]", "x"),
        (r"[a-\Qz\E]", "x"),
        (r"[\E-]", "-"),
        (r"(?xx)[B - ]", "-"),
        (r"(?xx)[B- ]", "-"),
        (r"(?xx)[B - a]", "Z"),
        (r"(?xx)[B - Z ]", "D"),
        (r"(?xx)[ ^ A - Z ]", "b"),
        (r"(?xx)[ - ]", "-"),
        (r"(?xx)[\ -a]", "-"),
        (r"(?xx)[\Q B \E]", " "),
        (r"(?x)[ B ]", " "),
        (r"Bo\E?ok", "Book"),
        ("(?x)B\\E #test\n+ook", "Book"),
        (r"B(?:^)?ook", "Book"),
        (r"B(?:\A)?ook", "Book"),
        (r"B(?:(?i))?ook", "Book"),
        (r"B(?:\K)?ook", "Book"),
        (r"^(?:B(*MARK:test))?ook", "Book"),
        (r"^(?:B(*PRUNE))?ook", "Book"),
        (r"B(?:(*FAIL))?ook", "Book"),
        (r"B(?:\b)?ook", "Book"),
        (r"B(?:\A)*ook", "Book"),
        (r"(?:^)+Book", "Book"),
        (r"(?:\A){1,3}Book", "Book"),
        (r"Bo\Q\E+?k", "Book"),
        (r"^(?:B\K)?ook", "Book"),
        (r"(*UTF)^\C.", "书架"),
        (r"(*UTF)^\C..", "书架"),
        (r"(*UTF)^\C...", "书架"),
        (r"(*UTF)^\C.$", "书架"),
        (r"(*UTF)^\C(?s).", "书架"),
        (r"(*UTF)^\C\D", "书架"),
        (r"(*UTF)^\C\W", "书架"),
        (r"(*UTF)^\C\S", "书架"),
        (r"(*UTF)^\C[^X]", "书架"),
        (BYTE_THEN_CLASS, "书架"),
        (r"(*UTF)^\C\p{L}", "书架"),
        (r"(*UTF)^\C\R", "书架"),
        (r"(*UTF)^\C\N", "书架"),
        (r"(*UTF)^\C\C.", "书架"),
        (r"(*UTF)^\C.*", "书架"),
        (r"(*UTF)^(\C)(.)", "书架"),
        (r"(*UTF)^\C\b", "书架"),
        (r"(*UTF)^\C\B", "书架"),
        (r"(*UTF)^\C\p{C}", "书架"),
        (r"(*UTF)^\C\P{L}", "书架"),
        (r"Bo(*ACCEPT)X", "Book"),
        # Immediate success crosses atomic groups but stays inside calls and assertions.
        (r"^(?>Book(*ACCEPT))Z$", "Book"),
        (r"^(?>B(?>oo(*ACCEPT))X)Z$", "Book"),
        (r"^B\K(?>oo(*ACCEPT))Z$", "Book"),
        (r"^(?=(?>Book(*ACCEPT))X)Z$", "Book"),
        (r"^(?!(?>Book(*ACCEPT))X)Book$", "Book"),
        (r"^(?=((?>Bo(*ACCEPT))X))\1ok$", "Book"),
        (r"^(?(DEFINE)(?<part>(?>Bo(*ACCEPT))X))(?&part)ok$", "Book"),
        (r"^(?(DEFINE)(?<part>(?>Bo(*ACCEPT))X))(?&part)Z$", "Book"),
        (r"^(?*(?>Bo(*ACCEPT))X)ok$", "Book"),
        (r"^(?*(B|Bo)(*ACCEPT))\1ok$", "Book"),
        (r"^(?*(B|Bo)(*ACCEPT))\1ok$|^Book", "Book"),
        (r"^(?(DEFINE)(?<part>(B|Bo)(*ACCEPT)X))(?&part)ok$", "Book"),
        (r"^(?:Book(*ACCEPT))++Z$", "Book"),
        (r"^(?(DEFINE)(?<part>(B|Bo)(*ACCEPT)X))(?&part)ok$|^Book", "Book"),
        (r"Book(*SKIP)(*F)|oo", "Book foo"),
        (r"Bo(*MARK:m)ok(*SKIP:m)(*F)|o", "Book"),
        (r"B(*COMMIT)x|o", "Book"),
        (r"B(*PRUNE)x|B|o", "Book"),
        (r"(?:B(*THEN)x|Book)", "Book"),
        (r"(?xx)[a b]+", "a b"),
        (r"\Q.a\E+", ".aaa"),
        (r"\102\o{157}[\157]k\cJ", "Book\n"),
        (r"(?*a(\w+))a\w*\1", "abab"),
        (r"(?n)^(a)(?<tag>b)\1$", "abb"),
        (r"[\x00-\x09]+", "a\x00\x04b"),
        (r"(*BSR_ANYCRLF)\R", "\x0b"),
        (r"(*NOTEMPTY)a*", "ba"),
    ]
    examples.extend(
        [(r"(*UTF)^(*sr:.+)$", "漢カナあ"), (r"^(*asr:.+)k", "Book"), (r"B(?C1)o(?C'hello')ok", "Book")]
    )
    examples.extend(
        [
            (r"A(?#label)+", "AA"),
            (r"(?x)A + ?", "AAA"),
            (r"(*ACCEPT)?foo", "bar"),
            (r"(*UTF)(?<字>书)\k<字>", "书书"),
        ]
    )
    if version >= (10, 45):
        examples.extend(
            [
                (r"^(?<label>Book)(?(DEFINE)(?<word>(*scs:(<label>)(?(R)Book|List))))(?&word)$", "BookBook"),
                (r"(a)(a)(*scs:(1)\2)", "aa"),
                (r"(a)(A)(*scs:(1)(?i)\2)", "aA"),
                (r"\x{ 41 }", "A"),
                (r"(?i)\p{Ll}+", "AB"),
            ]
        )
        examples.extend(
            [
                (r"^(?<tag>Book)-(*scs:(<tag>)Bo.k$)7$", "Book-7"),
                (r"^(List)?(Book)(*scs:(1,2)B)$", "ListBook"),
            ]
        )
    if version >= (10, 43):
        examples.extend(
            [
                (r"(?<=(?(?=B)B|List))7", "B7"),
                (r"(?<=(?(VERSION>=10)Book|X))7", "Book7"),
                (r"(?<=(?&word))7(?(DEFINE)(?<word>Bo{1,3}k))", "Book7"),
                (r"(?<=(?&tag))7(?(DEFINE)(?<tag>Book|Tag))", "Book7"),
                (r"(?<=(?(?=B)Book|))7", "7"),
                (r"^(Book)\g{ 1 }$", "BookBook"),
                (r"^(Book)\g{ -1 }$", "BookBook"),
                (r"^(?<tag>Book)\g{ tag }$", "BookBook"),
                (r"^(Book)\g{1 }$", "BookBook"),
                (r"^(?<tag>Book)\k{ tag }$", "BookBook"),
                (r"^(Book)\g{ -01 }$", "BookBook"),
                (r"(?<=Bo{1,3})k", "Book"),
                (r"(?<!x)(?<=Bo{1,3})k(?!s)", "Book"),
                (r"o{ , 2 }k", "Book"),
                (r"(*UTF)(?r)(?i)k", "K"),
            ]
        )
    if version >= (10, 45):
        examples.extend([(r"(?[ [a-z] - [aeiou] ])+", "rhythm"), (r"(?[ [a-c] ^ [c-e] ])", "cd")])
    for pattern, example in examples:
        for subject in dict.fromkeys(
            [
                example,
                "",
                "Book",
                "Book7",
                "Boo",
                "Book-List",
                "List",
                "catalog7",
                "书架42",
                "a b",
                "Book\n7",
                "Book-Book",
                "B",
                "8",
                "foo",
                "abc",
                "Book foo",
                "A字",
                "1２",
                "한漢",
            ]
        ):
            # Here \C must end on a character boundary. The original
            # three subjects are checked unmodified in probe_split_utf().
            if pattern == BYTE_THEN_CLASS and subject in SPLIT_UTF:
                subject = "A" + subject
            yield pattern, subject


def invalid_patterns():
    # Check the compile decision separately from a valid pattern returning no match.
    return [
        r"(?(DEFINE)Book|List)",
        r"(?(DEFINE)(?<word>Book)|)",
        r"(?(?*B)Book|List)",
        r"(?(?<*B)ook|List)",
        r"(?(?C1)Book|List)",
        r"(?(?C1)(?C2)(?=B)Book|List)",
        r"(?(?=B)Book|List|Key)",
        r"(?(?:(?=B))Book|List)",
        r"(?(VERSION>=10.)Book|List)",
        r"(?(VERSION>=10.456)Book|List)",
        r"(?(VERSION>=1001)Book|List)",
        r"(?(R&1)B|L)(A)",
        r"(?(<1>)B|L)(A)",
        r"(?(R&missing)Book|List)",
        r"(?(0)Book|List)",
        r"(*LIMIT_MATCH=N)Book",
        r"(*LIMIT_X=5)Book",
        r"(?<=(?&word))7(?(DEFINE)(?<word>Bo+k))",
        r"(?<=(?&word))7(?(DEFINE)(?<word>(?&word)|B))",
        r"(?J)(?<x>Book)(?<x>7)(?<=\k<x>)",
        r"(?|(Book)|(List))(?<=\1)7",
        r"^(Book)\k<1>$",
        r"^(Book)\k{1}$",
        r"^(Book)\k'-1'$",
        r"^(Book)(?P=1)$",
        r"^(Book)(?P>1)$",
        r"^(Book)(?&1)$",
        r"^(Book)\g{+0}$",
        r"^(Book)\k<+1>$",
        r"^(Book)\k{-1}$",
        r"^(Book)(?P=-1)$",
        r"^(Book)\g{01 0}$",
        r"^(Book)\g{ - 1 }$",
        r"(?C1)+Book",
        r"(?C256)Book",
        r"(?C'open)Book",
        r"(?C1)?Book",
        r"[\E]",
        r"(?i)B(?-i)+ook",
        r"(?i)+Book",
        r"(?i)*Book",
        r"(?i){2}Book",
        r"\Q\E+Book",
        r"(?<=B*)ook",
        r"(?=Bo\Kok)",
        r"(?<name>Book)(?<name>List)",
    ]


def quote(s):
    # Preserve escaped pattern text such as \b. Literal control characters and
    # Unicode line separators must be escaped in MoonBit source.
    return '"' + "".join(
        f"\\u{ord(c):04x}" if ord(c) < 32 or c in "\u0085\u2028\u2029"
        else json.dumps(c, ensure_ascii=False)[1:-1]
        for c in s
    ) + '"'


CHECK_CAPTURES = """///|
fn compare(
  pattern : String,
  subject : String,
  expected : Array[(Int32, Int32)?]?,
  mark : String?,
) -> Unit raise {
  let re = @rx.compile(pattern)
  let data = @utf8.encode(subject)
  let result = re.search_captures(data)
  if expected is Some(groups) {
    guard result is Some(hit) else { fail("expected a match") }
    assert_eq(re.search(data), groups[0])
    assert_eq(hit.to_array(), groups)
    assert_eq(hit.mark(), mark)
  } else {
    assert_true(result is None)
    assert_eq(re.search(data), None)
  }
}

///|
fn check_callouts(
  pattern : String,
  subject : String,
  response : Int32,
  expected : (Int32, Int32)?,
  events : Array[(Int32, String?, Int32, Int32, Int32)],
) -> Unit raise {
  let re = @rx.compile(pattern)
  let seen = []
  let mut abort_code = 0
  let hit = re.search_captures(@utf8.encode(subject), callout=fn(c) {
    seen.push((c.number, c.text, c.start_match, c.current_position, c.pattern_position))
    response
  }) catch {
    @rx.CalloutAborted(code) => {
      abort_code = code
      None
    }
    other => raise other
  }
  assert_eq(abort_code, response.min(0))
  assert_eq(if hit is Some(match_result) { match_result.get(0) } else { None }, expected)
  assert_eq(seen, events)
}
"""


version_text = c.create_string_buffer(128)
fn("config", c.c_int, word, ptr)(11, version_text)
version = tuple(map(int, version_text.value.decode().split()[0].split(".")))
if version < (10, 42):
    parser.error("requires PCRE2 10.42 or newer")
probe_split_utf()
with tempfile.TemporaryDirectory(prefix="moonids-regex-") as folder:
    root = Path(folder)
    (root / "moon.mod").write_text('name = "ydcxf/moonids"\nversion = "0.0.0"\n', encoding="utf8")
    target = root / "rx"
    target.mkdir()
    for path in (ROOT / "rx").iterdir():
        if path.name == "moon.pkg" or (path.suffix == ".mbt" and not path.name.endswith("test.mbt")):
            shutil.copyfile(path, target / path.name)
    tests = []
    counts = set()
    seen = set()
    slot_count = 0
    for i, (pattern, subject) in enumerate(comparisons()):
        if (pattern, subject) in seen:
            raise ValueError(("duplicate comparison", pattern, subject))
        seen.add((pattern, subject))
        counts.add(pattern)
        result = search(pattern, subject)
        if result is None:
            answer, mark = "None", "None"
        else:
            if not isinstance(result[0], list):
                raise ValueError((pattern, subject, result))
            groups, label = result
            slot_count += len(groups) - 1
            items = ["None" if span is None else f"Some({span})" for span in groups]
            answer = "Some([" + ", ".join(items) + "])"
            mark = "None" if label is None else "Some(" + quote(label) + ")"
        name = quote(f"reference {i} {pattern!r} on {subject!r}")
        tests.append(
            f'///|\ntest {name} {{\n'
            f'  compare({quote(pattern)}, {quote(subject)}, {answer}, {mark})\n}}\n'
        )
    spans = len(tests)
    for i, pattern in enumerate(invalid_patterns()):
        result = search(pattern)
        if result is None or result[0] != "bad":
            raise ValueError(("reference accepted invalid pattern", pattern, result))
        name = quote(f"reject {i} {pattern!r}")
        tests.append(
            f'///|\ntest {name} {{\n'
            f'  let accepted = try {{ ignore(@rx.compile({quote(pattern)})); true }} catch {{ _ => false }}\n'
            f'  assert_false(accepted)\n}}\n'
        )
    rejected = len(tests) - spans
    for i, (pattern, subject, code) in enumerate(callout_cases()):
        span, events = observe_callouts(pattern, subject, code)
        answer = "None" if span is None else f"Some({span})"
        items = []
        for number, text, start, cursor, pos in events:
            label = "None" if text is None else "Some(" + quote(text.decode()) + ")"
            items.append(f"({number}, {label}, {start}, {cursor}, {pos})")
        name = quote(f"callout {i} {pattern!r} returning {code}")
        tests.append(
            f'///|\ntest {name} {{\n'
            f'  check_callouts({quote(pattern)}, {quote(subject)}, {code}, {answer}, [{", ".join(items)}])\n}}\n'
        )
    print(
        f"PCRE2 {version_text.value.decode()}, {len(counts)} expressions, {spans} byte span checks, "
        f"{slot_count} additional capture slots, {rejected} compile rejections, "
        f"{len(callout_cases())} callout traces on {args.target}",
        flush=True,
    )
    (target / "oracle_test.mbt").write_text(CHECK_CAPTURES + "\n".join(tests), encoding="utf8")
    run_tests = subprocess.run(["moon", "test", "rx", "--target", args.target, "--deny-warn"], cwd=root)
    if run_tests.returncode:
        raise SystemExit(run_tests.returncode)
