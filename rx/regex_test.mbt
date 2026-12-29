///|
fn find(
  pattern : String,
  bytes : Bytes,
  flags~ : String = "",
) -> (Int32, Int32)? raise {
  @rx.compile(pattern, flags~).search(bytes)
}

///|
fn invalid(pattern : String) -> Bool {
  ignore(@rx.compile(pattern)) catch {
    _ => return true
  }
  false
}

///|
test "byte search preserves offsets of binary and multibyte material" {
  assert_eq(find("a\\x00\\xff", b"\xffa\x00\xff"), Some((1, 4)))
  assert_eq(find("é", b"x\xc3\xa9"), Some((1, 3)))
}

///|
test "greedy, lazy and ungreedy flags" {
  assert_eq(find("<.*>", b"<a><b>"), Some((0, 6)))
  assert_eq(find("<.*?>", b"<a><b>"), Some((0, 3)))
  assert_eq(find("<.*>", b"<a><b>", flags="G"), Some((0, 3)))
}

///|
test "alternation and bounded repeat honor order" {
  assert_eq(find("(ab|a){2,3}?", b"zababab"), Some((1, 5)))
  assert_eq(find("a(?:b|c)+d", b"abcbcd"), Some((0, 6)))
}

///|
test "backtracking is required after a greedy group" {
  assert_eq(find("a+a", b"aaa"), Some((0, 3)))
  assert_eq(find("(?:a|ab)c", b"abc"), Some((0, 3)))
}

///|
test "negative class and escaped dash and bracket" {
  assert_eq(find("[^a-c]+", b"aacDE"), Some((3, 5)))
  assert_eq(find("[a\\-\\]]+", b"x]-a"), Some((1, 4)))
}

///|
test "digit whitespace word and word boundaries" {
  assert_eq(find("\\b\\w+\\s+\\d+\\b", b" a_ 65!"), Some((1, 6)))
  assert_eq(find("\\D\\S\\W", b"aZ!"), Some((0, 3)))
  assert_eq(find("b\\B", b"abc"), Some((1, 2)))
}

///|
test "ASCII caseless range" {
  assert_eq(find("[a-c]+Z", b"ABcZ", flags="i"), Some((0, 4)))
}

///|
test "newline behavior" {
  assert_eq(find("a.b", b"a\nb"), None)
  assert_eq(find("a.b", b"a\nb", flags="s"), Some((0, 3)))
  assert_eq(find("^b$", b"a\nb\nc", flags="m"), Some((2, 3)))
  assert_eq(find("a$", b"a\n"), Some((0, 1)))
  assert_eq(find("a$", b"a\n", flags="E"), None)
}

///|
test "expanded mode leaves spaces inside classes intact" {
  assert_eq(find(" a [ ] # gap\n b ", b"a b", flags="x"), Some((0, 3)))
}

///|
test "start anchor flag and explicit end of subject" {
  assert_eq(find("b", b"ab", flags="A"), None)
  assert_eq(find("\\A.*b\\z", b"ab\n"), None)
  assert_eq(find("\\A.*b\\Z", b"ab\n"), Some((0, 2)))
}

///|
test "named and numeric capture references" {
  assert_eq(find("(a+)b\\1", b"aabaa"), Some((0, 5)))
  assert_eq(find("(?<word>ab):\\k<word>", b"ab:ab"), Some((0, 5)))
  assert_eq(find("(?P<word>cat)-(?P=word)", b"cat-cat"), Some((0, 7)))
}

///|
test "case insensitive references and local options" {
  assert_eq(find("(?i)(cat)-\\1", b"cat-CAT"), Some((0, 7)))
  assert_eq(find("(?i:abc)d", b"ABCD"), None)
}

///|
test "unmatched optional group fails its reference" {
  assert_eq(find("(a)?b\\1", b"b"), None)
}

///|
test "positive and negative lookahead" {
  assert_eq(find("cat(?=s)", b"cats"), Some((0, 3)))
  assert_eq(find("cat(?!s)", b"cats cat"), Some((5, 8)))
}

///|
test "fixed width lookbehind" {
  assert_eq(find("(?<=ABC)\\d+", b"ABC42"), Some((3, 5)))
  assert_eq(find("(?<!a)b", b"ab b"), Some((3, 4)))
  assert_true(invalid("(?<=a+)b"))
}

///|
test "atomic group and possessive quantifier commit only the first success" {
  assert_eq(find("a++a", b"aaa"), None)
  assert_eq(find("(?>a|ab)c", b"abc"), None)
}

///|
test "conditional expression checks capture participation" {
  assert_eq(find("^(a)?(?(1)b|c)$", b"ab"), Some((0, 2)))
  assert_eq(find("^(a)?(?(1)b|c)$", b"c"), Some((0, 1)))
  assert_eq(find("^(a)?(?(1)b|c)$", b"ac"), None)
}

///|
test "recursive balanced delimiters" {
  assert_eq(find("\\((?:[^()]|(?R))*\\)", b"x(a(b)c)"), Some((1, 8)))
}

///|
test "zero length matches terminate" {
  assert_eq(find("(?:a?)*b", b"b"), Some((0, 1)))
  assert_eq(find("^$", b""), Some((0, 0)))
  assert_eq(find("a{0}", b"xyz"), Some((0, 0)))
}

///|
test "unsupported syntax and malformed ranges never match as literal text" {
  for
    src in [
      "[a", "[z-a]", "[\\d-a]", "a{4,2}", "(a", "b)", "\\", "*", "\\I", "(a)\\3",
      "(?<q>a)(?<q>b)", "(?q)a", "a**", "\\xGG",
    ] {
    assert_true(invalid(src))
  }
}

///|
test "a small budget causes a distinct limit error" {
  let p = @rx.compile("(a+)+b")
  let stopped = try {
    ignore(p.search(b"aaaaaaaaaaaaaaaa", limit=80))
    false
  } catch {
    @rx.Limit => true
    _ => false
  }
  assert_true(stopped)
}

///|
test "depth guard prevents infinite recursion" {
  let p = @rx.compile("(?R)")
  let stopped = try {
    ignore(p.search(b"x", depth_limit=8))
    false
  } catch {
    @rx.Limit => true
    _ => false
  }
  assert_true(stopped)
}

///|
test "unbraced hexadecimal escapes consume one or two digits" {
  assert_eq(find("\\x2G", b"\x02G"), Some((0, 2)))
  assert_eq(find("[\\xA]", b"\n"), Some((0, 1)))
  assert_eq(find("\\x4A0", b"J0"), Some((0, 2)))
  assert_true(invalid("\\x"))
}

///|
test "a forward subroutine can backtrack into its second branch" {
  assert_eq(find("^(?&token)X(?<token>a|ab)$", b"abXa"), Some((0, 4)))
}

///|
test "subroutine calls rerun a group without replacing its capture" {
  for sub in ["(?P>letter)", "(?&letter)", "(?1)"] {
    let pattern = "^(?<letter>[a-z])" + sub + "(?P=letter)$"
    assert_eq(find(pattern, b"aba"), Some((0, 3)))
    assert_eq(find(pattern, b"abb"), None)
  }
}

///|
test "recursive calls to a named group share limits and restore the caller" {
  let pattern = "^(?<list>\\((?:a|(?&list))*\\))$"
  assert_eq(find(pattern, b"(a(a)a)"), Some((0, 7)))
  assert_eq(find(pattern, b"(a(a)"), None)
  assert_true(invalid("(?&unknown)"))
  let p = @rx.compile("(?<loop>(?&loop))")
  let stopped = try {
    ignore(p.search(b"x", depth_limit=6))
    false
  } catch {
    @rx.Limit => true
    _ => false
  }
  assert_true(stopped)
}

///|
test "POSIX classes respect unsigned bytes, mixed sets and inner negation" {
  assert_eq(find("^Book[[:digit:]]+$", b"Book42"), Some((0, 6)))
  assert_eq(find("^Book[[:digit:]]+$", b"Book4B"), None)
  assert_eq(find("[[:^digit:][:blank:]]+", b"01 \t!2"), Some((2, 5)))
  assert_eq(find("^[^[:^xdigit:]]+$", b"04bEF"), Some((0, 5)))
  assert_eq(find("[[:lower:]_-]+", b"Ab_c-", flags="i"), Some((0, 5)))
  assert_eq(find("[[:^upper:]]+", b"aA4", flags="i"), Some((2, 3)))
  assert_eq(find("[[:ascii:]]+", b"\xff\x00\x7f\x80"), Some((1, 3)))
  assert_eq(find("[[:<:]]cat[[:>:]]", b"cats cat"), Some((5, 8)))
  assert_eq(find("[[:word:]]+", b"!A_2"), Some((1, 4)))
  assert_eq(find("[[:cntrl:]]+", b"x\x00\n\x7f"), Some((1, 4)))
  assert_eq(find("[[:punct:]]+", b"A!#_$ "), Some((1, 5)))
  assert_eq(find("[[:alnum:]]+", b"_7b!"), Some((1, 3)))
  assert_eq(find("[[:print:]]+", b"\n 7!"), Some((1, 4)))
  assert_eq(find("[[:graph:]]+", b" 7! "), Some((1, 3)))
  assert_eq(find("[[:space:]]+", b"a \t\n\x0b\r"), Some((1, 6)))
  assert_eq(find("[[:alpha:]]+", b"2Zz"), Some((1, 3)))
  assert_eq(find("[[:blank:]]+", b"\n\t "), Some((1, 3)))
  assert_eq(find("[[:upper:]]+", b"abcABC"), Some((3, 6)))
  assert_true(invalid("[[:not_a_class:]]"))
  assert_true(invalid("[[:digit:]-z]"))
  assert_true(invalid("[:alpha:]"))
  assert_true(invalid("[[.collating.]]"))
}

///|
test "PCRE2 property names, categories and scripts on bytes" {
  assert_eq(find("^Book\\p{L}+$", b"BookX"), Some((0, 5)))
  assert_eq(find("^Book\\p{L}+$", b"Book9"), None)
  assert_eq(find("\\pL\\PL", b"3\xE9 "), Some((1, 3)))
  assert_eq(find("[\\p{L&}\\p{Nd}]+", b"_X\xF62"), Some((1, 4)))
  assert_eq(find("\\p{^L}+", b"a9!"), Some((1, 3)))
  assert_eq(find("\\P{^L}+", b"5A"), Some((1, 2)))
  assert_eq(find("\\p{Sc=Latn}+\\p{bc:EN}", b"Book7"), Some((0, 5)))
  assert_eq(find("\\p{script_extensions:Latin}+", b"9\xe9"), Some((1, 2)))
  assert_eq(find("\\p{ASCII-Hex_Digit}+", b"Z3af!"), Some((1, 4)))
  assert_eq(find("\\p{Uppercase}+", b"HELLO"), Some((0, 5)))
  assert_eq(find("\\p{Lu}+", b"desk", flags="i"), Some((0, 4)))
  assert_true(invalid("\\p{unlisted}"))
  assert_true(invalid("[\\P{}]"))
  assert_true(invalid("\\p"))
}

///|
test "UCP changes word, digit, space, POSIX and caseless byte behavior" {
  assert_eq(find("\\w+", b"\xe9"), None)
  assert_eq(find("(*UCP)\\b\\w+\\b", b"!\xe9ok "), Some((1, 4)))
  assert_eq(find("(*UCP)[[:alpha:]]+\\s", b"\xdf\xa0"), Some((0, 2)))
  assert_eq(find("(*UCP)\\xC9", b"\xe9", flags="i"), Some((0, 1)))
  assert_eq(find("(*UCP)[[:upper:]]", b"\xc9"), Some((0, 1)))
  assert_eq(find("(*UCP)[[:space:]]", b"\x85"), Some((0, 1)))
  assert_eq(find("(*UCP)[[:xdigit:]]", b"\xb2"), None)
  assert_eq(find("(*UCP)[[:punct:]]", b"!"), Some((0, 1)))
}

///|
test "UTF text preserves offsets in the original byte buffer" {
  let input = @utf8.encode("A中文é!")
  assert_eq(find("(*UTF)^A\\p{Han}{2}.$", input), None)
  assert_eq(find("(*UTF8)\\p{script=Hani}+", input), Some((1, 7)))
  assert_eq(find("(*UTF)[中-龥]+é", input), Some((1, 9)))
  assert_eq(find("(*UCP)(*UTF)\\b\\w+\\b", input), Some((0, 9)))
  assert_eq(find("(*UTF)\\w+", input), Some((0, 1)))
  assert_eq(find("(*UTF)中文(?<=中文)é", input), Some((1, 9)))
  assert_eq(find("(*UTF).{2}?", input), Some((0, 4)))
  assert_eq(find("(*UTF).+?é", input), Some((0, 9)))
  assert_eq(find("(*UTF)\\x{4e2d}文", input), Some((1, 7)))
  assert_eq(find("(*UTF)\\N{U+4E2D}", input), Some((1, 4)))
  assert_eq(find("(*UTF)\\p{Emoji}", @utf8.encode("a🦊b")), Some((1, 5)))
  assert_eq(find("(*UTF)\\C", @utf8.encode("中")), Some((0, 1)))
  assert_eq(find("(*UTF)\\x{1f98a}", @utf8.encode("🦊")), Some((0, 4)))
  assert_true(invalid("(*UTF)\\x{d800}"))
  assert_true(invalid("(*UTF)\\x{110000}"))
  assert_true(invalid("\\x{100}"))
}

///|
test "UTF and UCP use simple Unicode folds including variable byte lengths" {
  assert_eq(find("(*UTF)^é+$", @utf8.encode("Éé"), flags="i"), Some((0, 4)))
  assert_eq(
    find("(*UTF)^(k)-\\1$", @utf8.encode("K-k"), flags="i"),
    Some((0, 5)),
  )
  assert_eq(
    find("(*UTF)^(k)-\\1$", @utf8.encode("k-K"), flags="i"),
    Some((0, 5)),
  )
  assert_eq(
    find("(*UTF)(*CASELESS_RESTRICT)^k", @utf8.encode("K"), flags="i"),
    None,
  )
  assert_eq(
    find("(*UTF)(*UCP)[[:alpha:]]+\\d+", @utf8.encode("π٣")),
    Some((0, 4)),
  )
  assert_eq(find("(*UTF)\\p{scx=Hira}", @utf8.encode("ー")), Some((0, 3)))
  assert_eq(find("(*UTF)\\p{sc=Hira}", @utf8.encode("ー")), None)
}
