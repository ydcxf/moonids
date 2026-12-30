///|
test "newline choices, non-newline atom and independent BSR" {
  assert_eq(find("(*CRLF)^t", b"a\r\nt", flags="m"), Some((3, 4)))
  assert_eq(find("(*CRLF)x$", b"x\r\n"), Some((0, 1)))
  assert_eq(find("(*NUL)a$", b"a\x00"), Some((0, 1)))
  assert_eq(find("(*ANYCRLF)a.b", b"a\rb"), None)
  assert_eq(find("(*ANY)a.b", b"a\x0bb"), None)
  assert_eq(find("a\\Nb", b"a\nb", flags="s"), None)
  assert_eq(find("\\R", b"\r\n"), Some((0, 2)))
  assert_eq(find("(*BSR_ANYCRLF)\\R", b"\x0b"), None)
  assert_eq(find("(*UTF)\\R", @utf8.encode("x\u2028")), Some((1, 4)))
}

///|
test "extended graphemes track byte lengths" {
  for text in ["e\u0301", "🇨🇳", "👩‍💻", "가", "☀️"] {
    assert_eq(
      find("(*UTF)^\\X$", @utf8.encode(text)),
      Some((0, @utf8.encode(text).length())),
    )
  }
  assert_eq(find("(*UTF)\\X", @utf8.encode("🇨🇳🇱🇰")), Some((0, 8)))
  assert_eq(find("\\X", b"\r\nX"), Some((0, 2)))
}

///|
test "start overrides apply on acceptance only" {
  assert_eq(find("a\\Kb", b"ab"), Some((1, 2)))
  assert_eq(find("(a\\Kc|ab)", b"ab"), Some((0, 2)))
  assert_eq(find("(*NOTEMPTY)(?:|a)", b"a"), Some((0, 1)))
  assert_eq(find("(*NOTEMPTY_ATSTART)b*", b"x"), Some((1, 1)))
  assert_eq(find("(*NOTEMPTY)b*", b"x"), None)
  assert_true(invalid("(*LIMIT_MATCH=bad)cat"))
}

///|
test "bounded lookbehind anchors the end at the original position" {
  assert_eq(find("(?<=ab{1,3})x", b"abbx"), Some((3, 4)))
  assert_eq(find("(?<=cat|books)x", b"booksx"), Some((5, 6)))
  assert_eq(find("(?<!ab{1,3})x", b"aabqx"), Some((4, 5)))
  assert_eq(find("(*UTF)(?<=书{1,2})x", @utf8.encode("书书x")), Some((6, 7)))
  assert_eq(find("(*plb:abc)x", b"abcx"), Some((3, 4)))
  assert_true(invalid("(?<=a*)x"))
  assert_true(invalid("(?<=a{0,256})x"))
  assert_true(invalid("(?=a\\K)b"))
}

///|
test "positive assertion captures can be retried only in non-atomic mode" {
  assert_eq(find("(?=(ab|a))\\1b", b"ab"), None)
  assert_eq(find("(?*(ab|a))\\1b", b"ab"), Some((0, 2)))
  assert_eq(find("(*napla:(ab|a))\\1b", b"ab"), Some((0, 2)))
  assert_eq(find("(*atomic:a|ab)b", b"ab"), Some((0, 2)))
}

///|
test "extended comments end only at the selected newline" {
  assert_eq(find("(*CR)(?x)^Bo# note\rok$", b"Book"), Some((0, 4)))
  assert_eq(find("(*CRLF)(?x)^Bo# note\nok$", b"Book"), Some((0, 2)))
  assert_eq(find("(*CRLF)(?x)^Bo# note\r\nok$", b"Book"), Some((0, 4)))
  assert_eq(find("(*NUL)(?x)^Bo#\u0000ok$", b"Book"), Some((0, 4)))
  assert_eq(find("(*ANYCRLF)(?x)^Bo#\rok$", b"Book"), Some((0, 4)))
  assert_eq(find("(*UTF)(*ANY)(?x)^Bo#\u2028ok$", b"Book"), Some((0, 4)))
  assert_eq(find("(*UTF)(?x)^Bo#\u2028ok$", b"Book"), Some((0, 2)))
}

///|
test "extended mode skips pattern whitespace without stripping literals" {
  for space in ["\u000b", "\u0085", "\u200e", "\u200f", "\u2028", "\u2029"] {
    assert_eq(find("(*UTF)(?x)^Bo" + space + "ok$", b"Book"), Some((0, 4)))
  }
  assert_eq(find("(*UTF)(?x)^Bo\u00a0ok$", b"Book"), None)
  assert_eq(find("(*UTF)(?x)^Bo\u200bok$", b"Book"), None)
  assert_eq(find("(?x)^Bo\\#ok$", b"Bo#ok"), Some((0, 5)))
  assert_eq(find("(?x)^Bo[#]ok$", b"Bo#ok"), Some((0, 5)))
}

///|
test "equals inside a leading assertion, atomic group or label stays literal" {
  assert_eq(find("(*pla:Book=)Book=", b"Book="), Some((0, 5)))
  assert_eq(find("(*atomic:A=B)", b"A=B"), Some((0, 3)))
  assert_eq(find("(*MARK:a=b)Book", b"Book"), Some((0, 4)))
  assert_eq(find("(*LIMIT_MATCH=50)(*pla:B=)B=", b"B="), Some((0, 2)))
  assert_true(invalid("(*LIMIT_MATCH=N)Book"))
}

///|
test "NOTEMPTY checks the reported group zero after a reset" {
  assert_eq(find("(*NOTEMPTY)^Book\\K$", b"Book"), None)
  assert_eq(find("(*NOTEMPTY_ATSTART)^Book\\K$", b"Book"), Some((4, 4)))
  assert_eq(find("(*NOTEMPTY)^(?>Book\\K)(*ACCEPT)", b"Book"), None)
  assert_eq(find("(*NOTEMPTY)(?:B\\K|Book)", b"Book"), Some((0, 4)))
  assert_eq(find("(*NOTEMPTY)(?:B\\K|o)", b"Book"), Some((1, 2)))
  assert_eq(find("(*NOTEMPTY)Bo\\Kok", b"Book"), Some((2, 4)))
}

///|
test "a called reset propagates through positive lookaround only on success" {
  let def = "(?(DEFINE)(?<part>Bo\\Ko))"
  assert_eq(find(def + "(?=(?&part))Book", b"Book"), Some((2, 4)))
  assert_eq(find(def + "(?<=(?&part))k", b"Book"), Some((2, 4)))
  assert_eq(find(def + "(?=(?&part))B", b"Book"), Some((2, 1)))
  assert_eq(find(def + "(?(?=(?&part))Book|List)", b"Book"), Some((0, 4)))
  assert_eq(find(def + "(?=(?&part))X|Book", b"Book"), Some((0, 4)))
  assert_true(invalid("(?=Bo\\Kok)Book"))
}

///|
test "lookbehind widths resolve forward subroutine references" {
  let forward = "(?<=(?&tag))7(?(DEFINE)(?<tag>Book))"
  assert_eq(find(forward, b"Book7"), Some((4, 5)))
  assert_eq(find(forward, b"List7"), None)
  assert_eq(find("(?<=(?+1))7(Book)", b"Book7Book"), Some((4, 9)))
  assert_eq(find("(?<!\\g<1>)7(Book)", b"List7Book"), Some((4, 9)))
  assert_eq(
    find("(?<=(?&tag))7(?(DEFINE)(?<tag>Bo{1,3}k))", b"Bok7"),
    Some((3, 4)),
  )
  assert_eq(
    find("(?<=(?<=(?&tag))7)X(?(DEFINE)(?<tag>Book))", b"Book7X"),
    Some((5, 6)),
  )
}

///|
test "lookbehind sizes conditional branches and zero-width definitions" {
  assert_eq(find("(?<=(?(?=B)Book|List))7", b"List7"), Some((4, 5)))
  assert_eq(find("(?<=(?(?=B)B|List))7", b"B7"), Some((1, 2)))
  assert_eq(find("(?<=(?(?=B)Book))7", b"7"), None)
  assert_eq(find("(?<=(?(?=B)Book))7", b"List7"), Some((4, 5)))
  assert_eq(find("(?<=(?(?=B)Book|))7", b"7"), Some((0, 1)))
  assert_eq(find("(?<=(?(DEFINE)Bo+))7", b"Book7"), Some((4, 5)))
  assert_eq(find("^(B)?ook(?<=(?(1)ook|ist))7", b"Book7"), Some((0, 5)))
}

///|
test "unbounded calls and ambiguous lookbehind references fail compilation" {
  assert_true(invalid("(?<=(?&word))7(?(DEFINE)(?<word>Bo+k))"))
  assert_true(invalid("(?<=(?&word))7(?(DEFINE)(?<word>(?&word)|B))"))
  assert_true(invalid("(?J)(?<x>Book)(?<x>7)(?<=\\k<x>)"))
  assert_true(invalid("(?|(Book)|(List))(?<=\\1)7"))
  assert_eq(find("(?|(Book)|(List))(?<=(?1))7", b"Book7"), Some((0, 5)))
}

///|
test "empty quotes leave the quantifier on the previous atom" {
  assert_eq(find("Bo\\E+k", b"Book"), Some((0, 4)))
  assert_eq(find("Bo\\Q\\E+k", b"Book"), Some((0, 4)))
  assert_eq(find("Bo\\E{2}k", b"Book"), Some((0, 4)))
  assert_true(invalid("\\Q\\E+Book"))
  assert_true(invalid("(?i)+Book"))
  assert_true(invalid("B(?-i){2}ook"))
}

///|
test "a group can repeat even if its single atom cannot" {
  assert_eq(find("B(?:^)?ook", b"Book"), Some((0, 4)))
  assert_eq(find("B(?:\\K)?ook", b"Book"), Some((1, 4)))
  assert_eq(find("B(?:(*FAIL))?ook", b"Book"), Some((0, 4)))
  assert_true(invalid("^+Book"))
}

///|
test "quoted class range endpoints and literal hyphens in extended mode" {
  assert_eq(find("[\\Qab\\E-z]", b"x"), Some((0, 1)))
  assert_eq(find("[\\Qab\\E-z]", b"-"), None)
  assert_eq(find("[a-\\Qz\\E]", b"z"), Some((0, 1)))
  assert_eq(find("[\\Eo]", b"Book"), Some((1, 2)))
  assert_eq(find("(?xx)[B - ]", b"-"), Some((0, 1)))
  assert_eq(find("(?xx)[\\Q B \\E]", b" "), Some((0, 1)))
}

///|
test "UTF search rejects a split starting position and preserves byte offsets" {
  let data = @utf8.encode("书架")
  let utf = @rx.compile("(*UTF)\\G.")
  assert_eq(utf.next_start(data, 0), Some(3))
  assert_eq(utf.next_start(data, 1), Some(3))
  assert_eq(utf.next_start(data, 3), Some(6))
  assert_eq(utf.next_start(data, 6), None)
  assert_eq(@rx.compile(".").next_start(data, 0), Some(1))
  assert_eq(utf.search(data, from=3), Some((3, 6)))
  assert_eq(utf.search(data, from=6), None)
  for offset in [-1, 1, 2, 4, 5, 7] {
    let rejected = try {
      ignore(utf.search(data, from=offset))
      false
    } catch {
      @rx.Syntax(pos, _) => pos == offset
      _ => false
    }
    assert_true(rejected)
  }
}

///|
test "byte steps and wildcards can share one UTF subject" {
  let data = @utf8.encode("书架")
  assert_eq(find("(*UTF)^\\C.", data), Some((0, 3)))
  assert_eq(find("(*UTF)^\\C(?s).", data), Some((0, 3)))
  // Pin MoonIDS to the observed 10.45 outcome even where the reference
  // versions disagree. The ASCII prefix restores a valid UTF boundary.
  for s in ["书架", "书架42", "한漢"] {
    let pattern = "(*UTF)^\\C[\\s\\S]"
    assert_eq(find(pattern, @utf8.encode(s)), Some((0, 3)))
    assert_eq(find(pattern, @utf8.encode("A" + s)), Some((0, 4)))
  }
  assert_eq(find("(*UTF)^\\C\\D", data), Some((0, 2)))
  assert_eq(find("(*UTF)^\\C..", data), Some((0, 6)))
}

///|
test "UTF lookbehind traversal consumes the same budget as the match" {
  let data = @utf8.encode("书书书书书书书书X")
  let p = @rx.compile("(*UTF)(?<=书{1,8})X")
  assert_eq(p.search(data, from=24), Some((24, 25)))
  let limited = try {
    ignore(p.search(data, from=24, limit=6))
    false
  } catch {
    @rx.Limit => true
    _ => false
  }
  assert_true(limited)
}
