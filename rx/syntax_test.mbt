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
