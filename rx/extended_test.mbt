///|
test "Perl class algebra and extended whitespace" {
  assert_eq(find("^(?[ [a-z] - [aeiou] ])+$", b"rhythm"), Some((0, 6)))
  assert_eq(find("(?[ [0-9] & ![2-8] | [b] ])+", b"20b9a"), Some((1, 4)))
  assert_eq(find("(?[ [a-c] ^ [c-e] ])", b"cd"), Some((1, 2)))
  assert_eq(find("(?xx)[a b]+", b"a b"), Some((0, 1)))
  assert_eq(find("(?x)[a b]+", b"a b"), Some((0, 3)))
}

///|
test "quoted metacharacters, controls, octals and bounded quantifiers" {
  assert_eq(find("^\\Q.a\\E+$", b".aaa"), Some((0, 4)))
  assert_eq(find("[\\Q]-\\E]+", b"]-"), Some((0, 2)))
  assert_eq(find("^\\102\\o{157}[\\157]k\\cJ$", b"Book\n"), Some((0, 5)))
  assert_eq(find("o{ , 2 }k", b"Book"), Some((1, 4)))
  assert_eq(find("o{2x}", b"o{2x}"), Some((0, 5)))
}
