///|
test "substring assertions use the first set capture with a clipped end" {
  assert_eq(
    find("^(?<tag>Book)-(*scs:(<tag>)Bo.k$)7$", b"Book-7"),
    Some((0, 6)),
  )
  assert_eq(find("^(List)?(Book)(*scs:(1,2)B)$", b"Book"), Some((0, 4)))
  assert_eq(find("^(List)?(Book)(*scs:(1,2)B)$", b"ListBook"), None)
  assert_eq(find("B(?C1)o(?C'hello')ok", b"Book"), Some((0, 4)))
}

///|
test "script runs intersect scripts and keep one decimal digit set" {
  for value in ["漢カナあ", "書42", "A.B", "한漢", "漢ㄅ", "A\u0301"] {
    assert_eq(
      find("(*UTF)^(*sr:.+)$", @utf8.encode(value)),
      Some((0, @utf8.encode(value).length())),
    )
  }
  for value in ["A字", "カ한", "AБ", "1２", "한ㄅ"] {
    assert_eq(find("(*UTF)^(*sr:.+)$", @utf8.encode(value)), None)
  }
  assert_eq(find("^(*sr:.+)k", b"Book"), Some((0, 4)))
  assert_eq(find("^(*asr:.+)k", b"Book"), None)
}

///|
test "references inside a substring retain access to the full capture" {
  assert_eq(find("(a)(a)(*scs:(1)\\2)", b"aa"), Some((0, 2)))
  assert_eq(find("(a)(A)(*scs:(1)(?i)\\2)", b"aA"), Some((0, 2)))
  assert_eq(find("(a)(b)(*scs:(1)\\2)", b"ab"), None)
}

///|
test "non-consuming comments, spaces and repeat modifiers" {
  assert_eq(find("A(?#label)+", b"AA"), Some((0, 2)))
  assert_eq(find("(?x)A + ?", b"AAA"), Some((0, 1)))
  assert_eq(find("\\x{ 41 }", b"A"), Some((0, 1)))
  assert_eq(find("(*ACCEPT)?foo", b"bar"), Some((0, 0)))
  for bad in ["{2}a", "a{3}{2}", "(?#incomplete"] {
    let valid = try {
      ignore(@rx.compile(bad))
      true
    } catch {
      _ => false
    }
    assert_false(valid)
  }
}
