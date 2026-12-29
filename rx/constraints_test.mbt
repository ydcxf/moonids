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
