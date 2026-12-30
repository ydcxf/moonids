///|
test "relative and forward links and branch reset numbering" {
  assert_eq(
    find("^(?|(Book)|(List))-(\\g{-2})\\2$", b"List-ListList"),
    Some((0, 13)),
  )
  assert_eq(find("(?+1)([A-Z])(?-1)", b"ABC"), Some((0, 3)))
  assert_eq(find("^(?<item>B.)\\g<item>\\k'item'$", b"BaBbBa"), Some((0, 6)))
  assert_eq(
    find("(?J)^(?:(?<t>Book)|(?<t>List))\\k<t>$", b"ListList"),
    Some((0, 8)),
  )
  assert_eq(find("(?n)^(a)(?<tag>b)\\1$", b"abb"), Some((0, 3)))
}

///|
test "assertion, name, recursion, version and definition conditions" {
  assert_eq(find("^(?(?=(Book))\\1|List)$", b"Book"), Some((0, 4)))
  assert_eq(find("^(?(?<=t)X|Y)$", b"Y"), Some((0, 1)))
  assert_eq(find("^(?<t>B)?(?(<t>)ook|ist)$", b"Book"), Some((0, 4)))
  assert_eq(find("^(?(DEFINE)(?<tag>[A-Z]+))(?&tag)$", b"LIST"), Some((0, 4)))
  assert_eq(find("^(?<t>(?(R&t)B|A(?&t)))$", b"AB"), Some((0, 2)))
  assert_eq(find("^(?(VERSION>=10.45)Book|List)$", b"Book"), Some((0, 4)))
  assert_eq(find("(?i)(?#catalog)bo(?^:ok)", b"BOOK"), None)
  assert_eq(find("(?U)o+", b"Book"), Some((1, 2)))
}

///|
test "recursion conditions see the current call through a nested matcher" {
  let patterns = [
    "^(?(DEFINE)(?<word>(?>(?(R)Book|List))))(?&word)$", "^(?(DEFINE)(?<word>(?=(?(R)Book|List))[A-Za-z]+))(?&word)$",
    "^(?(DEFINE)(?<word>(?(R)Book|List)))(?&word)$", "^(?(DEFINE)(?<word>(?>(?(R&word)Book|List))))(?&word)$",
    "^(?(DEFINE)(?<word>(?!(?(R)List|Book))Book))(?&word)$", "^(?(DEFINE)(?<outer>(?>(?&inner)(?(R&outer)k|Z)))(?<inner>(?>(?(R&inner)Boo|Foo))))(?&outer)(?(R)z|)$",
    "^(?<label>Book)(?(DEFINE)(?<word>(*scs:(<label>)(?(R)Book|List))))(?&word)$",
  ]
  for pattern in patterns {
    assert_eq(find(pattern, b"Book"), Some((0, 4)))
    assert_eq(find(pattern, b"List"), None)
  }
}

///|
test "an assertion condition keeps the subroutine identity" {
  let rule = "^(?(DEFINE)(?<word>(?(?=(?(R)Book|List))Book|List)))(?&word)$"
  assert_eq(find(rule, b"Book"), Some((0, 4)))
  assert_eq(find(rule, b"List"), Some((0, 4)))
}
