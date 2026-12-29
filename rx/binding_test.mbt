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
