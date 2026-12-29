///|
test "explicit failure, success and control of backtracking" {
  assert_eq(find("Book(*FAIL)|oo", b"Book"), Some((1, 3)))
  assert_eq(find("Book(*SKIP)(*F)|oo", b"Book foo"), Some((6, 8)))
  assert_eq(find("Bo(*MARK:m)ok(*SKIP:m)(*F)|o", b"Book"), Some((2, 3)))
  assert_eq(find("B(*:m)ook(*SKIP:n)(*F)|B", b"Book"), Some((0, 1)))
  assert_eq(find("B(*COMMIT)x|o", b"Book"), None)
  assert_eq(find("B(*PRUNE)x|B|o", b"Book"), Some((1, 2)))
  assert_eq(find("(?:B(*THEN)x|Book)", b"Book"), Some((0, 4)))
  assert_eq(find("Bo(*ACCEPT)X", b"Book"), Some((0, 2)))
}

///|
test "ACCEPT escapes atomic groups and keeps the actual match span" {
  assert_eq(find("^(?>Book(*ACCEPT))Z$", b"Book"), Some((0, 4)))
  assert_eq(find("^(?>Book(*ACCEPT))Z$", b"List"), None)
  assert_eq(find("^(?>B(?>oo(*ACCEPT))X)Z$", b"Book"), Some((0, 3)))
  assert_eq(find("^B\\K(?>oo(*ACCEPT))Z$", b"Book"), Some((1, 3)))
  assert_eq(find("^(?:Book(*ACCEPT))++Z$", b"Book"), Some((0, 4)))
  assert_eq(find("^(?>Book)Z$", b"Book"), None)
}

///|
test "ACCEPT closes captures but does not escape assertions" {
  assert_eq(find("^(?=((?>Bo(*ACCEPT))X))\\1ok$", b"Book"), Some((0, 4)))
  assert_eq(find("^(?=(?>Book(*ACCEPT))X)Z$", b"Book"), None)
  assert_eq(find("^(?!(?>Book(*ACCEPT))X)Book$", b"Book"), None)
  assert_eq(find("^(?*(?>Bo(*ACCEPT))X)ok$", b"Book"), None)
}

///|
test "ACCEPT cuts only alternatives inside the current assertion or call" {
  assert_eq(find("^(?*(B|Bo)(*ACCEPT))\\1ok$", b"Book"), None)
  assert_eq(find("^(?*(B|Bo)(*ACCEPT))\\1ok$|^Book", b"Book"), Some((0, 4)))
  let definition = "^(?(DEFINE)(?<part>(?>Bo(*ACCEPT))X))(?&part)"
  assert_eq(find(definition + "ok$", b"Book"), Some((0, 4)))
  assert_eq(find(definition + "Z$", b"Book"), None)
  let call = "^(?(DEFINE)(?<part>(B|Bo)(*ACCEPT)X))(?&part)ok$"
  assert_eq(find(call, b"Book"), None)
  assert_eq(find(call + "|^Book", b"Book"), Some((0, 4)))
}
