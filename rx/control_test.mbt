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
