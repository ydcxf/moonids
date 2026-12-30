///|
test "captures distinguish empty, trailing unset and multi-byte groups" {
  let p = @rx.compile("(*UTF)(?<title>书)(?<empty>)(?<extra>7)?")
  guard p.search_captures(@utf8.encode("A书")) is Some(hit) else {
    fail("missing match")
  }
  assert_eq(hit.to_array(), [Some((1, 4)), Some((1, 4)), Some((4, 4)), None])
  assert_eq(hit.named("title"), Some((1, 4)))
  assert_eq(hit.named("empty"), Some((4, 4)))
  assert_eq(hit.named("missing"), None)
  assert_eq(hit.get(-1), None)
  assert_eq(hit.get(4), None)
  let copy = hit.to_array()
  copy[0] = None
  assert_eq(hit.get(0), Some((1, 4)))
  assert_true(p.search_captures(b"Book") is None)
}

///|
test "names follow the winning alternative and reset affects only group zero" {
  let p = @rx.compile("(?J)^(?:(?<t>Book)|(?<t>List))\\K(?<n>[0-9]+)$")
  guard p.search_captures(b"List42") is Some(hit) else { fail("missing match") }
  assert_eq(hit.named("t"), Some((0, 4)))
  assert_eq(hit.get(1), None)
  assert_eq(hit.get(2), Some((0, 4)))
  assert_eq(hit.get(0), Some((4, 6)))
  assert_eq(hit.named("n"), Some((4, 6)))
}

///|
test "marks propagate on success while failed paths restore earlier labels" {
  for
    p in [
      "B(*MARK:first)(?>o(*:last))ok", "B(*MARK:first)(?=o(*:last))ook", "B(*PRUNE:last)ook",
      "B(*THEN:last)ook", "Book(*ACCEPT:last)",
    ] {
    guard @rx.compile(p).search_captures(b"Book") is Some(hit) else {
      fail("no match")
    }
    assert_eq(hit.mark(), Some("last"))
  }
  let p = @rx.compile("B(*MARK:first)(?:o(*:lost)X|ook)")
  guard p.search_captures(b"Book") is Some(hit) else { fail("no fallback") }
  assert_eq(hit.mark(), Some("first"))
  assert_eq(find("B(*MARK:x)(?>o(*SKIP:x)X)|Book", b"Book"), None)
  assert_eq(find("B(*MARK:x)(?=o(*SKIP:x)X)|Book", b"Book"), None)
  assert_eq(find("B(?>o(*MARK:y))o(*SKIP:y)X|Book", b"Book"), Some((0, 4)))
}
