///|
test "an explicit callout sees captured groups, marks and UTF-8 offsets" {
  let p = @rx.compile("(*UTF)^(?<title>书)(*MARK:shelf)(?C'书')架$")
  let seen = []
  let hit = p.search_captures(@utf8.encode("书架"), callout=fn(c) {
    seen.push(c)
    0
  })
  assert_true(hit is Some(_))
  guard seen is [c] else { fail("expected one callout") }
  assert_eq(c.text, Some("书"))
  assert_eq(c.number, 0)
  assert_eq(c.start_match, 0)
  assert_eq(c.current_position, 3)
  assert_eq(
    c.pattern_position,
    @utf8.encode("(*UTF)^(?<title>书)(*MARK:shelf)(?C'书')").length(),
  )
  assert_eq(c.captures.named("title"), Some((0, 3)))
  assert_eq(c.captures.get(0), None)
  assert_eq(c.captures.mark(), Some("shelf"))
}

///|
test "the host may reject a path or abort the whole search" {
  let p = @rx.compile("^Bo(?C7)ok$|^Bo")
  guard p.search_captures(b"Book", callout=fn(_) { 1 }) is Some(hit) else {
    fail("missing fallback")
  }
  assert_eq(hit.get(0), Some((0, 2)))
  assert_eq(p.search(b"Book"), Some((0, 4)))
  let aborted = try {
    ignore(p.search_captures(b"Book", callout=fn(_) { -37 }))
    false
  } catch {
    @rx.CalloutAborted(-37) => true
    _ => false
  }
  assert_true(aborted)
  assert_eq(p.search(b"Book"), Some((0, 4)))
}

///|
test "callouts retain the search attempt across resets and nested matchers" {
  let p = @rx.compile("B\\K(?=o(?C1))o(?C'it''s')ok")
  let seen = []
  ignore(
    p.search_captures(b"..Book", from=1, callout=fn(c) {
      seen.push((c.number, c.text, c.start_match, c.current_position))
      0
    }),
  )
  assert_eq(seen, [(1, None, 2, 4), (0, Some("it's"), 2, 4)])
  assert_true(invalid("(?C1)+Book"))
  assert_true(invalid("(?C256)Book"))
}

///|
test "a rejected conditional callout cannot select the false branch" {
  let p = @rx.compile("^(?(?C1)(?=B)Book|List)$")
  assert_true(p.search_captures(b"List", callout=fn(_) { 1 }) is None)
  assert_eq(p.search(b"List"), Some((0, 4)))
}
