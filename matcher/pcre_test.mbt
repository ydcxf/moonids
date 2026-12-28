///|
test "pcre rule with binary escapes and caseless flag" {
  assert_true(matches("pcre:\"/ab\\x00\\xff/i\";", b"\x00AB\x00\xff"))
  assert_false(matches("pcre:\"/ab\\x00\\xff/\";", b"\x00AB\x00\xff"))
}

///|
test "pcre relative retry and downstream content" {
  let rule = test_rule(
    "content:\"id=\"; pcre:\"/^[0-9]+/R\"; content:\";\"; within:1;",
  )
  let alerts = @matcher.Engine::from_rules([rule]).inspect(
    packet(b"id=x id=42;"),
  )
  assert_eq(alerts[0].matches, [
    { start: 5, end: 8, },
    { start: 8, end: 10, },
    { start: 10, end: 11, },
  ])
}

///|
test "positive pcre can establish a relative cursor" {
  assert_true(
    matches("pcre:\"/foo/\"; byte_test:1,=,42,0,relative;", b"foo!foo*"),
  )
}

///|
test "negated pcre uses the same selected buffer" {
  assert_true(matches("http.uri; pcre:!\"/other/\";", request()))
  assert_false(matches("http.uri; pcre:!\"/demo/\";", request()))
  assert_false(matches("http.stat_code; pcre:!\"/404/\";", request()))
}

///|
test "PCRE legacy HTTP request flags" {
  for
    regex in [
      "/demo/U", "/%64/I", "/local/H", "/Host/D", "/^POST$/M", "/^abc$/P", "/local/V",
      "/^example\\.test$/W", "/POST/B",
    ] {
    assert_true(matches("pcre:\"\{regex}\";", request()))
  }
}

///|
test "PCRE cookie and response flags" {
  let data = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=b\r\nContent-Length: 2\r\n\r\nhi"
  for regex in ["/^200$/S", "/^OK$/Y", "/^hi$/Q", "/^a=b$/C"] {
    assert_true(matches("pcre:\"\{regex}\";", data))
  }
}

///|
test "invalid combinations and invalid PCRE syntax rejected" {
  for
    opts in [
      "pcre:\"/a/R\";", "pcre:\"/a/UM\";", "pcre:\"/(/\";", "pcre:\"/[z-a]/\";",
      "pcre:\"/a/k\";", "http.uri; pcre:\"/foo/M\";",
    ] {
    assert_true(rejects(opts))
  }
}

///|
test "limit exhaustion of a negated regex is not a successful condition" {
  assert_false(matches("pcre:!\"/(?R)/\";", b"safe"))
}

///|
test "pattern capture supports escaped delimiters and inline punctuation" {
  assert_true(matches("pcre:\"/^a\\/b;c$/\";", b"a/b;c"))
}

///|
test "modifiers after PCRE still refer to the preceding literal" {
  let check = "content:\"A\"; pcre:\"/B/\"; nocase; fast_pattern;"
  assert_true(matches(check, b"aB"))
  assert_false(matches(check, b"ab"))
  let check = "content:\"a\"; pcre:\"/B/\"; distance:2;"
  assert_true(matches(check, b"--aB"))
  assert_false(matches(check, b"a--B"))
  assert_true(rejects("content:\"a\"; http.uri; pcre:\"/a/\"; nocase;"))
}

///|
test "PCRE A anchors at a retry offset and caret anchors at buffer start" {
  let check = "pcre:\"/A/A\"; content:\"B\"; within:1;"
  assert_true(matches(check, b"AAB"))
  assert_false(matches(check, b"ACAB"))
  assert_false(matches("pcre:\"/^A/\"; content:\"B\"; within:1;", b"AAB"))
}

///|
test "the HTTP response Q flag shares file_data's relative cursor" {
  let check = "file_data; content:\"abc\"; pcre:\"/^def/QR\";"
  assert_true(
    matches(check, b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabcdef"),
  )
  assert_false(
    matches(check, b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabcxxxdef"),
  )
  assert_true(rejects("file.data; pcre:\"/x/U\";"))
}

///|
test "POSIX digits in a Suricata catalog rule" {
  let rule = "pcre:\"/^Book[[:digit:]]+$/\";"
  assert_true(matches(rule, b"Book42"))
  assert_false(matches(rule, b"BookXY"))
}

///|
test "Unicode property checks run through the Suricata option scanner" {
  let rule = "pcre:\"/^Book\\p{L}+$/\";"
  assert_true(matches(rule, b"BookX"))
  assert_false(matches(rule, b"Book2"))
}
