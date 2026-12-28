///|
test "dotprefix prefilter sees the transformed name at the apex and below" {
  let e = @matcher.Engine::from_rules([
    test_rule("dns.query; dotprefix; content:\".books.test\"; endswith;"),
  ])
  let event = packet(b"").decode()
  for name in [b"books.test", b"www.books.test"] {
    event.buffers["dns.query"] = name
    let found = e.inspect_event(event)
    assert_eq(found.length(), 1)
    assert_eq(found[0].buffers, ["dns.query|dotprefix"])
    assert_eq(event.buffer("dns.query"), Some(name))
  }
  event.buffers["dns.query"] = b"notbooks.test"
  assert_true(e.inspect_event(event).is_empty())
}

///|
test "chains operate in order on all buffer instances" {
  let event = packet(b"").decode()
  event.buffers["dns.query"] = b"other.test"
  event.alternatives["dns.query"] = [b"BOOKS.test"]
  let e = @matcher.Engine::from_rules([
    test_rule(
      "dns.query; dotprefix; to_lowercase; content:\".books.test\"; startswith;",
    ),
  ])
  let f = e.inspect_event(event)[0]
  assert_eq(f.instances, [1])
  assert_eq(event.values(f.buffers[0])[1], b".books.test")
}

///|
test "header_lowercase changes field names only" {
  assert_true(
    matches(
      "http.header; header_lowercase; content:\"host: Example.test\";",
      request(),
    ),
  )
  assert_false(
    matches(
      "http.header; header_lowercase; content:\"host: example.test\";",
      request(),
    ),
  )
}

///|
test "URL decoding, compression and uppercasing" {
  let data = b"GET /a%20++b HTTP/1.1\r\n\r\n"
  assert_true(
    matches(
      "http.uri.raw; url_decode; compress_whitespace; to_uppercase; content:\"/A B\";",
      data,
    ),
  )
}

///|
test "strip_whitespace on binary-safe body" {
  assert_true(
    matches(
      "http.request_body; strip_whitespace; content:\"AB\";", b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nA \t B",
    ),
  )
}

///|
test "digest transforms return raw bytes" {
  let e = request()
  for pair in [("to_md5", "16"), ("to_sha1", "20"), ("to_sha256", "32")] {
    assert_true(matches("http.method; \{pair.0}; bsize:\{pair.1};", e))
  }
}

///|
test "transforms require a selector before the first condition" {
  for
    opt in [
      "dotprefix; content:\"a\";", "http.uri; content:\"a\"; to_lowercase;", "http.uri; dotprefix;",
      "http.uri; dotprefix:bad; content:\"a\";",
    ] {
    assert_true(rejects(opt))
  }
}

///|
test "a later transform starts a new view without changing earlier checks" {
  let data = b"GET / HTTP/1.1\r\nHost: books.test\r\n\r\n"
  assert_true(
    matches(
      "http.host; bsize:10; dotprefix; content:\".books.test\"; startswith;", data,
    ),
  )
  assert_false(
    matches(
      "http.host; bsize:11; dotprefix; content:\".books.test\"; startswith;", data,
    ),
  )
  assert_true(
    matches(
      "http.host; content:\"books\"; startswith; dotprefix; content:\".books\"; startswith;",
      data,
    ),
  )
  assert_false(
    matches(
      "http.host; content:\".books\"; startswith; dotprefix; content:\".books\"; startswith;",
      data,
    ),
  )
}
