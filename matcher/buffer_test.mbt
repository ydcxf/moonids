///|
fn matches(options : String, data : Bytes) -> Bool raise {
  let e = @matcher.Engine::from_rules([test_rule(options)])
  !e.inspect(packet(data)).is_empty()
}

///|
fn rejects(options : String) -> Bool {
  ignore(compiled("alert tcp any any -> any any (sid:7; \{options})")) catch {
    _ => return true
  }
  false
}

///|
fn request() -> Bytes {
  b"POST /%64emo HTTP/1.1\r\nHost: Example.test\r\nUser-Agent: local\r\nContent-Length: 3\r\n\r\nabc"
}

///|
test "multi-buffer offsets are local and preserved in rule order" {
  let e = @matcher.Engine::from_rules([
    test_rule(
      "http.method; content:\"POST\"; http.uri; content:\"/demo\"; http.request_body; content:\"bc\";",
    ),
  ])
  let f = e.inspect_event(packet(request()).decode())[0]
  assert_eq(f.buffers, ["http.method", "http.uri", "http.request_body"])
  assert_eq(f.alert.matches, [
    { start: 0, end: 4, },
    { start: 0, end: 5, },
    { start: 1, end: 3, },
  ])
}

///|
test "normalized host prefilter does not require a raw lowercase literal" {
  assert_true(
    matches("http.host; content:\"example.test\"; fast_pattern;", request()),
  )
  assert_false(matches("http.host.raw; content:\"example.test\";", request()))
}

///|
test "raw URI preserves percent escapes" {
  assert_true(matches("http.uri.raw; content:\"%64\";", request()))
  assert_false(matches("http.uri; content:\"%64\";", request()))
}

///|
test "legacy HTTP content modifier only redirects its own literal" {
  assert_true(
    matches("content:\"/demo\"; http_uri; content:\"Host\";", request()),
  )
  assert_true(matches("content:\"LOCAL\"; nocase; http_user_agent;", request()))
}

///|
test "pkt_data restores the original payload" {
  assert_true(
    matches(
      "http.uri; content:\"/demo\"; pkt_data; content:\"POST\"; startswith;",
      request(),
    ),
  )
}

///|
test "negative literal without a positive prefilter is evaluated" {
  assert_true(matches("content:!\"blue\";", b"green"))
  assert_false(matches("content:!\"blue\"; nocase;", b"BLUE"))
}

///|
test "absent buffer never satisfies a negative content" {
  assert_false(matches("http.stat_code; content:!\"404\";", request()))
}

///|
test "negated relative window tries a later viable predecessor" {
  let e = @matcher.Engine::from_rules([
    test_rule("content:\"A\"; content:!\"B\"; within:1;"),
  ])
  let f = e.inspect(packet(b"ABAC"))[0]
  assert_eq(f.matches, [{ start: 2, end: 3, }])
}

///|
test "negated content does not advance the cursor" {
  assert_true(
    matches(
      "content:\"A\"; content:!\"B\"; within:1; content:\"C\"; distance:0; within:1;",
      b"AC",
    ),
  )
}

///|
test "endswith and startswith both apply to the same content" {
  let opts = "content:\"abc\"; startswith; endswith;"
  assert_true(matches(opts, b"abc"))
  assert_false(matches(opts, b"xabc"))
  assert_false(matches(opts, b"abcx"))
}

///|
test "negative suffix only excludes the final position" {
  assert_true(matches("content:!\"abc\"; endswith;", b"abc."))
  assert_false(matches("content:!\"abc\"; endswith;", b".abc"))
}

///|
test "sliced fast pattern always verifies the full literal" {
  let options = "content:\"12345\"; fast_pattern:1,3;"
  guard test_rule(options).fast_pattern(3) is Some(p) else {
    fail("missing pattern")
  }
  assert_eq(p.bytes, b"234")
  assert_false(matches(options, b"234"))
  assert_true(matches(options, b"12345"))
}

///|
test "fast_pattern only and rawbytes select a payload literal" {
  assert_true(
    matches("content:\"POST\"; rawbytes; fast_pattern:only;", request()),
  )
}

///|
test "malformed slices, empty and negated prefilters rejected" {
  for
    opts in [
      "content:\"a\"; fast_pattern:0,0;", "content:\"a\"; fast_pattern:1,1;", "content:\"a\"; fast_pattern:-1,1;",
      "content:!\"a\"; fast_pattern;",
    ] {
    assert_true(rejects(opts))
  }
}

///|
test "a new buffer starts relative content at zero" {
  let parts = "http.method; content:\"POST\"; http.uri; content:\"/\"; distance:0; within:1;"
  assert_true(matches(parts, request()))
  assert_false(
    matches(
      "http.method; content:\"POST\"; http.uri; content:\"/\"; distance:1;",
      request(),
    ),
  )
}

///|
test "suffix must also fit inside depth" {
  assert_true(matches("content:\"abc\"; depth:3; endswith;", b"abc"))
  assert_false(matches("content:\"abc\"; depth:3; endswith;", b"abcd"))
  assert_false(matches("content:\"abc\"; depth:3; endswith;", b"xabc"))
}

///|
test "non-consuming predicates retain the most recent literal for modifiers" {
  assert_true(
    matches("http.uri; content:\"/demo\"; bsize:5; fast_pattern;", request()),
  )
  assert_true(matches("content:\"abc\"; isdataat:!1,relative; nocase;", b"ABC"))
  assert_true(rejects("content:\"abc\"; nocase; bsize:3; nocase;"))
  assert_true(rejects("content:\"abc\"; http.uri; bsize:5; fast_pattern;"))
}

///|
test "HTTP pcre R can start at a fresh buffer" {
  assert_true(matches("http.uri; pcre:\"/^\\/demo/R\";", request()))
}

///|
test "misplaced buffer and literal modifiers rejected" {
  for
    opts in [
      "http.uri;", "http.uri; http.method; content:\"a\";", "http_uri;", "content:\"a\"; http_uri; http_method;",
      "http.uri; nocase;", "http.uri; content:\"a\"; rawbytes;", "content:\"a\"; startswith; offset:1;",
      "content:\"a\"; startswith; startswith;",
    ] {
    assert_true(rejects(opts))
  }
}

///|
test "explicit DNS selectors can match distinct questions" {
  let event = packet(b"").decode()
  event.buffers["dns.query"] = b"one.test"
  event.alternatives["dns.query"] = [b"two.test"]
  let e = @matcher.Engine::from_rules([
    test_rule("dns.query; content:\"one\"; dns.query; content:\"two\";"),
    test_rule("dns.query; content:\"one\"; content:\"two\";"),
  ])
  assert_eq(e.inspect_event(event).length(), 1)
}

///|
test "SNI and JA4 buffers may come from an external decoder" {
  let event = packet(b"").decode()
  event.buffers["tls.sni"] = b"example.test"
  event.buffers["ja4.hash"] = b"t13d"
  let e = @matcher.Engine::from_rules([
    test_rule(
      "tls.sni; content:\"EXAMPLE\"; nocase; ja4.hash; content:\"t13\";",
    ),
  ])
  assert_eq(e.inspect_event(event).length(), 1)
}

///|
test "old HTTP field names select the following contents, unlike http_uri" {
  let data = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Type: text/plain\r\nContent-Length: 1\r\nAccept: text/plain\r\nAccept-Language: en\r\nAccept-Encoding: gzip\r\nConnection: close\r\nReferer: book\r\n\r\nA"
  for
    (name, value) in [
      ("http_protocol", "HTTP/1.1"),
      ("http_header_names", "|0d 0a|Host|0d 0a|"),
      ("http_content_len", "1"),
      ("http_content_type", "text/plain"),
      ("http_accept", "text/plain"),
      ("http_accept_lang", "en"),
      ("http_accept_enc", "gzip"),
      ("http_connection", "close"),
      ("http_referer", "book"),
    ] {
    assert_true(matches("\{name}; content:\"\{value}\";", data))
    assert_true(rejects("content:\"x\"; \{name};"))
  }
}
