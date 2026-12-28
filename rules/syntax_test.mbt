///|
test "plain rule" {
  let result = @rules.parse("alert tcp any any -> any any (sid:1;)")
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "comments only" {
  let result = @rules.parse("  # hi\n\t# rule")
  assert_eq(result.rules.length(), 0)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "empty source" {
  let result = @rules.parse("")
  assert_eq(result.rules.length(), 0)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "with trailing comment" {
  let result = @rules.parse("alert tcp any any -> any any (sid:1;) # comment")
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "CRLF and indentation" {
  let result = @rules.parse(
    "# sample\r\n\talert tcp any any -> any any (sid:1;)\r\n",
  )
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "UTF-8 BOM" {
  let result = @rules.parse("\u{feff}alert tcp any any -> any any (sid:1;)")
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "skips disabled signatures" {
  let result = @rules.parse(
    "# alert tcp any any -> any any (sid:1;)\nalert tcp any any -> any any (sid:1;)",
  )
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "continuation with indentation" {
  let result = @rules.parse("alert tcp any any -> any any (\\\n   sid:1;)")
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "continuation with CRLF" {
  let result = @rules.parse("alert tcp any any -> any any (\\ \r\n   sid:1;)")
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "unterminated continuation" {
  let result = @rules.parse("alert tcp any any -> any any (sid:1;)\\\n")
  assert_eq(result.rules.length(), 0)
  assert_eq(result.diagnostics.length(), 1)
}

///|
test "trailing text" {
  let result = @rules.parse("alert tcp any any -> any any (sid:1;) unexpected")
  assert_eq(result.rules.length(), 0)
  assert_eq(result.diagnostics.length(), 1)
}

///|
test "invalid direction" {
  let result = @rules.parse("alert tcp any any <- any any (sid:1;)")
  assert_eq(result.rules.length(), 0)
  assert_eq(result.diagnostics.length(), 1)
}

///|
test "missing opening parenthesis" {
  let result = @rules.parse("alert tcp any any -> any any sid:1;)")
  assert_eq(result.rules.length(), 0)
  assert_eq(result.diagnostics.length(), 1)
}

///|
test "missing closing parenthesis" {
  let result = @rules.parse("alert tcp any any -> any any (sid:1;")
  assert_eq(result.rules.length(), 0)
  assert_eq(result.diagnostics.length(), 1)
}

///|
test "missing option separator" {
  let result = @rules.parse("alert tcp any any -> any any (sid:1)")
  assert_eq(result.rules.length(), 0)
  assert_eq(result.diagnostics.length(), 1)
}

///|
test "empty keyword value" {
  let result = @rules.parse("alert tcp any any -> any any (sid:;)")
  assert_eq(result.rules.length(), 0)
  assert_eq(result.diagnostics.length(), 1)
}

///|
test "unterminated header list" {
  let result = @rules.parse("alert tcp [127.0.0.1 any -> any any (sid:1;)")
  assert_eq(result.rules.length(), 0)
  assert_eq(result.diagnostics.length(), 1)
}

///|
test "unexpected bracket" {
  let result = @rules.parse("alert tcp 127.0.0.1] any -> any any (sid:1;)")
  assert_eq(result.rules.length(), 0)
  assert_eq(result.diagnostics.length(), 1)
}

///|
test "quoted delimiters" {
  let result = @rules.parse(
    "alert tcp any any -> any any (msg:\"hi; # (test)\"; sid:1;)",
  )
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "escaped quote" {
  let result = @rules.parse(
    "alert tcp any any -> any any (msg:\"A\\\";B\"; sid:1;)",
  )
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "recovers after invalid rule" {
  let result = @rules.parse("bad\nalert tcp any any -> any any (sid:1;)")
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 1)
}

///|
test "nested spaced header lists" {
  let result = @rules.parse(
    "alert tcp [192.0.2.0/24, ![192.0.2.1,192.0.2.2]] [80, 81:90] <> any any (sid:1;)",
  )
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "preserves unsupported keywords" {
  let result = @rules.parse(
    "alert http $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (http.uri; sid:1;)",
  )
  assert_eq(result.rules.length(), 1)
  assert_eq(result.diagnostics.length(), 0)
}

///|
test "error reports the physical continuation line and column" {
  let source = "# example\nalert tcp any any -> any any (\\\n  sid:1;\n"
  let report = @rules.parse(source)
  assert_eq(report.diagnostics[0].location.line, 3)
  assert_eq(report.diagnostics[0].location.column, 9)
}

///|
test "preserves value and header spans" {
  let source = "alert tcp $HOME_NET any <> any 80 (msg:\"hello; world\"; sid:1;)"
  let rule = @rules.parse(source).rules[0]
  assert_eq(rule.header.src_ip.text, "$HOME_NET")
  assert_true(rule.header.direction is Both)
  guard rule.keywords[0].value is Some(value) else { fail("missing message") }
  assert_eq(value.location.column, 40)
  assert_eq(@rules.decode_quoted(value), "hello; world")
}

///|
test "unquoted metadata can contain balanced parentheses" {
  let source = "alert tcp any any -> any any (metadata:tag demo_(example); sid:1;)"
  let report = @rules.parse(source)
  assert_eq(report.diagnostics.length(), 0)
  guard report.rules[0].keywords[0].value is Some(value) else {
    fail("missing metadata")
  }
  assert_eq(value.text, "tag demo_(example)")
}

///|
test "unbalanced parentheses in metadata produce a diagnostic" {
  let source = "alert tcp any any -> any any (metadata:tag demo_(example; sid:1;)"
  let report = @rules.parse(source)
  assert_eq(report.diagnostics.length(), 1)
  assert_eq(report.rules.length(), 0)
}

///|
test "slash-delimited regex remains opaque to the rule scanner" {
  let source =
    #|alert tcp any any -> any any (pcre:"/report(")?\/demo/i"; sid:1;)
  let report = @rules.parse(source)
  assert_eq(report.rules.length(), 1)
  assert_eq(report.diagnostics.length(), 0)
  assert_eq(report.rules[0].keywords[0].name, "pcre")
}

///|
test "unterminated slash-delimited regex reports the option" {
  let source =
    #|alert tcp any any -> any any (pcre:"/report"; sid:1;)
  let report = @rules.parse(source)
  assert_eq(report.diagnostics.length(), 1)
  assert_eq(report.diagnostics[0].message, "unterminated slash-delimited regex")
}

///|
test "a reference can contain a closing parenthesis in the URL" {
  let input = "alert tcp any any -> any any (reference:url,docs.example.test/item/); sid:7;)"
  let result = @rules.parse(input)
  assert_eq(result.diagnostics.length(), 0)
  guard result.rules is [rule] && rule.keywords[0].value is Some(value) else {
    fail("missing reference")
  }
  assert_eq(value.text, "url,docs.example.test/item/)")
  assert_eq(rule.keywords[1].name, "sid")
}

///|
test "reference still requires a semicolon and rule terminator" {
  let result = @rules.parse(
    "alert tcp any any -> any any (sid:7;reference:url,example.test)",
  )
  assert_eq(result.diagnostics.length(), 1)
}
