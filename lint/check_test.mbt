///|
fn examine(options : String) -> @lint.Report {
  @lint.check(
    "alert tcp any any -> any any (\{options})",
    @rules.Variables::empty(),
  )
}

///|
test "duplicate SID refers to first declaration" {
  let source = "alert tcp any any -> any any (sid:3;)\nalert tcp any any -> any any (sid:3;)"
  let report = @lint.check(source, @rules.Variables::empty())
  assert_false(report.can_run(skip_unsupported=true))
  assert_eq(report.issues[1].location.line, 2)
  assert_eq(
    report.issues[1].message,
    "duplicate sid 3; first declared on line 1",
  )
}

///|
test "repeat SID keyword is an error" {
  assert_false(examine("sid:3; sid:4;").can_run())
}

///|
test "missing SID is an error" {
  assert_false(examine("msg:\"Example\";").can_run())
}

///|
test "zero SID is an error" {
  assert_false(examine("sid:0;").can_run())
}

///|
test "SID overflow is an error" {
  assert_false(examine("sid:4294967296;").can_run())
}

///|
test "modifier before content is an error" {
  let report = examine("sid:3; nocase; content:\"Hi\";")
  assert_false(report.can_run())
  assert_eq(report.issues[0].message, "'nocase' must follow content")
}

///|
test "repeated modifier is an error" {
  assert_false(examine("sid:3; content:\"Hi\"; depth:2; depth:3;").can_run())
}

///|
test "a first content cannot use distance" {
  assert_false(examine("sid:3; content:\"Hi\"; distance:0;").can_run())
}

///|
test "a fixed depth must fit the pattern length" {
  assert_false(examine("sid:3; content:\"Hi\"; depth:1;").can_run())
}

///|
test "within must fit the pattern length" {
  assert_false(
    examine("sid:3; content:\"Hi\"; content:\"there\"; within:4;").can_run(),
  )
}

///|
test "absolute and relative modifiers conflict" {
  assert_false(
    examine("sid:3; content:\"Hi\"; content:\"there\"; within:5; offset:2;").can_run(),
  )
}

///|
test "only one explicit fast pattern per rule" {
  assert_false(
    examine(
      "sid:3; content:\"Hi\"; fast_pattern; content:\"ok\"; fast_pattern;",
    ).can_run(),
  )
}

///|
test "no pattern produces a nonfatal warning" {
  let report = examine("sid:3;")
  assert_true(report.can_run())
  assert_true(report.issues[0].level is Warning)
}

///|
test "unsupported keywords can be skipped with an explicit option" {
  let report = examine("sid:3; http.uri; content:\"/demo\";")
  assert_false(report.can_run())
  assert_true(report.can_run(skip_unsupported=true))
  assert_eq(report.compiled.length(), 0)
  assert_true(report.issues[0].level is Unsupported)
}

///|
test "negated content is reported as an unsupported variant" {
  let report = examine("sid:3; content:!\"Hi\";")
  assert_true(report.issues[0].level is Unsupported)
  assert_eq(report.issues[0].message, "unsupported keyword 'content:negated'")
}

///|
test "inventory counts shared and unsupported features separately" {
  let source = "alert http $HOME_NET any -> any 80 (http.uri; content:\"/demo\"; sid:1;)\nalert tcp any any -> any any (content:!\"demo\"; sid:2;)\ninvalid rule"
  let report = @lint.inventory(source)
  assert_eq(report.parsed_count, 2)
  assert_eq(report.syntax_errors.length(), 1)
  assert_eq(report.supported_keywords.get("sid"), Some(2))
  assert_eq(report.supported_keywords.get("content"), Some(1))
  assert_eq(report.unsupported_keywords.get("http.uri"), Some(1))
  assert_eq(report.unsupported_keywords.get("content:negated"), Some(1))
  assert_eq(report.unsupported_protocols.get("http"), Some(1))
  assert_eq(report.rules_using_unsupported_features, 2)
}
