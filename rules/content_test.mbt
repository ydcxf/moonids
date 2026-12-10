///|
test "content: ASCII" {
  let token : @rules.Token = {
    text: "\"report\"",
    location: { line: 1, column: 1, },
  }
  let expected : Bytes = [114, 101, 112, 111, 114, 116]
  assert_eq(@rules.decode_content(token), expected)
}

///|
test "content: mixed content" {
  let token : @rules.Token = {
    text: "\"GET|20|/demo|0d 0A|\"",
    location: { line: 1, column: 1, },
  }
  let expected : Bytes = [71, 69, 84, 32, 47, 100, 101, 109, 111, 13, 10]
  assert_eq(@rules.decode_content(token), expected)
}

///|
test "content: binary bytes" {
  let token : @rules.Token = {
    text: "\"|00 ff 80|\"",
    location: { line: 1, column: 1, },
  }
  let expected : Bytes = [0, 255, 128]
  assert_eq(@rules.decode_content(token), expected)
}

///|
test "content: adjacent hex octets" {
  let token : @rules.Token = {
    text: "\"|414243|\"",
    location: { line: 1, column: 1, },
  }
  let expected : Bytes = [65, 66, 67]
  assert_eq(@rules.decode_content(token), expected)
}

///|
test "content: uppercase hex" {
  let token : @rules.Token = {
    text: "\"|AB|\"",
    location: { line: 1, column: 1, },
  }
  let expected : Bytes = [171]
  assert_eq(@rules.decode_content(token), expected)
}

///|
test "content: hex tabs" {
  let token : @rules.Token = {
    text: "\"|41\t42|\"",
    location: { line: 1, column: 1, },
  }
  let expected : Bytes = [65, 66]
  assert_eq(@rules.decode_content(token), expected)
}

///|
test "content: UTF-8 text" {
  let token : @rules.Token = {
    text: "\"月\"",
    location: { line: 1, column: 1, },
  }
  let expected : Bytes = [230, 156, 136]
  assert_eq(@rules.decode_content(token), expected)
}

///|
test "content: escaped punctuation" {
  let token : @rules.Token = {
    text: "\"\\;\\:\\|\\\\\\\"\"",
    location: { line: 1, column: 1, },
  }
  let expected : Bytes = [59, 58, 124, 92, 34]
  assert_eq(@rules.decode_content(token), expected)
}

///|
test "content: adjacent hex blocks" {
  let token : @rules.Token = {
    text: "\"|41||42|\"",
    location: { line: 1, column: 1, },
  }
  let expected : Bytes = [65, 66]
  assert_eq(@rules.decode_content(token), expected)
}

///|
test "content: empty" {
  let token : @rules.Token = {
    text: "\"\"",
    location: { line: 1, column: 1, },
  }
  let decoded = Some(@rules.decode_content(token)) catch { _ => None }
  assert_true(decoded is None)
}

///|
test "content: unquoted" {
  let token : @rules.Token = { text: "abc", location: { line: 1, column: 1, }, }
  let decoded = Some(@rules.decode_content(token)) catch { _ => None }
  assert_true(decoded is None)
}

///|
test "content: unclosed quote" {
  let token : @rules.Token = {
    text: "\"abc",
    location: { line: 1, column: 1, },
  }
  let decoded = Some(@rules.decode_content(token)) catch { _ => None }
  assert_true(decoded is None)
}

///|
test "content: empty hex" {
  let token : @rules.Token = {
    text: "\"||\"",
    location: { line: 1, column: 1, },
  }
  let decoded = Some(@rules.decode_content(token)) catch { _ => None }
  assert_true(decoded is None)
}

///|
test "content: odd hex" {
  let token : @rules.Token = {
    text: "\"|0|\"",
    location: { line: 1, column: 1, },
  }
  let decoded = Some(@rules.decode_content(token)) catch { _ => None }
  assert_true(decoded is None)
}

///|
test "content: invalid hex" {
  let token : @rules.Token = {
    text: "\"|zz|\"",
    location: { line: 1, column: 1, },
  }
  let decoded = Some(@rules.decode_content(token)) catch { _ => None }
  assert_true(decoded is None)
}

///|
test "content: unterminated hex" {
  let token : @rules.Token = {
    text: "\"|41\"",
    location: { line: 1, column: 1, },
  }
  let decoded = Some(@rules.decode_content(token)) catch { _ => None }
  assert_true(decoded is None)
}

///|
test "content: invalid escape" {
  let token : @rules.Token = {
    text: "\"\\q\"",
    location: { line: 1, column: 1, },
  }
  let decoded = Some(@rules.decode_content(token)) catch { _ => None }
  assert_true(decoded is None)
}

///|
test "content: text after close" {
  let token : @rules.Token = {
    text: "\"abc\"x",
    location: { line: 1, column: 1, },
  }
  let decoded = Some(@rules.decode_content(token)) catch { _ => None }
  assert_true(decoded is None)
}
