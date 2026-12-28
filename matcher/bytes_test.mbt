///|
test "absolute isdataat uses a zero-based index, relative counts remaining bytes" {
  assert_true(matches("isdataat:2;", b"abc"))
  assert_false(matches("isdataat:3;", b"abc"))
  assert_true(matches("isdataat:3,relative;", b"abc"))
  assert_true(matches("content:\"bc\"; isdataat:!1,relative;", b"abc"))
  assert_false(matches("content:\"ab\"; isdataat:!1,relative;", b"abc"))
}

///|
test "isdataat follows the selected buffer" {
  assert_true(matches("http.uri; isdataat:4; isdataat:!5;", request()))
}

///|
test "unsigned big endian by default" {
  assert_true(matches("byte_test:2,=,0x1234,1;", b"x\x12\x34"))
  assert_false(matches("byte_test:2,=,0x3412,1;", b"x\x12\x34"))
}

///|
test "little endian and unaligned position" {
  assert_true(matches("byte_test:2,=,0x3412,1,little;", b"x\x12\x34"))
}

///|
test "signed values sign extend for short fields" {
  assert_true(matches("byte_test:1,<,0,0,signed;", b"\xff"))
  assert_true(matches("byte_test:2,=,-2,0,signed,little;", b"\xfe\xff"))
  assert_true(matches("byte_test:3,=,-2,0,signed;", b"\xff\xff\xfe"))
  assert_false(matches("byte_test:1,<,0,0,unsigned;", b"\xff"))
}

///|
test "unsigned eight byte comparison is exact" {
  assert_true(
    matches(
      "byte_test:8,=,0xffffffffffffffff,0;", b"\xff\xff\xff\xff\xff\xff\xff\xff",
    ),
  )
  assert_true(
    matches(
      "byte_test:8,>,9223372036854775807,0;", b"\x80\x00\x00\x00\x00\x00\x00\x00",
    ),
  )
}

///|
test "signed 64 bit minimum" {
  assert_true(
    matches(
      "byte_test:8,=,-9223372036854775808,0,signed;", b"\x80\x00\x00\x00\x00\x00\x00\x00",
    ),
  )
}

///|
test "comparisons and inverted operators" {
  for op in ["<=", ">=", "!<", "!>", "=", "&"] {
    assert_true(matches("byte_test:1,\{op},7,0;", b"\x07"))
  }
  assert_true(matches("byte_test:1,!=,8,0;", b"\x07"))
  assert_true(matches("byte_test:1,^,8,0;", b"\x07"))
}

///|
test "bitmask removes trailing zero bits" {
  assert_true(matches("byte_test:1,=,10,0,bitmask 0xf0;", b"\xab"))
}

///|
test "string decimal, hex and octal conversions" {
  assert_true(matches("byte_test:3,=,123,0,string,dec;", b"123"))
  assert_true(matches("byte_test:2,=,255,0,string,hex;", b"Ff"))
  assert_true(matches("byte_test:3,=,63,0,string,oct;", b"077"))
  assert_true(matches("byte_test:3,=,-11,0,signed,string,dec;", b"-11"))
}

///|
test "invalid or overflowing strings do not become zero" {
  assert_false(matches("byte_test:2,=,0,0,string,dec;", b"no"))
  assert_false(
    matches("byte_test:20,=,0,0,string,dec;", b"18446744073709551616"),
  )
}

///|
test "truncated negated comparison fails closed" {
  assert_false(matches("byte_test:2,!=,1,0;", b"\x02"))
}

///|
test "relative offsets can read backwards without moving the cursor" {
  assert_true(
    matches(
      "content:\"ab\"; byte_test:1,=,97,-2,relative; content:\"c\"; within:1;", b"abc",
    ),
  )
  assert_false(matches("byte_test:1,=,97,-1,relative;", b"abc"))
}

///|
test "jump past length field and selected bytes" {
  assert_true(
    matches("byte_jump:1,0; content:\"!\"; distance:0; within:1;", b"\x02ab!"),
  )
  assert_false(
    matches("byte_jump:1,0; content:\"!\"; distance:0; within:1;", b"\x03ab!"),
  )
}

///|
test "jump multiplication, alignment, and signed post offset" {
  assert_true(
    matches(
      "byte_jump:1,0,multiplier 2,align,post_offset -1; content:\"z\"; within:1;",
      b"\x01abcz",
    ),
  )
}

///|
test "absolute and end-relative jumps" {
  assert_true(
    matches("byte_jump:1,0,from_beginning; content:\"z\"; within:1;", b"\x02az"),
  )
  assert_true(
    matches(
      "byte_jump:1,0,from_end,post_offset -1; content:\"z\"; within:1;", b"\x00az",
    ),
  )
}

///|
test "from_end allows a zero-width field" {
  assert_true(
    matches(
      "byte_jump:0,0,from_end,post_offset -2; content:\"az\"; within:2;", b"abaz",
    ),
  )
}

///|
test "a large length never wraps back into the buffer" {
  assert_false(matches("byte_jump:8,0;", b"\xff\xff\xff\xff\xff\xff\xff\xff"))
  assert_false(matches("byte_jump:4,0,multiplier 65535;", b"\x7f\xff\xff\xff"))
  assert_false(matches("byte_jump:1,0,post_offset -8;", b"\x00"))
}

///|
test "extraction provides a variable for value and offset" {
  assert_true(matches("byte_extract:1,0,n; byte_test:1,=,n,n;", b"\x02a\x02"))
  assert_false(matches("byte_extract:1,0,n; byte_test:1,=,n,n;", b"\x02a\x03"))
}

///|
test "extraction advances cursor and supports variable distance" {
  assert_true(
    matches(
      "byte_extract:1,0,gap; content:\"z\"; distance:gap; within:1;", b"\x02abz",
    ),
  )
}

///|
test "variable width and subsequent length guard" {
  assert_true(
    matches(
      "byte_extract:1,0,n; byte_test:n,=,1,1; isdataat:n,relative;", b"\x02\x00\x01",
    ),
  )
}

///|
test "extraction accepts multiplier and numeric string" {
  assert_true(
    matches(
      "byte_extract:2,0,n,string,dec,multiplier 2; byte_test:1,=,n,0,relative;",
      b"03\x06",
    ),
  )
}

///|
test "extraction feeds absolute content offset and depth" {
  assert_true(
    matches(
      "byte_extract:1,0,n; content:\"ok\"; offset:n; depth:n;", b"\x02.ok",
    ),
  )
}

///|
test "later viable path refreshes variables and cursor" {
  assert_true(
    matches(
      "content:\"A\"; byte_extract:1,0,n,relative; byte_test:1,=,n,0,relative;",
      b"A\x01\x02A\x03\x03",
    ),
  )
}

///|
test "undefined, duplicate and unrelated payload variables rejected" {
  for
    opts in [
      "byte_test:1,=,missing,0;", "byte_extract:1,0,n; byte_extract:1,1,n;", "byte_extract:1,0,n; http.uri; isdataat:n;",
      "content:\"x\"; offset:unknown;",
    ] {
    assert_true(rejects(opts))
  }
}

///|
test "bad widths and incompatible byte options rejected" {
  for
    opt in [
      "byte_extract:0,0,n;", "byte_test:9,=,0,0;", "byte_test:1,=,0,0,big,little;",
      "byte_test:1,=,0,0,bitmask 0;", "byte_jump:1,0,from_end,from_beginning;", "byte_test:1,?,0,0;",
      "byte_test:1,=,0,0,hex;", "byte_extract:2,0,3;", "byte_jump:2,0,unknown;",
      "isdataat:-1;",
    ] {
    assert_true(rejects(opt))
  }
}

///|
test "byte_test width zero consumes textual digits up to the first separator" {
  assert_true(matches("byte_test:0,=,12,0,string,dec;", b"12 items"))
  assert_false(matches("byte_test:0,=,12,0,string,dec;", b"items"))
  assert_true(rejects("byte_test:0,=,0,0;"))
}

///|
test "dotted byte extraction names can feed later comparisons" {
  let check = "byte_extract:1,0,book.record_size; byte_test:1,=,book.record_size,1;"
  assert_true(matches(check, b"\x03\x03"))
  assert_false(matches(check, b"\x03\x04"))
  assert_true(rejects("byte_extract:1,0,.bad;"))
}

///|
test "HTTP byte variables survive a view change but the cursor starts over" {
  let options = "http.uri; byte_extract:1,1,book.size,string,dec; http.request_body; byte_test:1,=,book.size,0,relative,string,dec;"
  let engine = @matcher.Engine::from_rules([test_rule(options)])
  let yes = packet(
    b"POST /2 HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2\r\n\r\n2x",
  )
  let no = packet(
    b"POST /4 HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2\r\n\r\n2x",
  )
  assert_eq(engine.inspect(yes).length(), 1)
  assert_true(engine.inspect(no).is_empty())
  assert_true(
    engine
    .inspect(packet(b"POST /? HTTP/1.1\r\nContent-Length: 1\r\n\r\n2"))
    .is_empty(),
  )
  assert_true(
    rejects("http.uri; byte_extract:1,0,n; dns.query; byte_test:1,=,n,1;"),
  )
}

///|
test "endian on a string test or jump is ignored but not valid for extraction" {
  for endian in ["little", "big"] {
    assert_true(matches("byte_test:2,=,12,0,\{endian},string,dec;", b"12"))
    assert_true(
      matches(
        "byte_jump:1,0,\{endian},string,dec; content:\"z\"; within:1;",
        b"2ABz",
      ),
    )
    assert_true(rejects("byte_extract:1,0,n,\{endian},string,dec;"))
  }
}
