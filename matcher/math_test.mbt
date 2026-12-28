///|
fn math(op : String, value : String) -> String {
  "byte_math:bytes 1,offset 0,oper \{op},rvalue \{value},result n; byte_test:1,=,n,1;"
}

///|
test "byte math arithmetic and bit shifts" {
  for pair in [("+", 6), ("-", 2), ("*", 8), ("/", 2), ("<<", 16), (">>", 1)] {
    assert_true(
      matches(math(pair.0, "2"), Bytes::from_array([b'\x04', pair.1.to_byte()])),
    )
  }
}

///|
test "zero divisor never succeeds" {
  assert_false(matches(math("/", "0"), b"\x04\x00"))
}

///|
test "operands can come from extraction" {
  assert_true(
    matches(
      "byte_extract:1,0,r; byte_math:bytes 1,offset 1,oper +,rvalue r,result n; byte_test:1,=,n,2;",
      b"\x02\x03\x05",
    ),
  )
}

///|
test "relative byte math consumes an earlier match" {
  assert_true(
    matches(
      "content:\"ab\"; byte_math:bytes 2,offset 0,oper -,rvalue 1,result n,relative,endian little; byte_test:1,=,n,4;",
      b"ab\x05\x00\x04",
    ),
  )
}

///|
test "math accepts string hex and bitwise mask" {
  assert_true(
    matches(
      "byte_math:bytes 2,offset 0,oper +,rvalue 2,result n,string hex,bitmask 0xF0; byte_test:1,=,n,2;",
      b"af\x0c",
    ),
  )
}

///|
test "invalid math input rejected during compilation" {
  for
    spec in [
      "bytes 0,offset 1,oper +,rvalue 1,result k", "bytes 1,offset 1,oper %,rvalue 1,result k",
      "bytes 1,offset 0,oper +,result k", "bytes 1,offset 0,oper +,rvalue 2,result n,result k",
      "bytes 1,offset 0,oper +,rvalue n,result n",
    ] {
    assert_true(rejects("byte_math:\{spec};"))
  }
}

///|
test "unsafe shifts and unsigned wraparound fail without a trap" {
  assert_false(matches(math("<<", "64"), b"\x01\x01"))
  assert_false(matches(math("-", "3"), b"\x02\xff"))
  assert_false(
    matches(
      "byte_math:bytes 8,offset 0,oper +,rvalue 1,result n;", b"\xff\xff\xff\xff\xff\xff\xff\xff",
    ),
  )
}
