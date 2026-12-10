///|
test "suffixes and overlapping matches are emitted" {
  let index = @prefilter.Index::new([
    { bytes: b"he", nocase: false, rule_index: 0, },
    { bytes: b"she", nocase: false, rule_index: 1, },
    { bytes: b"hers", nocase: false, rule_index: 2, },
    { bytes: b"his", nocase: false, rule_index: 3, },
  ])
  assert_eq(index.candidates(b"ushers"), [0, 1, 2])
}

///|
test "fallback revisits shorter prefixes" {
  let index = @prefilter.Index::new([
    { bytes: b"aaab", nocase: false, rule_index: 4, },
    { bytes: b"aab", nocase: false, rule_index: 2, },
    { bytes: b"ab", nocase: false, rule_index: 3, },
  ])
  assert_eq(index.candidates(b"baaaaab"), [2, 3, 4])
}

///|
test "case-folded pattern and binary exact pattern" {
  let index = @prefilter.Index::new([
    { bytes: b"Demo", nocase: false, rule_index: 0, },
    { bytes: b"Demo", nocase: true, rule_index: 1, },
    { bytes: [255, 0, 65], nocase: false, rule_index: 2, },
    { bytes: [255, 0, 65], nocase: true, rule_index: 3, },
  ])
  assert_eq(index.candidates([68, 69, 77, 79, 255, 0, 97]), [1, 3])
}

///|
test "identical patterns retain distinct subscribers" {
  let index = @prefilter.Index::new([
    { bytes: b"ab", nocase: false, rule_index: 7, },
    { bytes: b"ab", nocase: false, rule_index: 3, },
    { bytes: b"ab", nocase: false, rule_index: 7, },
  ])
  assert_eq(index.candidates(b"abababab"), [3, 7])
}

///|
test "an empty index has no candidates" {
  let index = @prefilter.Index::new([])
  assert_eq(index.candidates(b"abc"), [])
}

///|
test "empty patterns and payload have no hits" {
  let index = @prefilter.Index::new([
    { bytes: b"", nocase: false, rule_index: 0, },
    { bytes: b"ab", nocase: true, rule_index: 2, },
  ])
  assert_eq(index.candidates(b""), [])
  assert_eq(index.candidates(b"a"), [])
}

///|
test "non-ASCII octets are not folded" {
  let index = @prefilter.Index::new([
    { bytes: [192], nocase: true, rule_index: 1, },
  ])
  assert_eq(index.candidates([224]), [])
  assert_eq(index.candidates([192]), [1])
}

///|
test "fifty signatures narrow to one candidate" {
  let patterns : Array[@prefilter.Pattern] = [
    for i in 0..<50 => {
      { bytes: [b'X', i.to_byte(), b'Y'], nocase: false, rule_index: i, }
    }
  ]
  let index = @prefilter.Index::new(patterns)
  assert_eq(index.candidates([b'X', 23, b'Y']), [23])
}
