///|
/// Pure transforms project a new view of the selected buffer for later tests.
pub fn is_transform(name : String) -> Bool {
  name
  is ("dotprefix"
  | "to_lowercase"
  | "to_uppercase"
  | "strip_whitespace"
  | "compress_whitespace"
  | "header_lowercase"
  | "url_decode"
  | "to_md5"
  | "to_sha1"
  | "to_sha256")
}

///|
fn transform(data : Bytes, name : String) -> Bytes {
  match name {
    "dotprefix" => {
      let b = Buffer()
      b.write_byte(b'.')
      b.write_bytesview(data)
      b.to_bytes()
    }
    "to_uppercase" =>
      Bytes::makei(data.length(), i => {
        let c = data[i]
        if c is (b'a'..<=b'z') {
          (c.to_int() - 32).to_byte()
        } else {
          c
        }
      })
    "header_lowercase" => {
      let b = Buffer()
      let mut in_name = true
      for ch in data {
        if ch == b':' {
          in_name = false
        }
        if ch == b'\n' {
          in_name = true
        }
        b.write_byte(
          if in_name && ch is (b'A'..<=b'Z') {
            (ch.to_int() + 32).to_byte()
          } else {
            ch
          },
        )
      }
      b.to_bytes()
    }
    "strip_whitespace" | "compress_whitespace" => {
      let b = Buffer()
      let mut space = false
      for ch in data {
        if ch == b' ' || ch.to_int() is (9..<=13) {
          if !space && name == "compress_whitespace" {
            b.write_byte(b' ')
          }
          space = true
        } else {
          space = false
          b.write_byte(ch)
        }
      }
      b.to_bytes()
    }
    "url_decode" => unescape_uri(data, true)
    "to_md5" => @md5.sum(data)
    "to_sha1" => @sha1.sum(data)
    "to_sha256" => @sha256.sum256(data)
    _ => ascii_lower(data)
  }
}
