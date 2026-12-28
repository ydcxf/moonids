///|
/// Normalize the named fields into the same bounded read used by byte_extract.
fn byte_math(
  key : @rules.Keyword,
  args : Array[String],
  loc : @rules.Location,
) -> ByteSpec raise @rules.ParseError {
  let fields : Map[String, String] = Map([])
  let options = []
  for arg in args {
    if arg is ("relative" | "signed" | "unsigned") {
      options.push(arg)
      continue
    }
    guard arg.split_once(" ") is Some((k, v)) && !v.trim().is_empty() else {
      raise @rules.Invalid(loc, "expected byte_math name and value")
    }
    let name = k.to_owned()
    let text = v.trim().to_owned()
    if fields.contains(name) {
      raise @rules.Invalid(loc, "duplicate byte_math field '\{name}'")
    }
    fields[name] = text
    match name {
      "bytes" | "offset" | "oper" | "rvalue" | "result" => ()
      "string" if text is ("dec" | "hex" | "oct") => {
        options.push("string")
        options.push(text)
      }
      "endian" if text is ("big" | "little") => options.push(text)
      "bitmask" => options.push(arg)
      _ => raise @rules.Invalid(loc, "unknown byte_math field '\{arg}'")
    }
  }
  for name in ["bytes", "offset", "oper", "rvalue", "result"] {
    if !fields.contains(name) {
      raise @rules.Invalid(loc, "missing byte_math field '\{name}'")
    }
  }
  let op = fields["oper"]
  if !(op is ("+" | "-" | "*" | "/" | "<<" | ">>")) {
    raise @rules.Invalid(loc, "invalid byte_math operator")
  }
  let inputs = [fields["bytes"], fields["offset"], fields["result"]]
  inputs.append(options)
  let spec = byte_spec({
    ..key,
    name: "byte_extract",
    value: Some({ text: inputs.join(","), location: loc, }),
  })
  {
    ..spec,
    kind: Compute(fields["result"], op, operand(fields["rvalue"], loc)),
  }
}

///|
/// Checked arithmetic. A failed operation fails only the current match path.
fn calculate(x : Int64, op : String, y : Int64, signed : Bool) -> Int64? {
  let a = x.reinterpret_as_uint64()
  let b = y.reinterpret_as_uint64()
  if op is ("<<" | ">>") {
    if y < 0 || y > 63 {
      return None
    }
    let n = y.to_int()
    if op == ">>" {
      return Some(if signed { x >> n } else { (a >> n).reinterpret_as_int64() })
    }
    let result = x << n
    if (signed && result >> n != x) ||
      (!signed && result.reinterpret_as_uint64() >> n != a) {
      return None
    }
    return Some(result)
  }
  if signed {
    match op {
      "+" => {
        let z = x + y
        if ((x ^ z) & (y ^ z)) < 0 {
          None
        } else {
          Some(z)
        }
      }
      "-" => {
        let z = x - y
        if ((x ^ y) & (x ^ z)) < 0 {
          None
        } else {
          Some(z)
        }
      }
      _ if x == -9223372036854775808L && y == -1L => None
      "/" => if y == 0 { None } else { Some(x / y) }
      _ => {
        if y == 0 {
          return Some(0)
        }
        let z = x * y
        if z == -9223372036854775808L && y == -1L {
          return None
        }
        if z / y == x {
          Some(z)
        } else {
          None
        }
      }
    }
  } else {
    match op {
      "+" => if a + b < a { None } else { Some(x + y) }
      "-" => if a < b { None } else { Some(x - y) }
      "/" => if b == 0 { None } else { Some((a / b).reinterpret_as_int64()) }
      _ => if a.mul_hi(b) != 0 { None } else { Some(x * y) }
    }
  }
}
