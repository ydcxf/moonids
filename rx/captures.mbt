///|
/// Byte offsets for group zero and all capture slots of a single match.
/// A missing group is None and an empty capture has equal endpoints.
struct Captures {
  offsets : Array[(Int32, Int32)?]
  names : Map[String, Array[Int32]]
  label : String?
}

///|
/// Group zero is the whole match. Unset and out-of-range slots yield None.
pub fn Captures::get(self : Captures, index : Int32) -> (Int32, Int32)? {
  self.offsets.get(index).unwrap_or(None)
}

///|
/// For duplicate names, use the first participating group in numeric order.
pub fn Captures::named(self : Captures, name : String) -> (Int32, Int32)? {
  if self.names.get(name) is Some(slots) {
    for slot in slots {
      if self.offsets[slot] is Some(pair) {
        return Some(pair)
      }
    }
  }
  None
}

///|
/// Return a separate copy, including trailing unset groups.
pub fn Captures::to_array(self : Captures) -> Array[(Int32, Int32)?] {
  self.offsets.copy()
}

///|
/// Last named mark on the successful path, including shorthand (*:name).
pub fn Captures::mark(self : Captures) -> String? {
  self.label
}

///|
/// Search with the same limits and offsets as search, retaining every group.
/// For an explicit callout, return zero to proceed, a positive value to
/// reject this path, or a negative value to raise CalloutAborted(code).
/// No callback is registered by default. The matcher shares its normal budget.
pub fn Pattern::search_captures(
  self : Pattern,
  data : BytesView,
  from~ : Int32 = 0,
  limit~ : Int32 = 350000,
  depth_limit~ : Int32 = 64,
  callout? : (Callout) -> Int32,
) -> Captures? raise RegexError {
  guard self.execute(data, from, limit, depth_limit, callout).0
    is Some((at, frame)) else {
    return None
  }
  let offsets = frame.captures.copy()
  offsets[0] = Some((frame.reported.unwrap_or(at), frame.at))
  Some({ offsets, names: self.names, label: frame.marks.last, })
}
