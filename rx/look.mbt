///|
/// Bounds count code points in UTF mode. PCRE2 10.45 allows a different
/// fixed width per alternative, or up to 255 for a variable-width branch.
fn Parser::bounds(self : Parser, expr : Expr, depth : Int32) -> (Int32, Int32)? {
  if depth > 100 || self.sizing_left <= 0 {
    return None
  }
  self.sizing_left -= 1
  match expr {
    Atom(_) | Dot => Some((1, 1))
    UnitByte if (self.flags & UTF) == 0 => Some((1, 1))
    ResetStart
    | Scan(_, _)
    | Control(_, _)
    | Anchor(_, _)
    | Look(_, _, _, _)
    | EndAt(_) => Some((0, 0))
    Script(e) | Capture(_, e) | Atomic(e) => self.bounds(e, depth + 1)
    Reference(id, _) => {
      guard self.groups.get(id) is Some(e) else { return None }
      self.bounds(e, depth + 1)
    }
    Call(name) => {
      guard self.groups.get(name) is Some(e) else { return None }
      self.bounds(e, depth + 1)
    }
    Sequence(terms) => {
      let mut lo = 0
      let mut hi = 0
      for term in terms {
        guard self.bounds(term, depth + 1) is Some((a, b)) && b <= 65535 - hi else {
          return None
        }
        lo += a
        hi += b
      }
      Some((lo, hi))
    }
    Branch(terms) => {
      let mut lo = 65535
      let mut hi = 0
      for term in terms {
        guard self.bounds(term, depth + 1) is Some((a, b)) else { return None }
        lo = lo.min(a)
        hi = hi.max(b)
      }
      Some((lo, hi))
    }
    Repeat(e, min, max, _) if max <= 65535 => {
      guard self.bounds(e, depth + 1) is Some((a, b)) &&
        b.to_int64() * max.to_int64() <= 65535 else {
        return None
      }
      Some((min * a, max * b))
    }
    _ => None
  }
}

///|
fn Parser::look(
  self : Parser,
  body : Expr,
  positive : Bool,
  behind : Bool,
  reenter : Bool,
) -> Expr raise RegexError {
  if !behind {
    return Look(body, positive, [], reenter)
  }
  let branches = if body is Branch(parts) { parts } else { [body] }
  let bounds = []
  for branch in branches {
    guard self.bounds(branch, 0) is Some((lo, hi)) && (hi == lo || hi <= 255) else {
      raise Syntax(self.pos, "lookbehind length is not bounded")
    }
    bounds.push((branch, lo, hi))
  }
  Look(body, positive, bounds, reenter)
}

///|
fn Machine::assertion_paths(
  self : Machine,
  at : Int32,
  body : Expr,
  variants : Array[(Expr, Int32, Int32)],
) -> Array[(Int32, Expr)] raise RegexError {
  if variants.is_empty() {
    return [(at, body)]
  }
  let paths = []
  for variant in variants {
    let (branch, lo, hi) = variant
    let checked = Sequence([branch, EndAt(at)])
    let mut width = hi
    let mut start = self.back(at, width)
    while start < 0 && width > lo {
      self.tick()
      width -= 1
      start = self.back(at, width)
    }
    while width >= lo && start >= 0 {
      self.tick()
      paths.push((start, checked))
      if width == lo {
        break
      }
      width -= 1
      start = self.point(start).1
    }
  }
  paths
}
