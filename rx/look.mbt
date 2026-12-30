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
    | Invoke(_, _, _)
    | Scan(_, _)
    | Control(_, _)
    | Anchor(_, _)
    | Look(_, _, _, _)
    | EndAt(_) => Some((0, 0))
    Script(e) | Capture(_, e) | Atomic(e) => self.bounds(e, depth + 1)
    Reference(id, _) => {
      guard !self.has_branch_reset &&
        self.names.get(id) is Some([_]) &&
        self.groups.get(id) is Some(e) else {
        return None
      }
      self.bounds(e, depth + 1)
    }
    Call(name) => {
      guard self.groups.get(name) is Some(e) else { return None }
      self.bounds(e, depth + 1)
    }
    Conditional(Definition, _, _) => Some((0, 0))
    Conditional(_, yes, None) => self.bounds(yes, depth + 1)
    Conditional(_, yes, Some(no)) => self.bounds(Branch([yes, no]), depth)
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
) -> Expr {
  let variants = []
  if behind {
    self.lookbehinds.push((body, variants, self.pos))
  }
  Look(body, positive, variants, reenter)
}

///|
/// A lookbehind can call a group declared later, including in DEFINE.
/// Resolve each branch after binding every name. The shared sizing budget
/// also bounds cyclic references and repeated traversal of nested calls.
fn Parser::resolve_lookbehinds(self : Parser) -> Unit raise RegexError {
  for pending in self.lookbehinds {
    let (body, variants, pos) = pending
    let branches = if body is Branch(parts) { parts } else { [body] }
    for branch in branches {
      guard self.bounds(branch, 0) is Some((lo, hi)) && (hi == lo || hi <= 255) else {
        raise Syntax(pos, "lookbehind length is not bounded")
      }
      variants.push((branch, lo, hi))
    }
  }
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
    // A fixed branch starts at exactly one offset and restores the cursor
    // on success. Only variable-width branches require an end-position test.
    let checked = if lo == hi { branch } else { Sequence([branch, EndAt(at)]) }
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
