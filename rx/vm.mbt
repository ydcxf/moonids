///|
/// Backtracking alternatives are heap frames. Long repetitions never recurse
/// on the host stack. Lookaround and atomic groups share the caller's budget.
priv enum Task {
  Evaluate(Expr)
  Finish(Int32, Int32)
  Continue(Expr, Int32, Int32, Bool, Int32)
  Retry(Int32, Int32)
  Restore(Array[(Int32, Int32)?])
}

///|
priv struct Pending {
  task : Task
  tail : Pending?
}

///|
priv struct Frame {
  at : Int32
  todo : Pending?
  captures : Array[(Int32, Int32)?]
  depth : Int32
}

///|
priv struct Machine {
  data : BytesView
  groups : Map[String, Expr]
  start : Int32
  depth_limit : Int32
  mut remaining : Int32
}

///|
fn push(task : Task, tail : Pending?) -> Pending? {
  Some({ task, tail, })
}

///|
fn Machine::tick(self : Machine) -> Unit raise RegexError {
  if self.remaining <= 0 {
    raise Limit
  }
  self.remaining -= 1
}

///|
fn is_word(b : Byte?, flags : Int32) -> Bool {
  b is Some(c) && char_word(c.to_int(), flags)
}

///|
fn Machine::anchor(
  self : Machine,
  at : Int32,
  ch : Char,
  flags : Int32,
) -> Bool {
  let n = self.data.length()
  let before_newline = at == n - 1 && self.data.get(at) == Some(b'\n')
  let multiline = (flags & 4) != 0
  match ch {
    'A' => at == 0
    'G' => at == self.start
    '^' =>
      at == 0 || (multiline && at < n && self.data.get(at - 1) == Some(b'\n'))
    '$' =>
      at == n ||
      (multiline && self.data.get(at) == Some(b'\n')) ||
      ((flags & 32) == 0 && before_newline)
    'z' => at == n
    'Z' => at == n || before_newline
    '<' =>
      !is_word(self.data.get(at - 1), flags) &&
      is_word(self.data.get(at), flags)
    '>' =>
      is_word(self.data.get(at - 1), flags) &&
      !is_word(self.data.get(at), flags)
    _ =>
      (
        is_word(self.data.get(at - 1), flags) !=
        is_word(self.data.get(at), flags)
      ) ==
      (ch == 'b')
  }
}

///|
fn Machine::same(
  self : Machine,
  at : Int32,
  a : Int32,
  b : Int32,
  ci : Bool,
) -> Bool raise RegexError {
  if b - a > self.data.length() - at {
    return false
  }
  for i in 0..<(b - a) {
    self.tick()
    let x = self.data[a + i].to_int()
    let y = self.data[at + i].to_int()
    if x != y && (!ci || fold(x) != fold(y)) {
      return false
    }
  }
  true
}

///|
fn Machine::run(
  self : Machine,
  expr : Expr,
  start : Int32,
  initial : Array[(Int32, Int32)?],
  depth : Int32,
) -> Frame? raise RegexError {
  let work : Array[Frame] = [
    { at: start, todo: push(Evaluate(expr), None), captures: initial, depth, },
  ]
  while work.pop() is Some(frame) {
    self.tick()
    if frame.depth > self.depth_limit || work.length() > 16384 {
      raise Limit
    }
    guard frame.todo is Some({ task, tail, }) else { return Some(frame) }
    let mut at = frame.at
    let mut todo = tail
    let mut captures = frame.captures
    let mut level = frame.depth
    match task {
      Finish(slot, begin) => {
        captures = captures.copy()
        captures[slot] = Some((begin, at))
      }
      Restore(saved) => {
        captures = saved
        level -= 1
      }
      Continue(body, min, max, shortest, old) =>
        if at != old || min > 0 {
          todo = push(Evaluate(Repeat(body, min, max, shortest)), tail)
        }
      Retry(last, stride) =>
        if at != last {
          work.push({ ..frame, at: at + stride, })
        }
      Evaluate(e) =>
        match e {
          Atom(set) => {
            if at == self.data.length() || !set.matches(self.data[at].to_int()) {
              continue
            }
            at += 1
          }
          Anchor(ch, opts) => if !self.anchor(at, ch, opts) { continue }
          Reference(slot, ci) => {
            guard captures[slot] is Some((a, b)) && self.same(at, a, b, ci) else {
              continue
            }
            at += b - a
          }
          Sequence(terms) =>
            for i = terms.length() - 1; i >= 0; i = i - 1 {
              todo = push(Evaluate(terms[i]), todo)
            }
          Branch(alts) => {
            for i = alts.length() - 1; i > 0; i = i - 1 {
              work.push({ ..frame, todo: push(Evaluate(alts[i]), tail), })
            }
            todo = push(Evaluate(alts[0]), tail)
          }
          Capture(slot, body) =>
            todo = push(Evaluate(body), push(Finish(slot, at), tail))
          Conditional(slot, yes, no) =>
            todo = push(
              Evaluate(if captures[slot] is Some(_) { yes } else { no }),
              tail,
            )
          Call(name) => {
            // Leave alternatives on the same work stack. Only the capture
            // values and call depth are local to this subroutine.
            level += 1
            todo = push(
              Evaluate(self.groups[name]),
              push(Restore(captures), tail),
            )
          }
          Look(body, positive, behind) => {
            let result = if at >= behind {
              self.run(body, at - behind, captures, level + 1)
            } else {
              None
            }
            if result is Some(r) {
              if !positive {
                continue
              }
              captures = r.captures
            } else if positive {
              continue
            }
          }
          Atomic(body) => {
            guard self.run(body, at, captures, level + 1) is Some(r) else {
              continue
            }
            at = r.at
            captures = r.captures
          }
          Repeat(Atom(set), min, max, shortest) => {
            let begin = at
            while at < self.data.length() &&
                  at - begin < max &&
                  set.matches(self.data[at].to_int()) {
              self.tick()
              at += 1
            }
            if at - begin < min {
              continue
            }
            let first = begin + min
            let last = at
            if shortest {
              at = first
            }
            if first < last && tail is Some(_) {
              let stride = if shortest { 1 } else { -1 }
              work.push({
                ..frame,
                at: at + stride,
                todo: push(
                  Retry(if shortest { last } else { first }, stride),
                  tail,
                ),
              })
            }
          }
          Repeat(body, min, max, shortest) =>
            if max > 0 {
              let again = push(
                Evaluate(body),
                push(
                  Continue(body, (min - 1).max(0), max - 1, shortest, at),
                  tail,
                ),
              )
              if min == 0 && shortest {
                work.push({ ..frame, todo: again, })
              } else {
                if min == 0 {
                  work.push({ ..frame, todo: tail, })
                }
                todo = again
              }
            }
        }
    }
    work.push({ at, todo, captures, depth: level, })
  }
  None
}

///|
/// Search left to right. Limit is distinct from a failed match, including
/// for callers evaluating a negated expression.
pub fn Pattern::search(
  self : Pattern,
  data : BytesView,
  from~ : Int32 = 0,
  limit~ : Int32 = 350000,
  depth_limit~ : Int32 = 64,
) -> (Int32, Int32)? raise RegexError {
  self.search_counted(data, from, limit, depth_limit).0
}

///|
/// Also report the cost, so a caller can share a budget across multiple searches.
pub fn Pattern::search_counted(
  self : Pattern,
  data : BytesView,
  from : Int32,
  limit : Int32,
  depth_limit : Int32,
) -> ((Int32, Int32)?, Int32) raise RegexError {
  guard from >= 0 && from <= data.length() else { return (None, 0) }
  let machine : Machine = {
    data,
    groups: self.groups,
    start: from,
    remaining: limit,
    depth_limit: depth_limit.min(128),
  }
  let empty = Array::make(self.slots + 1, None)
  for at in from..<=data.length() {
    if machine.run(self.root, at, empty, 0) is Some(result) {
      return (Some((at, result.at)), limit - machine.remaining)
    }
    if self.anchored {
      break
    }
  }
  (None, limit - machine.remaining)
}
