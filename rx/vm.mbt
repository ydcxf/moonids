///|
/// Backtracking alternatives are heap frames. Long repetitions never recurse
/// on the host stack. Lookaround and atomic groups share the caller's budget.
priv enum Task {
  Evaluate(Expr)
  Rewind(Int32, Int32)
  Cut(String, Int32)
  Outer(Int32)
  VerifyScript(Int32)
  Finish(Int32, Int32)
  Continue(Expr, Int32, Int32, Bool, Int32)
  Retry(Int32, Int32)
  Restore(Array[(Int32, Int32)?], String?, Int32)
}

///|
/// A failed inner match can still constrain where the caller backtracks.
/// Keep this distinct from exhaustion and from a successful (*ACCEPT).
priv enum RunResult {
  Found(Frame)
  Miss
  Backtrack(String, Int32)
}

///|
priv struct Pending {
  task : Task
  tail : Pending?
}

///|
/// A successful nested assertion or atomic group reports its last label,
/// but SKIP can only jump to MARK positions on the current backtrack path.
priv struct Marks {
  targets : Map[String, Int32]
  last : String?
}

///|
priv struct Frame {
  at : Int32
  reported : Int32?
  todo : Pending?
  captures : Array[(Int32, Int32)?]
  depth : Int32
  called : String?
  marks : Marks
  choice : Int32
  accepted : Bool
}

///|
priv struct Machine {
  data : BytesView
  original : BytesView
  modes : Modes
  utf : Bool
  names : Map[String, Array[Int32]]
  groups : Map[String, Expr]
  start : Int32
  depth_limit : Int32
  mut remaining : Int32
  mut skip : Int32
  mut attempt : Int32
  callback : ((Callout) -> Int32)?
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
/// A verb reached on backtracking can discard alternatives up to the
/// nearest call. THEN also stops at a re-enterable assertion. Outer choices
/// may still be retried even when this call had no alternatives of its own.
fn Machine::cut_boundary(
  self : Machine,
  pending : Pending?,
  verb : String,
) -> Int32? raise RegexError {
  let mut rest = pending
  while rest is Some(node) {
    self.tick()
    match node.task {
      Restore(_, _, base) => return Some(base)
      Rewind(_, base) if verb == "THEN" => return Some(base)
      _ => rest = node.tail
    }
  }
  None
}

///|
/// Atomic groups and assertions have private backtracking stacks but remain
/// inside the caller for recursion conditions. Only a Call changes that identity.
fn Machine::run(
  self : Machine,
  expr : Expr,
  start : Int32,
  initial : Array[(Int32, Int32)?],
  depth : Int32,
  caller : String?,
  inherited : Marks,
) -> RunResult raise RegexError {
  let work : Array[Frame] = [
    {
      at: start,
      reported: None,
      todo: push(Evaluate(expr), None),
      captures: initial,
      depth,
      called: caller,
      marks: inherited,
      choice: 0,
      accepted: false,
    },
  ]
  while work.pop() is Some(frame) {
    self.tick()
    if frame.depth > self.depth_limit ||
      work.length() > 16384 ||
      (work.length() + 1) / 16 >= self.modes.heap {
      raise Limit
    }
    guard frame.todo is Some({ task, tail, }) else {
      // A reset (\K) changes group zero even if the engine consumed bytes.
      let begin = frame.reported.unwrap_or(start)
      if depth == 0 &&
        frame.at == begin &&
        (
          self.modes.nonempty ||
          (self.modes.nonempty_at_start && begin == self.start)
        ) {
        continue
      }
      return Found(frame)
    }
    let mut accepted = false
    let mut at = frame.at
    let mut reported = frame.reported
    let mut todo = tail
    let mut captures = frame.captures
    let mut level = frame.depth
    let mut called = frame.called
    let mut choice = frame.choice
    let mut marks = frame.marks
    match task {
      Rewind(cursor, _) => at = cursor
      VerifyScript(begin) => if !self.script_run(begin, at) { continue }
      Outer(index) => choice = index
      Cut(verb, dest) => {
        let boundary = self.cut_boundary(tail, verb)
        let target = if verb == "THEN" && choice > boundary.unwrap_or(0) {
          choice
        } else if boundary is Some(base) {
          base
        } else {
          return Backtrack(verb, dest)
        }
        while work.length() > target {
          ignore(work.pop())
        }
        continue
      }
      Finish(slot, begin) => {
        captures = captures.copy()
        captures[slot] = Some((begin, at))
      }
      Restore(saved, previous, _) => {
        called = previous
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
          Script(body) =>
            todo = push(Evaluate(body), push(VerifyScript(at), tail))
          Scan(keys, body) =>
            match self.scan(keys, body, captures, level, called, marks) {
              Found(r) => {
                captures = r.captures
                marks = { ..marks, last: r.marks.last, }
              }
              Miss | Backtrack("THEN", _) => continue
              Backtrack(verb, dest) => todo = push(Cut(verb, dest), tail)
            }
          Invoke(number, text, position) =>
            if self.callback is Some(visit) {
              let code = visit({
                number,
                text,
                pattern_position: position,
                start_match: self.attempt,
                current_position: at,
                captures: {
                  offsets: captures,
                  names: self.names,
                  label: marks.last,
                },
              })
              if code < 0 {
                raise CalloutAborted(code)
              }
              if code > 0 {
                continue
              }
            }
          Control(verb, label) => {
            if label != "" && verb != "SKIP" {
              marks = { ..marks, last: Some(label), }
            }
            match verb {
              "F" | "FAIL" => continue
              "ACCEPT" => accepted = true
              "MARK" | "" => {
                let targets = marks.targets.copy()
                targets[label] = at
                marks = { ..marks, targets, }
              }
              _ => {
                let dest = if verb == "SKIP" && label != "" {
                  marks.targets.get(label)
                } else {
                  Some(at)
                }
                if dest is Some(next) {
                  work.push({ ..frame, todo: push(Cut(verb, next), tail), })
                }
              }
            }
          }
          Dot => {
            if at >= self.data.length() || self.newline(at) > 0 {
              continue
            }
            at = next_boundary(self.data, at, self.utf)
          }
          ResetStart => reported = Some(at)
          LineBreak => {
            let count = self.newline(at, bsr=true)
            if count == 0 {
              continue
            }
            at += count
          }
          Grapheme => {
            let next = self.cluster(at)
            if at == next {
              continue
            }
            at = next
          }
          UnitByte => {
            if at >= self.data.length() {
              continue
            }
            at += 1
          }
          Atom(set) => {
            let (cp, next) = self.point(at)
            if cp < 0 || !set.matches(cp) {
              continue
            }
            if self.utf && cp >= 128 && next == at + 1 && !set.neg {
              // A literal still needs an encoded character boundary after
              // \C. A full wildcard consumes the rest of the split character.
              if set.parts is [Interval(lo, hi)] && lo == hi {
                continue
              }
              at = if set.parts is [Interval(0, 0x10ffff)] {
                next_boundary(self.data, at, true)
              } else {
                next
              }
            } else {
              at = next
            }
          }
          Anchor(ch, opts) => if !self.anchor(at, ch, opts) { continue }
          Reference(slot, opts) => {
            guard self.participating(slot, captures) is Some((a, b)) &&
              self.same(at, a, b, opts) is Some(next) else {
              continue
            }
            at = next
          }
          Sequence(terms) =>
            for i = terms.length() - 1; i >= 0; i = i - 1 {
              todo = push(Evaluate(terms[i]), todo)
            }
          Branch(alts) => {
            let after = push(Outer(choice), tail)
            for i = alts.length() - 1; i > 0; i = i - 1 {
              let next = if i == alts.length() - 1 {
                choice
              } else {
                work.length()
              }
              work.push({
                ..frame,
                choice: next,
                todo: push(Evaluate(alts[i]), after),
              })
            }
            if alts.length() > 1 {
              choice = work.length()
            }
            todo = push(Evaluate(alts[0]), after)
          }
          Capture(slot, body) =>
            todo = push(Evaluate(body), push(Finish(slot, at), tail))
          Conditional(cond, yes, no) => {
            let ok = match cond {
              Participates(key) => self.participating(key, captures) is Some(_)
              Asserts(expr) =>
                if self.run(expr, at, captures, level + 1, called, marks)
                  is Found(r) {
                  captures = r.captures
                  marks = { ..marks, last: r.marks.last, }
                  true
                } else {
                  false
                }
              Definition => false
              Constant(value) => value
              InCall(key) =>
                if called is Some(current) {
                  key == "" ||
                  current == key ||
                  (
                    self.names.get(current) is Some(a) &&
                    self.names.get(key) is Some(b) &&
                    b.contains(a[0])
                  )
                } else {
                  false
                }
            }
            if ok {
              todo = push(Evaluate(yes), tail)
            } else if no is Some(other) {
              todo = push(Evaluate(other), tail)
            }
          }
          Call(name) => {
            // Leave alternatives on the same work stack. Only the capture
            // values and call depth are local to this subroutine.
            level += 1
            todo = push(
              Evaluate(self.groups[name]),
              push(Restore(captures, called, work.length()), tail),
            )
            called = Some(name)
          }
          EndAt(expected) => if at != expected { continue }
          Look(body, positive, variants, reenter) => {
            let paths = self.assertion_paths(at, body, variants)
            if reenter {
              let base = work.length()
              for i = paths.length() - 1; i >= 0; i = i - 1 {
                let (pos, expr) = paths[i]
                work.push({
                  ..frame,
                  at: pos,
                  todo: push(Evaluate(expr), push(Rewind(at, base), tail)),
                })
              }
              continue
            }
            let mut ok = false
            for path in paths {
              let (pos, expr) = path
              match self.run(expr, pos, captures, level + 1, called, marks) {
                Found(r) => {
                  ok = true
                  marks = { ..marks, last: r.marks.last, }
                  captures = r.captures
                  // A called group may reset the start inside a positive
                  // assertion. Direct resets in the assertion are invalid.
                  if positive && r.reported is Some(_) {
                    reported = r.reported
                  }
                  break
                }
                Miss | Backtrack("THEN", _) => continue
                Backtrack(verb, dest) => {
                  // A negative assertion succeeds immediately. A standalone
                  // positive assertion passes the failure to its caller.
                  if positive {
                    todo = push(Cut(verb, dest), tail)
                    ok = true
                  }
                  break
                }
              }
            }
            if positive != ok {
              continue
            }
          }
          Atomic(body) =>
            match self.run(body, at, captures, level + 1, called, marks) {
              Miss => continue
              Backtrack(verb, dest) => todo = push(Cut(verb, dest), tail)
              Found(r) => {
                if r.reported is Some(_) {
                  reported = r.reported
                }
                at = r.at
                marks = { ..marks, last: r.marks.last, }
                captures = r.captures
                accepted = r.accepted
              }
            }
          Repeat(Atom(set), min, max, shortest) if !self.utf => {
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
    // An atomic group runs on a separate stack but is not an ACCEPT
    // boundary. Propagate success across it and close pending captures.
    // A call or a re-enterable assertion ends only its own match. Discard
    // its alternatives, leaving the caller's work and return task intact.
    if accepted {
      while todo is Some(node) {
        match node.task {
          Restore(_, _, base) | Rewind(_, base) => {
            while work.length() > base {
              ignore(work.pop())
            }
            accepted = false
            break
          }
          Finish(slot, first) => {
            captures = captures.copy()
            captures[slot] = Some((first, at))
          }
          Outer(index) => choice = index
          _ => ()
        }
        todo = node.tail
      }
    }
    work.push({
      at,
      accepted,
      reported,
      todo,
      captures,
      called,
      choice,
      marks,
      depth: level,
    })
  }
  Miss
}

///|
/// Search left to right. Limit is distinct from a failed match, including
/// for callers evaluating a negated expression. Returns raw group-zero
/// offsets. A reset inside a called lookahead can put the start past the end.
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
  let (result, cost) = self.execute(data, from, limit, depth_limit, None)
  let span = match result {
    Some((at, frame)) => Some((frame.reported.unwrap_or(at), frame.at))
    None => None
  }
  (span, cost)
}

///|
fn Pattern::execute(
  self : Pattern,
  data : BytesView,
  from : Int32,
  limit : Int32,
  depth_limit : Int32,
  callback : ((Callout) -> Int32)?,
) -> ((Int32, Frame)?, Int32) raise RegexError {
  guard from >= 0 && from <= data.length() else {
    raise Syntax(from, "start offset outside subject")
  }
  if self.utf {
    if from < data.length() && (data[from].to_int() & 0xc0) == 0x80 {
      raise Syntax(from, "start offset inside UTF-8 character")
    }
    ignore(@utf8.decode(data, ignore_bom=false)) catch {
      _ => raise Syntax(from, "invalid UTF-8 subject")
    }
  }
  let allowed = limit.min(self.modes.steps)
  let machine : Machine = {
    modes: self.modes,
    data,
    original: data,
    utf: self.utf,
    groups: self.groups,
    names: self.names,
    start: from,
    remaining: allowed,
    attempt: from,
    callback,
    skip: 0,
    depth_limit: depth_limit.min(128).min(self.modes.depth),
  }
  let empty = Array::make(self.slots + 1, None)
  let initial : Marks = { targets: Map([]), last: None, }
  for at in from..<=data.length() {
    if at < machine.skip {
      continue
    }
    if self.utf && at < data.length() && (data[at].to_int() & 0xc0) == 0x80 {
      continue
    }
    machine.attempt = at
    match machine.run(self.root, at, empty, 0, None, initial) {
      Found(result) => return (Some((at, result)), allowed - machine.remaining)
      Backtrack("COMMIT", _) => break
      Backtrack("SKIP", dest) => machine.skip = dest
      _ => ()
    }
    if self.anchored {
      break
    }
  }
  (None, allowed - machine.remaining)
}
