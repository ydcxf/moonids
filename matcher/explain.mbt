///|
/// Each rule gets its own budget. The normal path does not format messages.
priv struct Evaluation {
  steps : Array[String]?
  mut left : Int32
  depth : Int32
  regex_limit : Int32
  mut stopped : Bool
}

///|
fn evaluation(
  lines : Array[String]?,
  limit : Int32,
  depth : Int32,
  regex_limit~ : Int32 = 350000,
) -> Evaluation {
  { regex_limit, steps: lines, left: limit, depth, stopped: false, }
}

///|
fn Evaluation::spend(self : Evaluation, n : Int32) -> Bool {
  if self.stopped || n > self.left {
    self.stopped = true
    return false
  }
  self.left -= n
  true
}

///|
fn Evaluation::log(self : Evaluation, msg : String) -> Unit {
  if self.steps is Some(lines) {
    if lines.length() < 256 {
      lines.push(msg)
    } else if lines.length() == 256 {
      lines.push("[truncated] 256 trace entries")
    }
  }
}

///|
fn Evaluation::header(self : Evaluation, failed : String?) -> Unit {
  if self.steps is None {
    return
  }
  for label in ["protocol", "ip", "port"] {
    if failed == Some(label) {
      self.log("[fail] " + label)
      return
    }
    self.log("[ok] " + label)
  }
}

///|
fn Operation::label(self : Operation) -> String {
  match self {
    Regular(re) => if re.negated { "!pcre" } else { "pcre" }
    Literal(c) => if c.negated { "!content" } else { "content" }
    BytesOp(b) =>
      match b.kind {
        Present(_) => "isdataat"
        Compare(_, _, _) => "byte_test"
        Jump => "byte_jump"
        Extract(_) => "byte_extract"
        Compute(_, _, _) => "byte_math"
      }
    Size(_) => "bsize"
    Query(label, _) => label
  }
}

///|
fn Evaluation::step(
  self : Evaluation,
  program : Program,
  trial : Attempt,
  result : Choice?,
) -> Unit {
  if self.steps is None {
    return
  }
  let op = program.ops[trial.step]
  let label = "\{program.name} #\{trial.step+1} \{op.label()}"
  if self.stopped {
    self.log("[limit] " + label)
    return
  }
  guard result is Some(next) else {
    self.log("[fail] \{label} cursor=\{trial.state.cursor}")
    return
  }
  if ((op is Literal(c) && !c.negated) || (op is Regular(re) && !re.negated)) &&
    next.state.path is Some(path) {
    self.log("[ok] \{label} [\{path.span.start},\{path.span.end})")
  } else {
    self.log("[ok] \{label} cursor=\{next.state.cursor}")
  }
}

///|
/// Evaluate a chosen rule even if its fast pattern is absent. A call consumes
/// the event once, including the side effects of the rest of the ruleset.
pub fn Engine::explain(
  self : Engine,
  event : @packet.Event,
  sid : UInt32,
) -> Array[String] raise @rules.ParseError {
  for i, rule in self.rules {
    if rule.id() == sid {
      let lines = []
      ignore(self.scan(event, Some(i), Some(lines)))
      return lines
    }
  }
  raise @rules.Invalid({ line: 1, column: 1, }, "unknown sid \{sid}")
}

///|
/// SIDs stopped by their step or recursion budget on the most recent event.
pub fn Engine::limited_sids(self : Engine) -> Array[UInt32] {
  self.limited.copy()
}
