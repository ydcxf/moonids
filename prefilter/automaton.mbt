///|
/// A byte pattern associated with an index into a ruleset.
pub(all) struct Pattern {
  bytes : Bytes
  nocase : Bool
  rule_index : Int32
}

///|
priv struct State {
  edges : Map[Byte, Int32]
  outputs : Array[Int32]
  mut failure : Int32
  mut output_link : Int32
}

///|
priv struct Automaton {
  states : Array[State]
  folded : Bool
}

///|
struct Index {
  exact : Automaton
  folded : Automaton
}

///|
fn State::new() -> State {
  { edges: {}, outputs: [], failure: 0, output_link: 0, }
}

///|
/// Fold only ASCII letters. Other bytes retain their original values.
pub fn fold_ascii(byte : Byte) -> Byte {
  if byte >= b'A' && byte <= b'Z' {
    (byte.to_int() + 32).to_byte()
  } else {
    byte
  }
}

///|
fn Automaton::normalize(self : Automaton, byte : Byte) -> Byte {
  if self.folded {
    fold_ascii(byte)
  } else {
    byte
  }
}

///|
fn Automaton::insert(self : Automaton, pattern : Pattern) -> Unit {
  let mut state = 0
  for raw in pattern.bytes {
    let key = self.normalize(raw)
    let edges = self.states[state].edges
    match edges.get(key) {
      Some(next) => state = next
      None => {
        let next = self.states.length()
        self.states.push(State::new())
        edges[key] = next
        state = next
      }
    }
  }
  self.states[state].outputs.push(pattern.rule_index)
}

///|
fn Automaton::advance(self : Automaton, start : Int32, key : Byte) -> Int32 {
  let mut state = start
  for ;; {
    match self.states[state].edges.get(key) {
      Some(next) => return next
      None if state == 0 => return 0
      None => state = self.states[state].failure
    }
  }
}

///|
fn Automaton::finish(self : Automaton) -> Unit {
  let queue = []
  for _, child in self.states[0].edges {
    queue.push(child)
  }
  let mut cursor = 0
  while cursor < queue.length() {
    let parent = self.states[queue[cursor]]
    for key, child in parent.edges {
      let fallback = self.advance(parent.failure, key)
      let node = self.states[child]
      node.failure = fallback
      let target = self.states[fallback]
      node.output_link = if target.outputs.is_empty() {
        target.output_link
      } else {
        fallback
      }
      queue.push(child)
    }
    cursor += 1
  }
}

///|
fn Automaton::scan(
  self : Automaton,
  payload : Bytes,
  hits : Map[Int32, Unit],
) -> Unit {
  if self.states.length() == 1 {
    return
  }
  let mut state = 0
  for raw in payload {
    state = self.advance(state, self.normalize(raw))
    let mut suffix = state
    while suffix != 0 {
      let node = self.states[suffix]
      for index in node.outputs {
        hits[index] = ()
      }
      suffix = node.output_link
    }
  }
}

///|
/// Build separate automata so case-sensitive and ASCII-folded rules never mix.
pub fn Index::new(patterns : ArrayView[Pattern]) -> Index {
  let exact : Automaton = { states: [State::new()], folded: false, }
  let folded : Automaton = { states: [State::new()], folded: true, }
  for pattern in patterns {
    if !pattern.bytes.is_empty() {
      if pattern.nocase {
        folded.insert(pattern)
      } else {
        exact.insert(pattern)
      }
    }
  }
  exact.finish()
  folded.finish()
  { exact, folded, }
}

///|
/// Return rule indices with at least one matching indexed pattern, in ascending order.
pub fn Index::candidates(self : Index, payload : Bytes) -> Array[Int32] {
  let found : Map[Int32, Unit] = Map([])
  self.exact.scan(payload, found)
  self.folded.scan(payload, found)
  let result = [ for index, _ in found => index ]
  result.sort()
  result
}
