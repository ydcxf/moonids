///|
/// Named, read-only callbacks supplied by the embedding application.
/// Return None for unavailable data. Only Some(false) proves non-membership.
/// Callbacks receive the full buffer and should be free of side effects.
pub(all) struct Lookups {
  datasets : Map[String, (Bytes) -> Bool?]
  reputations : Map[String, (Bytes) -> Int32?]
}

///|
pub fn Lookups::empty() -> Lookups {
  { datasets: Map([]), reputations: Map([]), }
}

///|
fn valid_lookup_name(name : String) -> Bool {
  if name.is_empty() || name.length() > 128 {
    return false
  }
  for c in name {
    if !(c is ('a'..<='z' | 'A'..<='Z' | '0'..<='9' | '_' | '-' | '.')) {
      return false
    }
  }
  true
}

///|
fn custom_buffer(key : @rules.Keyword) -> String raise @rules.ParseError {
  let v = required_value(key)
  if !valid_lookup_name(v.text) ||
    v.text == "payload" ||
    sticky_buffer(v.text) is Some(_) ||
    legacy_buffer(v.text) is Some(_) {
    raise @rules.Invalid(v.location, "invalid or reserved custom buffer name")
  }
  v.text
}

///|
/// A valid query for an unregistered table, a writer or a file-backed lookup
/// is unsupported. Malformed queries remain errors under --skip-unsupported.
fn Lookups::resolve(
  self : Lookups,
  key : @rules.Keyword,
) -> Operation? raise @rules.ParseError {
  let v = required_value(key)
  let parts = v.text.split(",").map(s => s.trim().to_owned()).collect()
  let membership = key.name == "dataset"
  let arity = if membership { 2 } else { 3 }
  if parts.length() < arity || parts.any(s => s.is_empty()) {
    raise @rules.Invalid(v.location, "invalid lookup parameters")
  }
  let name = parts[if membership { 1 } else { 0 }]
  if !valid_lookup_name(name) {
    raise @rules.Invalid(v.location, "invalid lookup name")
  }
  if parts.length() != arity &&
    !(parts.length() == arity + 1 && parts[arity] == "type string") {
    return None
  }
  if membership {
    if parts[0] is ("set" | "unset") {
      return None
    }
    if !(parts[0] is ("isset" | "isnotset")) {
      raise @rules.Invalid(v.location, "invalid dataset operation")
    }
    let expected = parts[0] == "isset"
    guard self.datasets.get(name) is Some(query) else { return None }
    Some(Query("dataset", data => query(data) == Some(expected)))
  } else {
    let op = parts[1]
    if !(op is ("=" | ">" | "<" | ">=" | "<=")) {
      raise @rules.Invalid(v.location, "invalid reputation comparison")
    }
    let n = unsigned(parts[2], 65535, v.location)
    let condition : Bound = { op, n, upper: 0, }
    guard self.reputations.get(name) is Some(query) else { return None }
    Some(
      Query("datarep", data => {
        query(data) is Some(value) && condition.accept(value)
      }),
    )
  }
}
