///|
#derive(Eq, Debug)
pub(all) enum Level {
  Error
  Unsupported
  Warning
}

///|
#derive(Debug)
pub(all) struct Issue {
  level : Level
  location : @rules.Location
  message : String
}

///|
pub(all) struct Report {
  parsed_count : Int32
  compiled : Array[@matcher.CompiledRule]
  issues : Array[Issue]
}

///|
pub fn Report::can_run(self : Report, skip_unsupported~ : Bool = false) -> Bool {
  for issue in self.issues {
    match issue.level {
      Error => return false
      Unsupported if !skip_unsupported => return false
      _ => ()
    }
  }
  true
}

///|
fn issue_from_error(error : @rules.ParseError) -> Issue {
  let @rules.Invalid(location, message) = error
  { level: Error, location, message, }
}

///|
fn unsupported_option(
  keyword : @rules.Keyword,
  lookups : @matcher.Lookups,
) -> String? {
  if @matcher.is_supported_keyword(keyword.name) {
    @matcher.unsupported_variant(keyword, lookups~)
  } else {
    Some(keyword.name)
  }
}

///|
fn check_support(
  rule : @rules.Rule,
  issues : Array[Issue],
  lookups : @matcher.Lookups,
) -> Bool {
  let before = issues.length()
  let header = rule.header
  if !@matcher.supports_action(header.action.text) {
    issues.push({
      level: Unsupported,
      location: header.action.location,
      message: "unsupported action '\{header.action.text}'",
    })
  }
  if !@matcher.supports_protocol(header.protocol.text) {
    issues.push({
      level: Unsupported,
      location: header.protocol.location,
      message: "unsupported protocol '\{header.protocol.text}'",
    })
  }
  for keyword in rule.keywords {
    if unsupported_option(keyword, lookups) is Some(name) {
      issues.push({
        level: Unsupported,
        location: keyword.location,
        message: "unsupported keyword '\{name}'",
      })
    }
  }
  issues.length() == before
}

///|
/// Check active rules for syntax, duplicate SIDs, supported features, and payload windows.
pub fn check(
  source : String,
  vars : @rules.Variables,
  lookups~ : @matcher.Lookups = @matcher.Lookups::empty(),
) -> Report {
  check_parsed(@rules.parse(source), vars, lookups)
}

///|
fn check_parsed(
  parsed : @rules.ParseReport,
  vars : @rules.Variables,
  lookups : @matcher.Lookups,
) -> Report {
  let issues : Array[Issue] = [
    for diagnostic in parsed.diagnostics => {
      {
        level: Error,
        location: diagnostic.location,
        message: diagnostic.message,
      }
    }
  ]
  let seen : Map[UInt32, @rules.Location] = Map([])
  let compiled = []
  for rule in parsed.rules {
    let can_compile = check_support(rule, issues, lookups)
    let location = rule.header.action.location
    let sid = @matcher.read_sid(rule) catch {
      error => {
        issues.push(issue_from_error(error))
        continue
      }
    }
    if seen.get(sid) is Some(first) {
      issues.push({
        level: Error,
        location,
        message: "duplicate sid \{sid}; first declared on line \{first.line}",
      })
      continue
    }
    seen[sid] = location
    if !can_compile {
      continue
    }
    try @matcher.compile_rule(rule, vars, lookups~) catch {
      error => issues.push(issue_from_error(error))
    } noraise {
      candidate => {
        compiled.push(candidate)
        if candidate.fast_pattern(0) is None {
          issues.push({
            level: Warning,
            location,
            message: "sid \{sid} has no content for fast pattern selection",
          })
        }
      }
    }
  }
  { parsed_count: parsed.rules.length(), compiled, issues, }
}

///|
pub(all) struct Inventory {
  parsed_count : Int32
  syntax_errors : Array[@rules.Diagnostic]
  supported_keywords : Map[String, Int32]
  unsupported_keywords : Map[String, Int32]
  unsupported_actions : Map[String, Int32]
  unsupported_protocols : Map[String, Int32]
  rules_using_unsupported_features : Int32
}

///|
fn count(table : Map[String, Int32], key : String) -> Unit {
  table[key] = table.get(key).unwrap_or(0) + 1
}

///|
/// Inspect syntax and keyword vocabulary without compiling rules or resolving variables.
pub fn inventory(source : String) -> Inventory {
  vocabulary(@rules.parse(source))
}

///|
fn vocabulary(parsed : @rules.ParseReport) -> Inventory {
  let supported_keywords : Map[String, Int32] = Map([])
  let unsupported_keywords : Map[String, Int32] = Map([])
  let unsupported_actions : Map[String, Int32] = Map([])
  let unsupported_protocols : Map[String, Int32] = Map([])
  let lookups = @matcher.Lookups::empty()
  let mut incompatible = 0
  for rule in parsed.rules {
    let mut unsupported = false
    let header = rule.header
    if !@matcher.supports_action(header.action.text) {
      count(unsupported_actions, header.action.text)
      unsupported = true
    }
    if !@matcher.supports_protocol(header.protocol.text) {
      count(unsupported_protocols, header.protocol.text)
      unsupported = true
    }
    for keyword in rule.keywords {
      match unsupported_option(keyword, lookups) {
        Some(name) => {
          count(unsupported_keywords, name)
          unsupported = true
        }
        None => count(supported_keywords, keyword.name)
      }
    }
    if unsupported {
      incompatible += 1
    }
  }
  {
    parsed_count: parsed.rules.length(),
    syntax_errors: parsed.diagnostics,
    supported_keywords,
    unsupported_keywords,
    unsupported_actions,
    unsupported_protocols,
    rules_using_unsupported_features: incompatible,
  }
}

///|
pub(all) struct Coverage {
  inventory : Inventory
  compiled : Int32
  rejected : Int32
  errors : Map[String, Int32]
}

///|
/// Parse once and compile with explicit variable bindings. Unsupported
/// signatures count once even if they contain multiple unsupported keywords.
/// Error counts are diagnostic occurrences, not an additional rule category.
pub fn coverage(source : String, vars : @rules.Variables) -> Coverage {
  let parsed = @rules.parse(source)
  let inventory = vocabulary(parsed)
  let report = check_parsed(parsed, vars, @matcher.Lookups::empty())
  let errors = Map([])
  for issue in report.issues {
    if issue.level is Error {
      count(errors, issue.message)
    }
  }
  let compiled = report.compiled.length()
  let rejected = inventory.parsed_count -
    inventory.rules_using_unsupported_features -
    compiled
  { inventory, compiled, rejected, errors, }
}
