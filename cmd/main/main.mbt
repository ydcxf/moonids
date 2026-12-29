///|
/// The Wasm-GC runtime currently routes stderr to stdout. Keep JSONL
/// machine-readable there, including warnings on otherwise valid captures.
#cfg(target="wasm-gc")
fn diagnostic(message : String) -> Unit {
  let row : Json = { "event_type": "diagnostic", "message": Json(message) }
  println(row.stringify())
}

///|
#cfg(not(target="wasm-gc"))
fn diagnostic(message : String) -> Unit {
  eprintln(message)
}

///|
fn print_issue(path : String, issue : @moonids.Issue) -> Unit {
  let level = match issue.level {
    Error => "error"
    Unsupported => "unsupported"
    Warning => "warning"
  }
  diagnostic(
    "\{path}:\{issue.location.line}:\{issue.location.column}: \{level}: \{issue.message}",
  )
}

///|
fn check(path : String, vars : String?, skip : Bool) -> Int32 raise {
  let report = @lint.check(@fs.read_file_to_string(path), read_vars(vars))
  for issue in report.issues {
    print_issue(path, issue)
  }
  println(
    "\{report.parsed_count} parsed, \{report.compiled.length()} compiled, \{report.issues.length()} diagnostics",
  )
  if report.can_run(skip_unsupported=skip) {
    0
  } else {
    1
  }
}

///|
fn inventory(
  paths : ArrayView[String],
  profile~ : String? = None,
) -> Int32 raise {
  let variables = read_vars(profile)
  let mut errors = 0
  for path in paths {
    let input = @fs.read_file_to_string(path)
    let coverage = if profile is Some(_) {
      Some(@lint.coverage(input, variables))
    } else {
      None
    }
    let stats = match coverage {
      Some(c) => c.inventory
      None => @lint.inventory(input)
    }
    errors += stats.syntax_errors.length()
    for issue in stats.syntax_errors {
      diagnostic(
        "\{path}:\{issue.location.line}:\{issue.location.column}: error: \{issue.message}",
      )
    }
    let json : Json = {
      "file": Json(path),
      "parsed_rules": Json(stats.parsed_count),
      "syntax_errors": Json(stats.syntax_errors.length()),
      "rules_using_unsupported_features": Json(
        stats.rules_using_unsupported_features,
      ),
      "supported_keywords": Json(stats.supported_keywords),
      "unsupported_keywords": Json(stats.unsupported_keywords),
      "unsupported_actions": Json(stats.unsupported_actions),
      "unsupported_protocols": Json(stats.unsupported_protocols),
    }
    if coverage is Some(c) && json is Object(map) {
      map["compiled_rules"] = Json(c.compiled)
      map["rejected_rules"] = Json(c.rejected)
      map["error_counts"] = Json(c.errors)
    }
    println(json.stringify())
  }
  if errors == 0 {
    0
  } else {
    1
  }
}

///|
fn run(
  path : String,
  packets : String,
  vars : String?,
  skip : Bool,
  human : Bool,
  explain~ : UInt32? = None,
) -> Int32 raise {
  let rules = @moonids.load(
    @fs.read_file_to_string(path),
    read_vars(vars),
    skip_unsupported=skip,
  )
  for issue in rules.issues {
    print_issue(path, issue)
  }
  guard rules.engine is Some(engine) else { return 1 }
  let input = read_events(packets)
  if explain is Some(sid) {
    let mut limited = false
    for i, event in input {
      let steps = engine.explain(event, sid)
      println("packet \{i+1} sid \{sid} \{event.packet.timestamp}")
      for step in steps {
        println("  " + step)
      }
      if engine.limited_sids().contains(sid) {
        limited = true
      }
    }
    return if limited { 1 } else { 0 }
  }
  // Reject incomplete scans before emitting any partial result.
  let alerts = []
  for i, event in input {
    alerts.push(engine.inspect_event(event))
    let limits = engine.limited_sids()
    if !limits.is_empty() {
      diagnostic("packet \{i+1} exceeded the match limit for sid \{limits[0]}")
      return 1
    }
  }
  for i, event in input {
    for alert in alerts[i] {
      if human {
        println(@output.format_finding(event, alert))
      } else {
        println(@output.eve_finding(event, alert).stringify())
      }
    }
  }
  0
}

///|
fn usage() -> Unit {
  diagnostic("Usage:")
  diagnostic(
    "  moon run cmd/main -- explain <rules> <packets.json|capture.pcap> --sid <id> [--vars <json>] [--skip-unsupported]",
  )
  diagnostic("  moon run cmd/main")
  diagnostic(
    "  moon run cmd/main -- check <rules> [--vars <json>] [--skip-unsupported]",
  )
  diagnostic("  moon run cmd/main -- check --inventory <rules>...")
  diagnostic(
    "  moon run cmd/main -- check --coverage --vars <profile.json> <rules>...",
  )
  diagnostic(
    "  moon run cmd/main -- run <rules> <packets.json|capture.pcap> [--vars <json>] [--skip-unsupported] [--summary]",
  )
}

///|
struct Flags {
  vars : String?
  skip : Bool
  summary : Bool
}

///|
fn parse_flags(
  args : ArrayView[String],
  allow_summary : Bool,
) -> Flags raise CliError {
  let mut vars = None
  let mut skip = false
  let mut summary = false
  let mut i = 0
  while i < args.length() {
    match args[i] {
      "--vars" if vars is None &&
        i + 1 < args.length() &&
        !args[i + 1].has_prefix("--") => {
        i += 1
        vars = Some(args[i])
      }
      "--skip-unsupported" if !skip => skip = true
      "--summary" if allow_summary && !summary => summary = true
      flag => raise InvalidInput("invalid or repeated option '\{flag}'")
    }
    i += 1
  }
  { vars, skip, summary, }
}

///|
fn execute(args : ArrayView[String]) -> Int32 raise {
  match args {
    [] =>
      run(
        "examples/demo.rules",
        "examples/packets.json",
        Some("examples/vars.json"),
        false,
        false,
      )
    ["--help"] | ["-h"] => {
      usage()
      0
    }
    ["check", "--coverage", "--vars", profile, .. files] if !files.is_empty() =>
      inventory(files, profile=Some(profile))
    ["check", "--inventory", .. files] if !files.is_empty() => inventory(files)
    ["check", file, .. rest] if !file.has_prefix("--") => {
      let flags = parse_flags(rest, false)
      check(file, flags.vars, flags.skip)
    }
    ["explain", file, packets, "--sid", id, .. rest] if !file.has_prefix("--") &&
      !packets.has_prefix("--") => {
      let sid = @string.parse_uint(id) catch {
        _ => raise InvalidInput("expected a positive sid")
      }
      if sid == 0 {
        raise InvalidInput("expected a positive sid")
      }
      let flags = parse_flags(rest, false)
      run(file, packets, flags.vars, flags.skip, false, explain=Some(sid))
    }
    ["run", file, packets, .. rest] if !file.has_prefix("--") &&
      !packets.has_prefix("--") => {
      let flags = parse_flags(rest, true)
      run(file, packets, flags.vars, flags.skip, flags.summary)
    }
    _ => {
      usage()
      2
    }
  }
}

///|
#cfg(target="js")
fn cli_args() -> ArrayView[String] {
  // Node reserves both the interpreter and the script path.
  let args = @env.args()
  args[args.length().min(2):]
}

///|
#cfg(not(target="js"))
fn cli_args() -> ArrayView[String] {
  let args = @env.args()
  args[args.length().min(1):]
}

///|
fn main {
  let status = execute(cli_args()) catch {
    InvalidInput(message) => {
      diagnostic("moonids: \{message}")
      2
    }
    @rules.Invalid(_, message) => {
      diagnostic("moonids: \{message}")
      1
    }
    @fs.IOError(message) => {
      diagnostic("moonids: \{message}")
      1
    }
    error => {
      diagnostic("moonids: \{error}")
      1
    }
  }
  if status != 0 {
    @env.exit(status)
  }
}
