///|
pub using @packet {
  type Packet,
  type Event,
  type Capture,
  type CaptureError,
  read_pcap,
  type Protocol,
  type Alert,
  type Span,
}

///|
pub using @rules {type Variables}

///|
pub using @matcher {type Engine, type Finding, type Lookups}

///|
pub using @lint {type Issue, type Level}

///|
pub(all) struct RuleSet {
  parsed_count : Int32
  compiled_count : Int32
  issues : Array[Issue]
  engine : Engine?
}

///|
/// Compile a ruleset. Explicitly allow skipping unsupported rules to run a partial set.
/// Syntax and semantic errors always prevent construction of an engine.
pub fn load(
  source : String,
  vars : Variables,
  skip_unsupported~ : Bool = false,
  lookups~ : Lookups = Lookups::empty(),
) -> RuleSet {
  let report = @lint.check(source, vars, lookups~)
  let engine = if report.can_run(skip_unsupported~) {
    Some(@matcher.Engine::from_rules(report.compiled))
  } else {
    None
  }
  {
    parsed_count: report.parsed_count,
    compiled_count: report.compiled.length(),
    issues: report.issues,
    engine,
  }
}
