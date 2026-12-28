///|
/// Represent a decoded match without pretending a normalized offset is a
/// wire offset. Offline inspection always leaves the original packet alone.
pub fn eve_finding(event : @packet.Event, finding : @matcher.Finding) -> Json {
  let alert = finding.alert
  let raw = []
  let matches : Array[Json] = []
  for i, span in alert.matches {
    let buffer = finding.buffers.get(i).unwrap_or("unknown")
    if buffer == "payload" {
      raw.push(span)
    }
    matches.push({
      "buffer": Json(buffer),
      "instance": Json(finding.instances.get(i).unwrap_or(0)),
      "start": Json(span.start),
      "end": Json(span.end),
    })
  }
  let result = eve(event.packet, { ..alert, matches: raw, })
  if result is Object(map) {
    if finding.target is Some(side) && map["alert"] is Object(fields) {
      let p = event.packet
      let src = endpoint(p.src_ip, p.src_port)
      let dst = endpoint(p.dest_ip, p.dest_port)
      fields["target"] = if side == "src_ip" { src } else { dst }
      fields["source"] = if side == "src_ip" { dst } else { src }
    }
    if event.app_protocol is Some(name) {
      map["app_proto"] = Json(name)
    }
    if map["moonids"] is Object(extra) {
      extra["rule_action"] = Json(finding.action)
      extra["matches"] = Json::array(matches)
    }
  }
  result
}

///|
pub fn format_finding(
  event : @packet.Event,
  finding : @matcher.Finding,
) -> String {
  let out = StringBuilder()
  out.write_string(summary(event.packet, { ..finding.alert, matches: [], }))
  out.write_string(" action=\{finding.action}")
  for i, span in finding.alert.matches {
    let name = finding.buffers.get(i).unwrap_or("unknown")
    let n = finding.instances.get(i).unwrap_or(0)
    let bytes = event.values(name).get(n).unwrap_or(b"")
    let label = if n == 0 { name } else { "\{name}#\{n}" }
    out.write_string(
      " \{label}[\{span.start},\{span.end}) {\{preview(bytes,span)}}",
    )
  }
  out.to_string()
}

///|
fn endpoint(ip : String, port : Int32?) -> Json {
  match port {
    Some(n) => { "ip": Json(ip), "port": Json(n) }
    None => { "ip": Json(ip) }
  }
}
