///|
/// Produce an EVE-style alert with an extension for zero-based payload spans.
pub fn eve(packet : @packet.Packet, alert : @packet.Alert) -> Json {
  let spans : Array[Json] = [
    for span in alert.matches => {
      { "start": Json(span.start), "end": Json(span.end) }
    }
  ]
  let event : Map[String, Json] = {
    "timestamp": Json(packet.timestamp),
    "event_type": Json("alert"),
    "src_ip": Json(packet.src_ip),
    "dest_ip": Json(packet.dest_ip),
    "proto": Json(packet.protocol.name()),
    "alert": {
      "action": Json("allowed"),
      "gid": Json(alert.gid),
      "signature_id": Json(alert.sid),
      "rev": Json(alert.rev),
      "signature": Json(alert.msg),
      "category": Json(alert.category),
      "severity": Json(alert.severity),
    },
    "moonids": { "payload_matches": Json::array(spans) },
  }
  if packet.src_port is Some(port) {
    event["src_port"] = Json(port)
  }
  if packet.dest_port is Some(port) {
    event["dest_port"] = Json(port)
  }
  Json::object(event)
}

///|
fn preview(payload : Bytes, span : @packet.Span) -> String {
  if span.start < 0 || span.end > payload.length() || span.end <= span.start {
    return ""
  }
  let digits : Array[Char] = [ for ch in "0123456789abcdef" => ch ]
  let out = StringBuilder()
  let count = (span.end - span.start).min(16)
  for i in 0..<count {
    if i != 0 {
      out.write_char(' ')
    }
    let byte = payload[span.start + i].to_int()
    out.write_char(digits[byte / 16])
    out.write_char(digits[byte % 16])
  }
  if span.end - span.start > count {
    out.write_string(" ...")
  }
  out.to_string()
}

///|
pub fn summary(packet : @packet.Packet, alert : @packet.Alert) -> String {
  let out = StringBuilder()
  out.write_string(
    "sid \{alert.sid} rev \{alert.rev} \{packet.protocol.name()} \{packet.src_ip} -> \{packet.dest_ip} \{alert.msg}",
  )
  for span in alert.matches {
    out.write_string(
      " [\{span.start},\{span.end}) {\{preview(packet.payload, span)}}",
    )
  }
  out.to_string()
}
