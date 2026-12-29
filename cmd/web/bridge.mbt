///|
/// A worker owns one instance. Only integer values cross the Wasm boundary,
/// so the page does not depend on the compiler's heap or string layout.
priv struct Transfer {
  input : Array[Byte]
  mut output : Bytes
}

///|
let io : Transfer = { input: [], output: b"", }

///|
#export_name("reset")
pub fn reset() -> Unit {
  io.input.clear()
  io.output = b""
}

///|
#export_name("send")
pub fn send(value : Int32) -> Unit {
  if io.input.length() < 131072 {
    io.input.push(value.to_byte())
  }
}

///|
#export_name("byte_at")
pub fn byte_at(index : Int32) -> Int32 {
  if index >= 0 && index < io.output.length() {
    io.output[index].to_int()
  } else {
    -1
  }
}

///|
#export_name("inspect_packet")
pub fn inspect_packet() -> Int32 {
  let response = inspect_input() catch {
    error => error_message("输入无效。" + " \{error}")
  }
  io.output = @utf8.encode(response.stringify())
  io.output.length()
}

///|
#derive(FromJson)
priv struct Request {
  rule : String
  transport : String
  port : Int32
  bytes : Array[Int32]
}

///|
fn error_message(message : String) -> Json {
  { "error": Json(message) }
}

///|
fn inspect_input() -> Json raise {
  let request : Request = @json.from_json(
    @json.parse(@utf8.decode(Bytes::from_array(io.input))),
  )
  if request.port < 1 || request.port > 65535 {
    return error_message("端口范围为 1 到 65535。")
  }
  if !(request.transport is ("TCP" | "UDP")) {
    return error_message("请选择 TCP 或 UDP。")
  }
  if request.bytes.length() > 8192 || @utf8.encode(request.rule).length() > 4096 {
    return error_message(
      "规则最多 4096 字节，报文最多 8192 字节。",
    )
  }
  for n in request.bytes {
    if n < 0 || n > 255 {
      return error_message("字节超出范围。")
    }
  }
  let raw = Bytes::from_array([ for n in request.bytes => n.to_byte() ])
  let pkt : @moonids.Packet = {
    timestamp: "2026-01-01T00:00:00Z",
    protocol: if request.transport == "TCP" {
      Tcp
    } else {
      Udp
    },
    src_ip: "192.0.2.10",
    src_port: Some(53000),
    dest_ip: "198.51.100.20",
    dest_port: Some(request.port),
    payload: raw,
  }
  let decoded = pkt.decode()
  let event = { ..decoded, established: Some(true), to_server: Some(true), }
  let report = @lint.check(request.rule, @moonids.Variables::empty())
  let issues = [
    for issue in report.issues => {
      "第 \{issue.location.line} 行，第 \{issue.location.column} 列  \{issue.message}"
    }
  ]
  if !report.can_run() || report.compiled.length() != 1 {
    return {
      "error": "请提供一条可编译的规则。",
      "issues": Json(issues),
    }
  }
  let sid = report.compiled[0].id()
  let engine = @matcher.Engine::from_rules(report.compiled)
  let findings = engine.inspect_event(event)
  if !engine.limited_sids().is_empty() {
    return error_message(
      "已达到匹配预算，本次检测没有得出结论。",
    )
  }
  // Use fresh flow state for the step trace.
  let steps = @matcher.Engine::from_rules(report.compiled).explain(event, sid)
  let regions : Array[Json] = []
  let alerts : Array[Json] = []
  let data : Map[String, Array[Int32]] = Map([])
  for finding in findings {
    alerts.push(@output.eve_finding(event, finding))
    for i, span in finding.alert.matches {
      let name = finding.buffers[i]
      let index = finding.instances[i]
      let values = event.values(name)
      let key = if values.length() > 1 {
        name + " #" + (index + 1).to_string()
      } else {
        name
      }
      if !data.contains(key) && values.get(index) is Some(value) {
        data[key] = [ for b in value => b.to_int() ]
      }
      regions.push({
        "buffer": Json(key),
        "start": Json(span.start),
        "end": Json(span.end),
      })
    }
  }
  if data.is_empty() {
    data["payload"] = request.bytes
  }
  {
    "sid": Json(sid),
    "issues": Json(issues),
    "steps": Json(steps),
    "alerts": Json::array(alerts),
    "regions": Json::array(regions),
    "buffers": Json(data),
  }
}
