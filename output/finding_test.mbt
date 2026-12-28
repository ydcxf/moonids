///|
test "EVE identifies the buffer and keeps raw payload matches separate" {
  let p : @packet.Packet = {
    timestamp: "0",
    protocol: Tcp,
    src_ip: "192.0.2.1",
    dest_ip: "192.0.2.2",
    src_port: Some(40000),
    dest_port: Some(80),
    payload: b"GET /%61 HTTP/1.1\r\n\r\n",
  }
  let e = p.decode()
  let alert : @packet.Alert = {
    sid: 9,
    gid: 1,
    rev: 1,
    msg: "synthetic",
    category: "demo",
    severity: 3,
    matches: [{ start: 0, end: 3, }, { start: 0, end: 2, }],
  }
  let f : @matcher.Finding = {
    action: "drop",
    target: Some("src_ip"),
    alert,
    buffers: ["payload", "http.uri"],
    instances: [0, 0],
  }
  let json = @output.eve_finding(e, f)
  guard json is Object(map) else { fail("not an EVE object") }
  let expected : Json = {
    "rule_action": "drop",
    "payload_matches": [{ "start": 0, "end": 3 }],
    "matches": [
      { "start": 0, "end": 3, "buffer": "payload", "instance": 0 },
      { "start": 0, "end": 2, "buffer": "http.uri", "instance": 0 },
    ],
  }
  assert_eq(map["moonids"], expected)
  guard map["alert"] is Object(fields) else { fail("missing alert") }
  let target : Json = { "ip": "192.0.2.1", "port": 40000 }
  let source : Json = { "ip": "192.0.2.2", "port": 80 }
  assert_eq(fields["source"], source)
  assert_eq(fields["target"], target)
  assert_eq(map["app_proto"], Json("http"))
  assert_true(@output.format_finding(e, f).contains("http.uri[0,2) {2f 61}"))
}
