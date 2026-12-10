///|
test "EVE serializes event fields and escapes message text" {
  let packet : @packet.Packet = {
    timestamp: "2026-01-01T00:00:00.000000+0000",
    protocol: Tcp,
    src_ip: "192.0.2.10",
    src_port: Some(1234),
    dest_ip: "198.51.100.20",
    dest_port: Some(80),
    payload: b"Hello",
  }
  let alert : @packet.Alert = {
    sid: 42,
    gid: 1,
    rev: 2,
    msg: "Demo \"hello\"",
    category: "example",
    severity: 3,
    matches: [{ start: 0, end: 5, }],
  }
  json_inspect(@output.eve(packet, alert), content={
    "timestamp": "2026-01-01T00:00:00.000000+0000",
    "event_type": "alert",
    "src_ip": "192.0.2.10",
    "dest_ip": "198.51.100.20",
    "proto": "TCP",
    "alert": {
      "action": "allowed",
      "gid": 1,
      "signature_id": 42,
      "rev": 2,
      "signature": "Demo \"hello\"",
      "category": "example",
      "severity": 3,
    },
    "moonids": { "payload_matches": [{ "start": 0, "end": 5 }] },
    "src_port": 1234,
    "dest_port": 80,
  })
  assert_true(@output.summary(packet, alert).contains("[0,5) {48 65 6c 6c 6f}"))
}
