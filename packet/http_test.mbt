///|
fn tcp(data : Bytes) -> @packet.Packet {
  {
    timestamp: "0",
    protocol: Tcp,
    src_ip: "192.0.2.1",
    src_port: Some(50001),
    dest_ip: "192.0.2.2",
    dest_port: Some(80),
    payload: data,
  }
}

///|
test "expose original bytes even without an application decoder" {
  let event = tcp(b"\xff\xfe").decode()
  assert_eq(event.app_protocol, None)
  assert_eq(event.buffer("payload"), Some(b"\xff\xfe"))
  assert_eq(event.buffer("http.uri"), None)
}

///|
test "request line retains original URI and normalizes the path" {
  let event = tcp(
    b"GET /book/../a//%62?x=hello+world HTTP/1.1\r\nHost: Example.test:8080\r\n\r\n",
  ).decode()
  assert_eq(event.app_protocol, Some("http"))
  assert_eq(event.to_server, Some(true))
  assert_eq(event.buffer("http.method"), Some(b"GET"))
  assert_eq(event.buffer("http.protocol"), Some(b"HTTP/1.1"))
  assert_eq(event.buffer("http.uri"), Some(b"/a/b?x=hello world"))
  assert_eq(
    event.buffer("http.uri.raw"),
    Some(b"/book/../a//%62?x=hello+world"),
  )
  assert_eq(event.buffer("http.host"), Some(b"example.test"))
  assert_eq(event.buffer("http.host.raw"), Some(b"Example.test:8080"))
}

///|
test "header normalization excludes cookies and supports repeated fields" {
  let e = tcp(
    b"GET / HTTP/1.1\r\nuSer-aGent:  Test \t\r\nCookie: color=red\r\nX-a: a\r\nX-a: b\r\n\r\n",
  ).decode()
  assert_eq(e.buffer("http.user_agent"), Some(b"Test"))
  assert_eq(e.buffer("http.cookie"), Some(b"color=red"))
  assert_eq(e.buffer("http.header"), Some(b"uSer-aGent: Test\r\nX-a: a, b\r\n"))
  assert_eq(
    e.buffer("http.header_names"),
    Some(b"\r\nuSer-aGent\r\nCookie\r\nX-a\r\n\r\n"),
  )
  assert_eq(
    e.buffer("http.header.raw"),
    Some(b"uSer-aGent:  Test \t\r\nCookie: color=red\r\nX-a: a\r\nX-a: b\r\n"),
  )
}

///|
test "request body is binary safe and limited by Content-Length" {
  let e = tcp(
    b"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Type: image/test\r\n\r\n\xff\x00aNEXT",
  ).decode()
  assert_eq(e.buffer("http.request_body"), Some(b"\xff\x00a"))
  assert_eq(e.buffer("http.content_type"), Some(b"image/test"))
  assert_eq(e.buffer("http.response_body"), None)
}

///|
test "response status, message, and chunked body" {
  let e = tcp(
    b"HTTP/1.1 200 All Good\r\nTransfer-Encoding: chunked\r\nSet-Cookie: a=b\r\n\r\n2\r\nhi\r\n1;ok\r\n!\r\n0\r\n\r\n",
  ).decode()
  assert_eq(e.to_server, Some(false))
  assert_eq(e.buffer("http.stat_code"), Some(b"200"))
  assert_eq(e.buffer("http.stat_msg"), Some(b"All Good"))
  assert_eq(e.buffer("http.cookie"), Some(b"a=b"))
  assert_eq(e.buffer("http.response_body"), Some(b"hi!"))
}

///|
test "malformed HTTP is not invented from a header fragment" {
  for
    data in [
      b"GET / HTTP/1.1\r\n", b"this is text\r\n\r\n", b"HTTP/1.1 xyz\r\n\r\n", b"GET / HTTP/1.1\r\nBroken\r\n\r\n",
    ] {
    assert_eq(tcp(data).decode().app_protocol, None)
  }
}

///|
test "missing body bytes yield no synthetic complete body" {
  for
    data in [
      b"POST / HTTP/1.1\r\nContent-Length: 42\r\n\r\nok", b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nf\r\nhi",
    ] {
    assert_eq(tcp(data).decode().buffer("http.request_body"), None)
  }
}

///|
test "absolute target takes authority before Host" {
  let e = tcp(
    b"GET http://ABC.test:8888/info HTTP/1.0\r\nHost: other.test\r\n\r\n",
  ).decode()
  assert_eq(e.buffer("http.host"), Some(b"abc.test"))
  assert_eq(e.buffer("http.host.raw"), Some(b"ABC.test:8888"))
}

///|
test "URI decoding is single pass and byte preserving" {
  let e = tcp(b"GET /a+b/%ff/%2531/%xy?q=%2b HTTP/1.0\r\n\r\n").decode()
  assert_eq(e.buffer("http.uri"), Some(b"/a+b/\xff/%31/%xy?q=+"))
}

///|
test "event allows an upstream decoder to attach independent data" {
  let e = tcp(b"raw").decode()
  e.buffers["app.label"] = b"custom"
  assert_eq(e.buffer("app.label"), Some(b"custom"))
  assert_eq(e.packet.payload, b"raw")
}
