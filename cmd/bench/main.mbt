///|
/// A fixed mixed-hit workload. Constructing fixtures, console I/O and the
/// warm-up pass are deliberately outside both timed sections.
const ROUTES : Int32 = 1000

///|
const PACKETS : Int32 = 50000

///|
const LOADS : Int32 = 10

///|
const SAMPLES : Int32 = 5

///|
fn route(n : Int32) -> String {
  "/shelf/" + n.to_string().pad_start(4, '0')
}

///|
fn ruleset() -> String {
  let text = StringBuilder()
  for n in 0..<ROUTES {
    text.write_string(
      "alert http any any -> any 80 (http.method; content:\"GET\"; http.uri; content:\"\{route(n)}\"; startswith; endswith; sid:\{10000+n};)\n",
    )
  }
  text.to_string()
}

///|
fn packet(n : Int32) -> @moonids.Packet {
  let data = "GET \{route(n)} HTTP/1.1\r\nHost: books.test\r\nX-Pad: ".pad_end(
      124, 'x',
    ) +
    "\r\n\r\n"
  {
    timestamp: "2026-01-01T00:00:00Z",
    protocol: Tcp,
    src_ip: "192.0.2.1",
    src_port: Some(50000),
    dest_ip: "198.51.100.1",
    dest_port: Some(80),
    payload: @utf8.encode(data),
  }
}

///|
fn compile(source : String) -> @moonids.Engine {
  let r = @moonids.load(source, @moonids.Variables::empty())
  guard r.engine is Some(e) && e.rule_count() == ROUTES else {
    abort("benchmark did not compile every rule")
  }
  e
}

///|
fn scan(
  engine : @moonids.Engine,
  packets : Array[@moonids.Packet],
  n : Int32,
) -> Unit raise {
  let mut hits = 0
  for i in 0..<n {
    let k = i % packets.length()
    let result = engine.inspect(packets[k])
    if !result.is_empty() {
      if result.length() != 1 ||
        result[0].sid != (10000 + k / 4).reinterpret_as_uint() {
        abort("incorrect benchmark SID")
      }
      hits += 1
    }
  }
  if hits * 4 != n {
    abort("incorrect benchmark alert count")
  }
}

///|
fn elapsed(start : UInt64) -> Int32 {
  let end = @env.now()
  guard end > start else { abort("timer did not advance") }
  (end - start).to_int()
}

///|
fn main {
  let source = ruleset()
  let packets = [
    for i in 0..<(ROUTES * 4) => {
      packet(if i % 4 == 0 { i / 4 } else { ROUTES + i })
    }
  ]
  let warm = compile(source)
  scan(warm, packets, packets.length()) catch {
    _ => abort("warm-up failed")
  }
  let loads = []
  let scans = []
  for _ in 0..<SAMPLES {
    let begin = @env.now()
    for _ in 0..<LOADS {
      ignore(compile(source))
    }
    loads.push(elapsed(begin))
    let start = @env.now()
    scan(warm, packets, PACKETS) catch {
      _ => abort("scan failed")
    }
    scans.push(elapsed(start))
  }
  let times = loads.map(n => n.to_string()).join(",")
  let scan_times = scans.map(n => n.to_string()).join(",")
  println("load_ms_per_batch=\{times} scan_ms_per_batch=\{scan_times}")
  loads.sort()
  scans.sort()
  let compile_ms = loads[SAMPLES / 2].to_double() / LOADS.to_double()
  let pps = PACKETS * 1000 / scans[SAMPLES / 2]
  println(
    "bench: rules=\{ROUTES} packets=\{PACKETS} bytes=\{packets[0].payload.length()} alerts=\{PACKETS/4} median_load_ms=\{compile_ms} packets_per_second=\{pps}",
  )
}
