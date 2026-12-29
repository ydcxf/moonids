"""Generate harmless, self-contained classic PCAPs and compare ordered alerts.

Uses only the Python standard library to construct test inputs and run two
offline CLIs. All traffic stays in temporary files. No sockets or live input.
"""
import argparse
import collections
import ipaddress
import json
from pathlib import Path
import struct
import subprocess
import tempfile

CLIENT = ipaddress.ip_address("192.0.2.9").packed
SERVER = ipaddress.ip_address("198.51.100.7").packed
FIRST_PORT = 40000
HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(n for (n,) in struct.iter_unpack("!H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return 0xFFFF ^ total


def frame(client, port, data, *, udp=False, reverse=False, flags=24, seq=1, ack=1):
    src, dst, sport, dport = CLIENT, SERVER, client, port
    if reverse:
        src, dst, sport, dport = dst, src, dport, sport
    if udp:
        proto, position = 17, 6
        head = struct.pack("!4H", sport, dport, len(data) + 8, 0)
    else:
        proto, position = 6, 16
        head = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 80, flags, 8192, 0, 0)
    body = head + data
    pseudo = struct.pack("!4s4sBBH", src, dst, 0, proto, len(body))
    check = checksum(pseudo + body) or 0xFFFF
    body = body[:position] + struct.pack("!H", check) + body[position + 2:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0x4000, 64,
                     proto, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01\x08\0" + ip + body


def connection(client, port, request, reply):
    """Handshake, complete request, optional response, acknowledgments and FIN."""
    def tcp(data=b"", flags=16, seq=101, ack=201, reverse=False):
        return frame(client, port, data, flags=flags, seq=seq, ack=ack, reverse=reverse)

    yield tcp(flags=2, seq=100, ack=0)
    yield tcp(flags=18, seq=200, ack=101, reverse=True)
    yield tcp()
    yield tcp(request, flags=24)
    c, s = 101 + len(request), 201
    yield tcp(seq=s, ack=c, reverse=True)
    if reply:
        yield tcp(reply, flags=24, seq=s, ack=c, reverse=True)
        s += len(reply)
        yield tcp(seq=c, ack=s)
    yield tcp(flags=17, seq=c, ack=s)
    yield tcp(flags=17, seq=s, ack=c+1, reverse=True)
    yield tcp(seq=c+1, ack=s+1)


def dns(name, identifier):
    labels = b"".join(bytes([len(s)]) + s for s in name.split(b"."))
    return struct.pack("!6H", identifier, 256, 1, 0, 0, 0) + labels + b"\0\0\x01\0\x01"


def vector(data, width=2):
    return len(data).to_bytes(width, "big") + data


def hello(name):
    sni = b"\0\0" + vector(vector(b"\0" + vector(name)))
    hello = b"\x03\x03" + bytes(range(32)) + b"\0\0\x02\xc0\x2f\x01\0" + vector(sni)
    return b"\x16\x03\x01" + vector(b"\x01" + vector(hello, 3))


class Corpus:
    def __init__(self, directory):
        self.directory = directory
        self.rules = {}
        self.cases = {}
        self.expected = []
        self.trace = bytearray(HEADER)
        self.frames = 0

    def rule(self, sid, header, options):
        self.rules[sid] = f'alert {header} (msg:"MoonIDS example {sid}"; {options} sid:{sid}; rev:1;)'

    def add(self, label, port, data, expected, reply=b"", udp=False):
        client = FIRST_PORT + len(self.cases)
        self.cases[client] = label
        self.expected.extend((client, sid) for sid in expected)
        frames = [frame(client, port, data, udp=True)] if udp else connection(client, port, data, reply)
        case = bytearray(HEADER)
        for packet in frames:
            self.frames += 1
            record = struct.pack("<4I", 1767225600 + self.frames // 1000,
                                 self.frames % 1000 * 1000, len(packet), len(packet)) + packet
            case.extend(record)
            self.trace.extend(record)
        (self.directory / f"{client}-{label}.pcap").write_bytes(case)

    def write(self):
        (self.directory / "all.pcap").write_bytes(self.trace)
        (self.directory / "cases.rules").write_text("\n".join(self.rules.values()) + "\n", encoding="ascii")
        (self.directory / "expected.json").write_text(json.dumps(self.expected), encoding="ascii")


def http_cases(c):
    checks = [
        'http.method; content:"POST"; bsize:4;',
        'http.uri; content:"/read"; startswith;',
        'http.uri.raw; content:"%72ead";',
        'http.host; content:"books.test"; endswith;',
        'http.user_agent; content:"Reader"; nocase;',
        'http.cookie; content:"theme=green";',
        'http.request_body; content:"book=map";',
        r'pcre:"/^\/index\?[a-z]+=[0-9]+$/U";',
        'content:"/item/"; http_uri;',
        'content:"X-Color|3a 20|blue"; http_header;',
        'http.host.raw; content:"BOOKS.test:80";',
        r'http.host; pcre:"/^books[.]test$/i";',
        'http.uri; content:"/read"; bsize:5; fast_pattern;',
        'http.uri; content:"/read"; depth:5; endswith;',
        'http.uri; content:"read"; distance:1; within:4;',
        r'http.uri; pcre:"/^[/]read/R";',
        'http.host; bsize:10; dotprefix; content:".books.test"; startswith;',
        'http_header_names; content:"|0d 0a|Host|0d 0a|"; http_content_type; content:"text/plain";',
    ]
    # Several flows trigger two different signatures, in request/response order.
    c.rule(3100999, "http any 80 -> any any",
           'flow:established,to_client; http.stat_code; content:"202"; http.stat_msg; content:"Accepted";')
    for index, check in enumerate(checks):
        sid = 3100000 + index
        c.rule(sid, "http any any -> any 80",
               f'flow:established,to_server; content:"X-Case: h{index}|0d 0a|"; http_header; {check}')
        for i in range(12):
            yes = i % 2 == 0
            method = "GET" if index == 0 and not yes else "POST"
            path = f"/other/{i}"
            if yes:
                path = {1: f"/%72ead/{i}", 2: f"/%72ead/{i}", 7: f"/index?id={i}",
                        8: f"/item/{i}"}.get(index, path)
            elif index == 7:
                path = f"/index?id={i}x"
            # Keep port stripping and case normalization separately observable.
            # An additional version probe below tests their interaction.
            if index in (12, 13, 14, 15):
                path = "/read" if yes else ("/read2" if index in (12, 13) else "/xread")
            host = ("BOOKS.test" if i % 4 == 0 else "books.test:80") if yes else "x.test"
            if index in (10, 11) and yes:
                host = "BOOKS.test:80"
            agent = "rEaDeR" if yes else "viewer"
            theme = "green" if yes else "orange"
            color = "blue" if yes else "gray"
            media = "text/plain" if yes else "application/json"
            media_header = f"Content-Type: {media}\r\n" if index == 17 else ""
            body = f"book={'map' if yes else 'note'}&n={i}"
            request = (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n"
                       f"X-Case: h{index}\r\nX-Color: {color}\r\nUser-Agent: {agent}/{i}\r\n"
                       f"{media_header}Cookie: theme={theme}\r\nContent-Length: {len(body)}\r\n\r\n{body}")
            status = "202 Accepted" if i % 3 == 0 else "200 OK"
            reply = f"HTTP/1.1 {status}\r\nContent-Length: 2\r\n\r\nOK"
            expected = [sid] if yes else []
            if i % 3 == 0:
                expected.append(3100999)
            c.add(f"http-{index}-{i}", 80, request.encode(), expected, reply.encode())


def response_cases(c):
    c.rule(3150001, "http any 80 -> any any",
           'flow:established,to_client; file.data; content:"hello"; startswith;')
    c.rule(3150002, "http any any -> any 80",
           'flow:established,to_server; http.start; content:"Cookie: color=green|0d 0a 0d 0a|"; endswith;')
    for i in range(12):
        color = "green" if i % 2 == 0 else "red"
        payload = "hello" if i % 3 == 0 else "world"
        req = f"GET /books/{i} HTTP/1.1\r\nHost: books.test\r\nCookie: color={color}\r\n\r\n"
        resp = f"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{payload}"
        ids = ([3150002] if i % 2 == 0 else []) + ([3150001] if i % 3 == 0 else [])
        c.add(f"file-{i}", 80, req.encode(), ids, resp.encode())


def http_variable_cases(c):
    c.rule(3150003, "http any any -> any 80",
           'flow:established,to_server; http.uri; content:"/v/"; startswith; '
           'byte_extract:1,3,book.size,string,dec; http.request_body; '
           'byte_test:1,=,book.size,0,relative,string,dec;')
    c.rule(3150004, "http any 80 -> any any",
           'flow:established,to_client; file_data; content:"doc-"; pcre:"/^[0-9]+$/QR";')
    for i in range(12):
        size = 1 + i % 8
        body = str(size if i % 2 == 0 else size + 1)
        req = (f"POST /v/{size} HTTP/1.1\r\nHost: a.test\r\nContent-Length: 1\r\n\r\n{body}")
        doc = ("doc-" if i % 3 == 0 else "doc-r") + str(i)
        resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(doc)}\r\n\r\n{doc}"
        expected = ([3150003] if i % 2 == 0 else []) + ([3150004] if i % 3 == 0 else [])
        c.add(f"field-{i}", 80, req.encode(), expected, resp.encode())


def dns_cases(c):
    checks = [
        'content:".books.test"; endswith;',
        'content:"GreEn"; nocase;',
        'bsize:14;',
        r'pcre:"/^d3\.[a-z]+[0-9]+\.test$/";',
        'content:".lake.test"; endswith;',
        'content:"green";',
    ]
    for index, check in enumerate(checks):
        sid = 3200000 + index
        transform = {4: "dotprefix;", 5: "to_lowercase;"}.get(index, "")
        anchor = (".d" if index == 4 else "d") + str(index) + "."
        c.rule(sid, "dns any any -> any 53",
               f'dns.query; {transform} content:"{anchor}"; startswith; {check}')
        for i in range(12):
            yes = i % 2 == 0
            middle = [f"{i}.books" if yes else f"{i}.notes",
                      f"green{i}" if yes else f"blue{i}",
                      f"item{i:02d}" if yes else f"items{i:02d}",
                      f"a{i}" if yes else f"a{i}b",
                      f"{i}.lake" if yes else f"{i}.pond",
                      f"GREEN{i}" if yes else f"BLUE{i}"][index]
            c.add(f"dns-{index}-{i}", 53, dns(f"d{index}.{middle}.test".encode(), 20 + i),
                  [sid] if yes else [], udp=True)


def transport_cases(c):
    checks = [
        ('content:"ABC"; offset:1; depth:3;', lambda y, i: bytes([i]) + (b"ABC" if y else b"aABC")),
        ('content:"AB"; content:"CD"; distance:1; within:2;',
         lambda y, i: b"AB" + bytes([i]) + (b"CD" if y else b"XCD")),
        ('content:"note"; content:!"red";', lambda y, i: b"note" + (b"blue" if y else b"red") + bytes([i])),
        ('byte_test:2,=,0x1234,0,little;', lambda y, i: (b"4\x12" if y else b"\x124") + bytes([i])),
        ('byte_extract:1,0,n; byte_test:1,=,n,1;', lambda y, i: bytes([i, i if y else i+1])),
        ('byte_jump:1,0; content:"z"; within:1;', lambda y, i: bytes([i]) + b"."*i + (b"z" if y else b".z")),
        ('content:"ok"; isdataat:!1,relative;', lambda y, i: b"."*i + (b"ok" if y else b"ok!")),
        ('dsize:3<>11;', lambda y, i: bytes([i]) * (4 + i//2 if y else (3 if i < 6 else 11))),
        ('content:"tag"; nocase; fast_pattern; startswith;', lambda y, i: (b"Tag" if y else b".tag") + bytes([i])),
        (r'content:"item:"; pcre:"/^[0-9]+$/R";', lambda y, i: b"item:" + str(i).encode() + (b"" if y else b"x")),
        ('byte_test:1,=,10,0,bitmask 0xf0;', lambda y, i: bytes([(160 if y else 176) + i])),
        ('byte_test:2,<,50,0,string,dec;', lambda y, i: f"{i if y else i+50:02d}".encode()),
        ('byte_math:bytes 1, offset 0, oper +, rvalue 2, result n; byte_test:1,=,n,1;',
         lambda y, i: bytes([i, i+2 if y else i+3])),
        ('ttl:64; flags:PA; content:"go";', lambda y, i: bytes([i]) + (b"go" if y else b"no")),
        ('content:"a"; pcre:"/b(?=c)/";', lambda y, i: bytes([i]) + (b"abc" if y else b"abd")),
        ('byte_test:0,=,12,0,string,dec;', lambda y, i: (b"12." if y else b"11.") + bytes([i])),
        ('content:"key"; content:"end"; endswith;', lambda y, i: b"key" + bytes([i]) + (b"end" if y else b"end!")),
        ('content:"A"; pcre:"/B/"; nocase; fast_pattern;', lambda y, i: (b"aB" if y else b"ab") + bytes([i])),
        ('pcre:"/A/A"; content:"B"; within:1;', lambda y, i: (b"AAB" if y else b"ACAB") + bytes([i])),
        ('content:"a"; pcre:"/B/"; distance:2;', lambda y, i: (b"--aB" if y else b"a--B") + bytes([i])),
        (r'pcre:"/\x2G/";', lambda y, i: (b"\x02G" if y else b"2G") + bytes([i])),
        ('byte_extract:1,0,book.size; byte_test:1,=,book.size,1;',
         lambda y, i: bytes([i, i if y else i+1])),
        (r'pcre:"/^(?<tag>[a-z])(?P>tag)(?P=tag)[0-9]+$/";',
         lambda y, i: (b"aba" if y else b"abb") + str(i).encode()),
        ('byte_test:1,=,2,0,little,string,dec; byte_jump:1,0,big,string,dec; content:"z"; within:1;',
         lambda y, i: (b"2ABz" if y else b"2AzB") + bytes([i])),
    ]
    for index, (check, build) in enumerate(checks):
        port = 9000 + index
        sid = 3300000 + index
        c.rule(sid, f"tcp any any -> any {port}", "flow:to_server,established,no_stream; " + check)
        for i in range(12):
            yes = i % 2 == 0
            c.add(f"tcp-{index}-{i}", port, build(yes, i), [sid] if yes else [])
    c.rule(3400001, "tcp any any -> any 9200",
           'flow:established,to_server,no_stream; content:"open"; flowbits:set,readable; flowbits:noalert;')
    c.rule(3400002, "tcp any 9200 -> any any",
           'flow:established,to_client,no_stream; content:"read"; flowbits:isset,readable;')
    c.rule(3500001, "tls any any -> any 443",
           'flow:established,to_server; tls.sni; content:".books.test"; endswith;')
    c.rule(3600001, "udp any any -> any 9350", 'content:"|00 ff|demo"; startswith;')
    for i in range(12):
        yes = i % 2 == 0
        c.add(f"state-{i}", 9200, (b"open" if yes else b"closed") + bytes([i]),
              [3400002] if yes else [], b"read")
        name = f"item{i}." + ("books.test" if yes else "notes.test")
        c.add(f"tls-{i}", 443, hello(name.encode()), [3500001] if yes else [])
        c.add(f"udp-{i}", 9350, (b"\0\xffdemo" if yes else b"\0\xeedemo") + bytes([i]),
              [3600001] if yes else [], udp=True)


def tls_reply_cases(c):
    c.rule(3650001, "tls any 443 -> any any",
           'flow:established,to_client; ja3s.string; content:"771,49199,23-35"; '
           'ja3s.hash; content:"16cbdce5febc050c1a04fe40bc2e53f8";')
    for i in range(12):
        extensions = b"\0\x17\0\0\0\x23\0\0" if i % 2 == 0 else b"\0\x23\0\0"
        server = b"\x03\x03" + bytes(range(i, i+32)) + b"\0\xc0\x2f\0" + vector(extensions)
        response = b"\x16\x03\x03" + vector(b"\x02" + vector(server, 3))
        c.add(f"server-hello-{i}", 443, hello(f"item{i}.test".encode()),
              [3650001] if i % 2 == 0 else [], response)


def threshold_cases(c):
    # Different client ports keep the packets distinguishable in both EVE
    # streams. The by_src counter must still be shared across all 12 ports.
    for index, mode in enumerate(("limit", "threshold", "both", "detection_filter")):
        port, sid = 9400 + index, 3700000 + index
        prefix = "detection_filter:" if mode == "detection_filter" else f"threshold:type {mode}, "
        c.rule(sid, f"udp any any -> any {port}",
               f'content:"time"; {prefix}track by_src, count 2, seconds 60;')
        for i in range(12):
            hit = (i < 2, i % 2 == 1, i == 1, i >= 2)[index]
            c.add(f"{mode}-{i}", port, b"time" + bytes([i]), [sid] if hit else [], udp=True)


def execute(command):
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode:
        raise SystemExit(f"{command[0]} exited {result.returncode}\n{result.stdout[:1200]}\n{result.stderr[:2400]}")
    return result.stdout


def alerts(lines):
    found = []
    for line in lines:
        row = json.loads(line)
        if row.get("event_type") == "alert":
            client = max(row["src_port"], row["dest_port"])
            found.append((client, row["alert"]["signature_id"]))
    return found


def compare(c, label, actual):
    expected = c.expected
    print(f"{label}: {len(actual)} alerts, {len(set(sid for _, sid in actual))} distinct SIDs")
    if actual == expected:
        return True
    by_case = collections.defaultdict(list)
    wanted = collections.defaultdict(list)
    for port, sid in actual:
        by_case[port].append(sid)
    for port, sid in expected:
        wanted[port].append(sid)
    diffs = [(c.cases.get(p, p), wanted[p], by_case[p]) for p in sorted(set(wanted) | set(by_case))
             if wanted[p] != by_case[p]]
    print(f"{label}: {len(diffs)} mismatched cases; first differences {diffs[:8]}")
    for k, (a, b) in enumerate(zip(expected, actual)):
        if a != b:
            print(f"First sequence difference #{k+1}: expected {a}, got {b}")
            break
    return False


def inspect_both(c, args):
    directory = c.directory
    c.write()
    rules, pcap = str(directory / "cases.rules"), str(directory / "all.pcap")
    moonids = ["moon", "run", "cmd/main", "--target", args.target, "--release", "--"]
    output = execute(moonids + ["run", rules, pcap])
    (directory / "moonids.jsonl").write_text(output, encoding="utf-8")
    local = alerts(output.splitlines())
    log = directory / "oracle"
    log.mkdir()
    execute([args.suricata, "-c", str(args.config), "-S", rules, "-r", pcap,
             "--runmode", "single", "--set", "unix-command.enabled=no", "--init-errors-fatal", "-l", str(log)])
    with (log / "eve.json").open(encoding="utf-8") as stream:
        reference = alerts(stream)
    return local, reference


def host_probe(directory, args):
    """Regression for a version-specific difference from the published docs.

    Both 7.0.3 and 7.0.15 preserve case when splitting a Host header with an
    explicit port. An absolute URI instead supplies a lowercased authority.
    Keep both case-sensitive signatures and a response control in every run.
    """
    directory.mkdir()
    c = Corpus(directory)
    prefix = 'flow:established,to_server; content:"X-Case: h3|0d 0a|"; http_header; http.host; '
    c.rule(3100003, "http any any -> any 80", prefix + 'content:"books.test"; endswith;')
    c.rule(3100998, "http any any -> any 80", prefix + 'pcre:"/^BOOKS[.]test$/";')
    c.rule(3100999, "http any 80 -> any any",
           'flow:established,to_client; http.stat_code; content:"202";')
    for i in range(0, 12, 2):
        for absolute in (False, True):
            name = "BOOKS.test:80"
            target = (f"http://{name}" if absolute else "") + f"/other/{i}"
            req = f"GET {target} HTTP/1.1\r\nHost: {name}\r\nX-Case: h3\r\n\r\n"
            c.add(f"host-{absolute}-{i}", 80, req.encode(), [3100003 if absolute else 3100998, 3100999],
                  b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
    local, reference = inspect_both(c, args)
    if local != c.expected or reference != c.expected:
        compare(c, "MoonIDS (host)", local)
        compare(c, "Suricata (host)", reference)
        raise SystemExit("Host/port regression")
    print("Host/port probe: all 12 requests and 24 alerts agree in order")


def regex_probe(directory, args):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from regex_cases import add_cases
    directory.mkdir()
    c = Corpus(directory)
    add_cases(c)
    if args.generate_only:
        c.write()
        return
    local, reference = inspect_both(c, args)
    valid = compare(c, "MoonIDS (regex)", local)
    if not compare(c, "Suricata (regex)", reference) or not valid:
        raise SystemExit("Regex or HTTP buffer regression")
    print(f"Regex probe: {len(c.rules)} rules, {len(c.cases)} cases, {len(c.expected)} alerts agree in order")


def replay(directory, args):
    c = Corpus(directory)
    http_cases(c)
    response_cases(c)
    http_variable_cases(c)
    dns_cases(c)
    transport_cases(c)
    tls_reply_cases(c)
    threshold_cases(c)
    print(f"{len(c.cases)} scenarios, {len(c.rules)} rules, {c.frames} frames, {len(c.expected)} expected alerts")
    if len(c.cases) < 250:
        raise SystemExit("Differential suite must contain at least 250 scenarios")
    if args.generate_only:
        c.write()
        regex_probe(directory / "regex-probe", args)
        print(f"Wrote cases.rules, all.pcap, expected.json and per-scenario captures in {directory}")
        return
    print(execute([args.suricata, "-V"]).strip())
    local, reference = inspect_both(c, args)
    ok = compare(c, "MoonIDS", local)
    ok = compare(c, "Suricata", reference) and ok
    if not ok or local != reference:
        raise SystemExit("Ordered (scenario, SID) sequences differ")
    print("PASS: exact SID, multiplicity, scenario and order agreement")
    host_probe(directory / "host-probe", args)
    regex_probe(directory / "regex-probe", args)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suricata", default="suricata")
    parser.add_argument("--config", type=Path, default=Path("/etc/suricata/suricata.yaml"))
    parser.add_argument("--target", choices=["native", "wasm", "wasm-gc", "js"], default="wasm")
    parser.add_argument("--out", type=Path, help="Keep fixtures in a new directory outside the checkout")
    parser.add_argument("--generate-only", action="store_true",
                        help="Write synthetic fixtures without invoking either engine (requires --out)")
    args = parser.parse_args()
    if args.generate_only and not args.out:
        parser.error("--generate-only requires --out pointing at a new directory")
    if args.out:
        args.out.mkdir(parents=True, exist_ok=False)
        replay(args.out.resolve(), args)
    else:
        with tempfile.TemporaryDirectory(prefix="moonids-") as tmp:
            replay(Path(tmp), args)
