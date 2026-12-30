// Exercise the actual browser artifact, including repeat requests and UTF-8.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const bytes = readFileSync("_build/site/web.wasm");
const mod = new WebAssembly.Module(bytes);
assert.deepEqual(WebAssembly.Module.imports(mod), []);
const wasm = new WebAssembly.Instance(mod).exports;

function inspect(rule, payload, port = 80, transport = "TCP") {
  const data = JSON.stringify({rule, port, transport, bytes: [...Buffer.from(payload)]});
  wasm.reset();
  for (const byte of Buffer.from(data)) wasm.send(byte);
  const size = wasm.inspect_packet();
  return JSON.parse(Buffer.from(Array.from({length: size}, (_, i) => wasm.byte_at(i))));
}

const rule = 'alert http any any -> any 80 (msg:"Book lookup"; http.uri; content:"/books/"; pcre:"/^[0-9]{2}/R"; sid:1000001; rev:1;)';
const hit = inspect(rule, "GET /%62ooks/42?lang=zh HTTP/1.1\r\nHost: books.test\r\n\r\n");
assert.equal(hit.alerts[0].alert.signature_id, 1000001);
assert.deepEqual(hit.regions, [
  {buffer:"http.uri", start:0, end:7},
  {buffer:"http.uri", start:7, end:9},
]);
assert.equal(Buffer.from(hit.buffers["http.uri"]).toString(), "/books/42?lang=zh");
assert.equal(inspect(rule, "GET /books/X HTTP/1.1\r\nHost: books.test\r\n\r\n").alerts.length, 0);
const udp = inspect('alert udp any any -> any 9001 (content:"MB"; startswith; byte_test:1,=,3,0,relative; byte_jump:1,0,relative; content:"!"; within:1; sid:2000003;)', [77,66,3,97,98,99,33], 9001, "UDP");
assert.deepEqual(udp.regions.map(r => [r.start,r.end]), [[0,2],[6,7]]);
const han = inspect('alert tcp any any -> any 80 (pcre:"/(*UTF)\\p{Han}+/"; sid:5;)', "A书架42");
assert.deepEqual(han.regions, [{buffer:"payload",start:1,end:7}]);
const accept = 'alert udp any any -> any 9001 (pcre:"/^(?>Book(*ACCEPT))Z$/"; sid:650005;)';
const accepted = inspect(accept, "Book", 9001, "UDP");
assert.deepEqual(accepted.alerts.map(entry => entry.alert.signature_id), [650005]);
assert.deepEqual(accepted.regions, [{buffer:"payload", start:0, end:4}]);
assert.equal(inspect(accept, "List", 9001, "UDP").alerts.length, 0);
assert.equal(inspect(accept.replace("(*ACCEPT)", ""), "Book", 9001, "UDP").alerts.length, 0);
for (const pattern of [
  "^(?(DEFINE)(?<word>(?>(?(R&word)Book|List))))(?&word)$",
  "^(?(DEFINE)(?<word>(?=(?(R)Book|List))[A-Za-z]+))(?&word)$",
  "^(?(DEFINE)(?<word>B(*COMMIT)X))(?:(?&word)|Book)$",
  "^(?(?C1)(?=B)Book|Keys)$",
  "(*NOTEMPTY)^(?:Book|List\\K)$",
  "^Book(?<=(?&title))$(?(DEFINE)(?<title>Book))",
  "^(B)(o)\\g{02}k$",
  "^Bo\\Q\\E+k$",
  "(?xx)^B[o - ]+k$",
]) {
  const probe = accept.replace("^(?>Book(*ACCEPT))Z$", pattern);
  assert.deepEqual(inspect(probe, "Book", 9001, "UDP").regions, [
    {buffer:"payload", start:0, end:4},
  ], pattern);
  assert.equal(inspect(probe, "List", 9001, "UDP").alerts.length, 0, pattern);
}
const badCondition = accept.replace("^(?>Book(*ACCEPT))Z$", "(?(DEFINE)Book|List)");
assert.ok(inspect(badCondition, "Book", 9001, "UDP").issues.length);
assert.ok(inspect("invalid","").issues.length);
assert.ok(inspect(rule, "", 0).error);
assert.ok(inspect(rule, "a".repeat(8193)).error);
console.log("Browser Wasm OK, " + bytes.length + " bytes");
