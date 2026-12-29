// Run the same release CLI on Linux, Windows and macOS without shell pipelines.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";

const version = execFileSync("moonc", ["-v"], { encoding: "utf8" }).trim();
const parsed = /^v?(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?(?:[+ ].*)?$/.exec(version);
assert.ok(parsed, `unrecognized moonc version ${version}`);
const [, major, minor, patch, rc] = parsed.map(Number);
assert.ok(major > 1 || (major === 1 && (minor > 0 || patch > 0 || !parsed[4] || rc >= 3)),
  `expected moonc 1.0.0-rc3 or newer, found ${version}`);

for (const target of ["native", "wasm", "wasm-gc", "js"]) {
  const cli = (...args) => execFileSync(
    "moon", ["run", "cmd/main", "--target", target, "--release", "--", ...args],
    { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] },
  ).trim();
  const summary = cli("check", "examples/demo.rules", "--vars", "examples/vars.json");
  assert.equal(summary, "3 parsed, 3 compiled, 0 diagnostics");
  const sids = cli().split(/\r?\n/).map(line => JSON.parse(line).alert.signature_id);
  assert.deepEqual(sids, [1000001, 1000002]);
  console.log(`${target} passed with ${summary} and SIDs ${sids.join(', ')}`);
}
