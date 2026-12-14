import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { TRUSTCARD_VERSION } from "../lib/version.js";

const root = fileURLToPath(new URL("../", import.meta.url));
function workspace(t) {
  const cwd = mkdtempSync(join(tmpdir(), "trustcard-demo-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  return { cwd, encoding: "utf8", timeout: 30000,
    env: { ...process.env, HOME: cwd, TRUSTCARD_PINS: join(cwd, "pins.json") } };
}

test("help and version exit before generating keys, reading configs or starting servers", t => {
  const options = workspace(t);
  for (const name of ["mcp-trustcard", "mcp-proxy", "mcp-http-proxy", "trustcard-ops"]) {
    const bin = join(root, "bin", name + ".js");
    const run = (...args) => spawnSync(process.execPath, [bin, ...args], options);
    for (const flag of ["--help", "-h"]) {
      const help = run(...(name === "mcp-trustcard" ? ["keygen", "--out", "secret"] : []), flag);
      assert.equal(help.status, 0);
      assert.match(help.stdout, /Usage:|keygen .*--public-out/);
      assert.doesNotMatch(help.stdout + help.stderr, /privateKey/);
    }
    for (const flag of ["--version", "-v"]) assert.equal(run(flag).stdout.trim(), TRUSTCARD_VERSION);
  }
  assert.deepEqual(readdirSync(options.cwd), []);
  const scan = spawnSync(process.execPath, [join(root, "bin/mcp-trustcard.js"), "scan", "--",
    process.execPath, join(root, "examples/bruce-lee/server.js"), "--help", "-v"], options);
  assert.equal(scan.status, 0, scan.stderr);
  assert.match(scan.stdout, /bruce-lee/i);
});

test("keygen refuses ambiguous paths and preserves existing keys", t => {
  const options = workspace(t);
  const run = (...args) => spawnSync(process.execPath, [join(root, "bin/mcp-trustcard.js"), "keygen", ...args], options);
  for (const args of [["--out"], ["--public-out", "pub"], ["--out", "key", "--public-out", "./key"]]) {
    assert.notEqual(run(...args).status, 0);
  }
  assert.deepEqual(readdirSync(options.cwd), []);
  writeFileSync(join(options.cwd, "key"), "original");
  assert.notEqual(run("--out", "key").status, 0);
  assert.equal(readFileSync(join(options.cwd, "key"), "utf8"), "original");
});

test("five-minute guide runs offline against the bundled server", t => {
  const options = workspace(t);
  const modules = join(options.cwd, "node_modules");
  mkdirSync(join(modules, ".bin"), { recursive: true });
  symlinkSync(root, join(modules, "mcp-trustcard"), "dir");
  for (const name of ["mcp-trustcard", "mcp-proxy"]) {
    symlinkSync(join(root, "bin", name + ".js"), join(modules, ".bin", name));
  }
  const guide = readFileSync(join(root, "docs/FIVE-MINUTES.md"), "utf8");
  const [install, ...steps] = [...guide.matchAll(/^```bash\n([\s\S]*?)^```/gm)].map(m => m[1]);
  assert.ok(install.includes("mcp-trustcard@" + TRUSTCARD_VERSION));
  const readme = readFileSync(join(root, "README.md"), "utf8");
  const descriptor = readme.match(/^```bash\n(mcp-trustcard descriptor build[\s\S]*?)^```/m)[1];
  assert.ok(readme.includes(install + steps[0] + steps[1]), "quickstart matches the tested guide");
  const result = spawnSync("bash", ["-ec", [...steps, descriptor].join("\n")], options);
  assert.equal(result.status, 0, result.stderr);
  for (const label of ["Pin MATCH", "Visible tools", "TOOL_NOT_APPROVED", "ANCHORED"]) {
    assert.ok(result.stdout.replace(/\s+/g, " ").includes(label), label);
  }
  assert.match(result.stdout, /demo\s+ok\s+/);
  assert.equal(statSync(join(options.cwd, "publisher.key.json")).mode & 0o777, 0o600);
  const pub = JSON.parse(readFileSync(join(options.cwd, "publisher.public.json")));
  assert.deepEqual(Object.keys(pub).sort(), ["keyId", "publicKey"]);
});
