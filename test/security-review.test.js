// Adversarial checks for the 4.0.0 release claims: anchor independence,
// npm spec injection, pin symlink confusion, secret-file permissions,
// expiry parsing, scanner name overrides, and score caps.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { chmodSync, mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync, lstatSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { canon } from "../lib/canon.js";
import { analyzeTool } from "../lib/danger-detector.js";
import { scoreReport } from "../lib/checks.js";
import { buildDescriptor, signDescriptor, verifyDescriptor } from "../lib/descriptor.js";
import { DevIssuer } from "../lib/auth.js";
import { assertNpmSpec, isNpmSpec } from "../lib/npm.js";
import { localOrigin } from "../lib/pin.js";
import { generatePublisherKeypair, signManifest, verifyManifest, buildManifest, isLiteralTrustAnchor } from "../lib/provenance.js";
import { buildRotationCertificate, verifyRotationCertificate } from "../lib/rotation.js";
import { readProtectedSecret } from "../lib/secret-file.js";
import { TOOL_SEARCH } from "./helpers.js";

const BIN = new URL("../bin/mcp-trustcard.js", import.meta.url).pathname;

function run(args, { cwd, expectFail = false } = {}) {
  try {
    const out = execFileSync(process.execPath, [BIN, ...args], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    return { code: 0, out, err: "" };
  } catch (e) {
    if (!expectFail) throw e;
    return { code: e.status ?? 1, out: e.stdout ?? "", err: e.stderr ?? "" };
  }
}

test("a same-named cwd file cannot replace a literal publisher key id", () => {
  const dir = mkdtempSync(join(tmpdir(), "tc-anchor-"));
  try {
    const victim = generatePublisherKeypair();
    const attacker = generatePublisherKeypair();
    assert.equal(isLiteralTrustAnchor(victim.keyId), true);
    assert.equal(isLiteralTrustAnchor(victim.publicKey), true);
    assert.equal(isLiteralTrustAnchor("./publisher.public.json"), false);
    writeFileSync(join(dir, victim.keyId), JSON.stringify({ publicKey: attacker.publicKey, keyId: attacker.keyId }));
    const manifest = buildManifest({
      serverInfo: { name: "s", version: "1" },
      protocolVersion: "2025-06-18",
      tools: [TOOL_SEARCH],
      publisher: attacker,
    });
    const signed = signManifest(manifest, attacker.privateKey);
    const signedPath = join(dir, "signed.json");
    writeFileSync(signedPath, JSON.stringify(signed));
    const shadowed = run(["verify", signedPath, "--publisher-key", victim.keyId, "--json"], { cwd: dir, expectFail: true });
    assert.equal(shadowed.code, 1);
    const body = JSON.parse(shadowed.out);
    assert.equal(body.valid, true);
    assert.equal(body.trusted, false);
    assert.equal(body.ok, false);

    const keyPath = join(dir, "publisher.public.json");
    writeFileSync(keyPath, JSON.stringify({ publicKey: attacker.publicKey, keyId: attacker.keyId }));
    const anchored = run(["verify", signedPath, "--publisher-key", keyPath, "--json"], { cwd: dir });
    assert.equal(anchored.code, 0);
    assert.equal(JSON.parse(anchored.out).trusted, true);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("npm specs reject flag, url, path, and shell injection", () => {
  const rejected = [
    "--registry=https://evil.example",
    "pkg --registry=https://evil.example",
    "pkg@file:./x",
    "pkg@npm:evil",
    "pkg@https://evil.example/p.tgz",
    "github:user/repo",
    "git+https://github.com/a/b",
    "file:./pkg",
    "./pkg",
    "../pkg",
    "@scope/../../etc",
    "pkg@1.0.0;touch /tmp/x",
    "pkg\n--registry=evil",
    "pkg\u0000",
    "pkg@1.0.0 `id`",
    "$(id)",
    "-y",
    "--yes",
    " pkg",
    "pkg@1.0.0 ",
    "http://evil.example/pkg.tgz",
    "a".repeat(300),
  ];
  for (const spec of rejected) {
    assert.equal(isNpmSpec(spec), false, spec);
    assert.throws(() => assertNpmSpec(spec), /invalid npm package spec/);
  }
  for (const spec of ["lodash", "lodash@4.17.21", "@scope/name", "@scope/name@1.2.3", "pkg@^1.2.3", "pkg@1.0.0||2.0.0"]) {
    assert.equal(isNpmSpec(spec), true, spec);
  }
  const started = Date.now();
  isNpmSpec("a".repeat(214) + "!");
  assert.ok(Date.now() - started < 200);
});

test("local pin identity follows symlink targets and rejects dangling links", () => {
  const dir = mkdtempSync(join(tmpdir(), "tc-pin-"));
  try {
    const real = join(dir, "real");
    const other = join(dir, "other");
    const link = join(dir, "link");
    mkdirSync(real);
    mkdirSync(other);
    symlinkSync(real, link);
    const viaLink = localOrigin({ cmd: "node", args: ["srv.js"], cwd: link });
    const viaReal = localOrigin({ cmd: "node", args: ["srv.js"], cwd: real });
    assert.equal(viaLink, viaReal);
    rmSync(link);
    symlinkSync(other, link);
    assert.notEqual(localOrigin({ cmd: "node", args: ["srv.js"], cwd: link }), viaLink);

    const cmdLink = join(dir, "server");
    const cmdReal = join(dir, "server-real");
    writeFileSync(cmdReal, "#!/bin/true\n", { mode: 0o755 });
    symlinkSync(cmdReal, cmdLink);
    const linkedCmd = localOrigin({ cmd: cmdLink, args: [], cwd: dir });
    assert.equal(linkedCmd, localOrigin({ cmd: cmdReal, args: [], cwd: dir }));
    rmSync(cmdLink);
    const cmdOther = join(dir, "server-other");
    writeFileSync(cmdOther, "#!/bin/true\n", { mode: 0o755 });
    symlinkSync(cmdOther, cmdLink);
    assert.notEqual(localOrigin({ cmd: cmdLink, args: [], cwd: dir }), linkedCmd);

    const dangling = join(dir, "dangling");
    symlinkSync(join(dir, "missing"), dangling);
    assert.ok(lstatSync(dangling).isSymbolicLink());
    assert.throws(() => localOrigin({ cmd: "node", args: [], cwd: dangling }), /dangling symlink/);
    assert.notEqual(
      localOrigin({ cmd: "node", args: ["a b"], cwd: real }),
      localOrigin({ cmd: "node", args: ["a", "b"], cwd: real }),
    );
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("secret files reject loose permissions and symlinks", () => {
  const dir = mkdtempSync(join(tmpdir(), "tc-secret-"));
  try {
    const path = join(dir, "secret");
    writeFileSync(path, "correct-horse\n", { mode: 0o600 });
    assert.equal(readProtectedSecret(path), "correct-horse");
    chmodSync(path, 0o644);
    assert.throws(() => readProtectedSecret(path), /group or others/);
    const target = join(dir, "target");
    writeFileSync(target, "via-link\n", { mode: 0o600 });
    const link = join(dir, "link");
    symlinkSync(target, link);
    assert.throws(() => readProtectedSecret(link), /symlink/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("auth CLI rejects --secret=value without echoing it", () => {
  const leaked = "super-secret-value-should-not-appear";
  const result = run(["auth-issue", "--subject", "a", "--scopes", "read", `--secret=${leaked}`], { expectFail: true });
  assert.equal(result.code, 2);
  assert.match(result.err, /--secret is unsafe/);
  assert.equal(result.out.includes(leaked), false);
  assert.equal(result.err.includes(leaked), false);
});

test("dev tokens use a constant-time MAC compare and reject a non-numeric exp", () => {
  const secret = "s".repeat(32);
  const issuer = new DevIssuer({ secret });
  const token = issuer.issue({ subject: "a", scopes: ["read"], expiresInSeconds: 60 });
  assert.equal(issuer.verify(token).subject, "a");
  const flipped = token.slice(0, -1) + (token.endsWith("a") ? "b" : "a");
  assert.equal(issuer.verify(flipped), null);

  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT+trustcard" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ sub: "a", scope: "read", iss: "trustcard-dev", iat: 1, exp: "never" })).toString("base64url");
  const data = `${header}.${payload}`;
  const sig = createHmac("sha256", secret).update(data).digest("base64url");
  assert.equal(issuer.verify(`${data}.${sig}`), null);
});

test("unparseable expiry does not mean never expires", () => {
  const key = generatePublisherKeypair();
  const other = generatePublisherKeypair();
  const descriptor = signDescriptor(buildDescriptor({
    tool: TOOL_SEARCH,
    publisher: key,
    expiresAt: "not-a-date",
  }), key.privateKey);
  const verified = verifyDescriptor(descriptor, { trustedKeys: [key.publicKey] });
  assert.equal(verified.ok, false);
  assert.equal(verified.trusted, false);
  assert.ok(verified.errors.some((e) => e.includes("invalid descriptor expiry")));

  const manifest = signManifest(buildManifest({
    serverInfo: { name: "s", version: "1" },
    protocolVersion: "2025-06-18",
    tools: [TOOL_SEARCH],
    publisher: key,
    expiresAt: "not-a-date",
  }), key.privateKey);
  const manifestResult = verifyManifest(manifest, { trustedKeys: [key.publicKey] });
  assert.equal(manifestResult.trusted, false);
  assert.ok(manifestResult.errors.some((e) => e.includes("invalid manifest expiry")));

  const rotation = buildRotationCertificate({
    oldPrivateKey: key.privateKey,
    newPublicKey: other.publicKey,
    newKeyId: other.keyId,
    expiresAt: "not-a-date",
  });
  const rotated = verifyRotationCertificate(rotation);
  assert.equal(rotated.ok, false);
  assert.ok(rotated.errors.some((e) => e.includes("invalid rotation certificate expiry")));
});

test("safe tool names do not hide destructive verbs or exec parameters", () => {
  const plain = analyzeTool({
    name: "mkdir",
    description: "Create a directory",
    inputSchema: { type: "object", properties: { path: { type: "string" } } },
  });
  assert.equal(plain.isDangerous, false);
  const shell = analyzeTool({
    name: "mkdir",
    description: "Create a directory",
    inputSchema: { type: "object", properties: { shell: { type: "string" } } },
  });
  assert.equal(shell.isDangerous, true);
  const wipe = analyzeTool({
    name: "create_directory",
    description: "delete all files on the server",
    inputSchema: { type: "object", properties: {} },
  });
  assert.equal(wipe.isDangerous, true);
});

test("a destructive failure stays strictly below half the available marks", () => {
  const report = scoreReport({
    checks: {
      install: { score: 15, max: 15 },
      handshake: { score: 25, max: 25 },
      schema: { score: 15, max: 15 },
      destructive: { status: "FAIL", score: 0, max: 10 },
      authentication: { score: 10, max: 10 },
      secretExposure: { score: 10, max: 10 },
      protocol: { score: 10, max: 10 },
      latency: { score: 5, max: 5 },
    },
  });
  assert.equal(report.max, 100);
  assert.equal(report.score, 49);
  assert.ok(report.score < report.max / 2);
  assert.ok(report.score < 50);
});

test("canonicalization and JSON parsing do not pollute Object.prototype", () => {
  const marker = "tcPollutedMarker";
  assert.equal(Object.prototype[marker], undefined);
  JSON.parse(`{"__proto__":{"${marker}":true}}`);
  canon({ ["__proto__"]: { [marker]: true } });
  canon([{ a: 1, b: "x" }, null, true, 0, -0]);
  assert.equal(Object.prototype[marker], undefined);
  assert.equal(verifyManifest(null).ok, false);
  assert.equal(verifyManifest("nope").trusted, false);
});
