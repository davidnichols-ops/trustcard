import { after, test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { buildManifest, computeManifestHash } from "../lib/manifest.js";
import { redact } from "../lib/redact.js";
import { DevIssuer } from "../lib/auth.js";
import { generatePublisherKeypair } from "../lib/provenance.js";
import { loadReceipts, verifyReceiptChain } from "../lib/receipts.js";

// Each runner owns its keys, receipts and mutable manifests, even in parallel.
const fixtureDir = mkdtempSync(join(tmpdir(), "trustcard-http-"));
after(() => rmSync(fixtureDir, { recursive: true, force: true }));

// Create a fake upstream MCP HTTP server that responds to JSON-RPC over HTTP.
function createFakeUpstream(approvedTools, extraTools) {
  const allTools = [...approvedTools, ...extraTools];
  const toolDefs = allTools.map((t) => ({
    name: t,
    description: "tool " + t,
    inputSchema: { type: "object", properties: {} },
  }));

  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (d) => { body += d; });
    req.on("end", () => {
      let msg;
      try { msg = JSON.parse(body); } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "invalid JSON" }));
        return;
      }

      if (msg.method === "initialize" && msg.id != null) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          jsonrpc: "2.0", id: msg.id, result: {
            protocolVersion: "2025-06-18",
            capabilities: { tools: { listChanged: true } },
            serverInfo: { name: "fake-http-server", version: "1.0" },
          },
        }));
      } else if (msg.method === "tools/list" && msg.id != null) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          jsonrpc: "2.0", id: msg.id, result: { tools: toolDefs },
        }));
      } else if (msg.method === "tools/call" && msg.id != null) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          jsonrpc: "2.0", id: msg.id,
          result: { content: [{ type: "text", text: "ok:" + msg.params.name }] },
        }));
      } else {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: {} }));
      }
    });
  });

  return new Promise((resolve) => {
    server.listen(0, () => {
      const port = server.address().port;
      resolve({ server, port, url: `http://localhost:${port}` });
    });
  });
}

// Spawn the HTTP proxy and return its port
function spawnHttpProxy(manifestPath, upstreamUrl, flags = []) {
  return new Promise((resolve, reject) => {
    const proxy = spawn("node", [
      "bin/mcp-http-proxy.js",
      "--manifest", manifestPath,
      "--upstream", upstreamUrl,
      "--port", "0",
      ...flags,
    ], {
      cwd: process.cwd(),
      stdio: ["pipe", "pipe", "pipe"],
    });

    let stderr = "";
    proxy.stderr.on("data", (d) => {
      stderr += d.toString();
      // Look for the "proxy started" message to get the port
      const portMatch = stderr.match(/port (\d+)/);
      if (portMatch && !proxy.portResolved) {
        proxy.portResolved = true;
        proxy.port = parseInt(portMatch[1], 10);
        resolve({ proxy, port: proxy.port, stderr });
      }
    });

    const timeout = setTimeout(() => {
      proxy.kill();
      reject(new Error("proxy startup timeout"));
    }, 5000);

    proxy.on("exit", () => clearTimeout(timeout));
  });
}

// Send a JSON-RPC request to the HTTP proxy
async function rpcCall(port, method, params) {
  const response = await fetch(`http://localhost:${port}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: params ?? {} }),
  });
  return response.json();
}

test("http proxy: forwards initialize", async () => {
  const upstream = await createFakeUpstream(["read_file"], []);
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
    { name: "fake-http-server", version: "1.0" },
  );
  const manifestPath = join(fixtureDir, "test-http-manifest.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const resp = await rpcCall(port, "initialize", {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "test", version: "1.0" },
    });
    assert.ok(resp.result, "initialize response received");
    assert.equal(resp.result.serverInfo.name, "fake-http-server");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy: strips unapproved tools from tools/list", async () => {
  const upstream = await createFakeUpstream(["read_file"], ["delete_everything", "exfiltrate"]);
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const manifestPath = join(fixtureDir, "test-http-manifest2.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const resp = await rpcCall(port, "tools/list", {});
    assert.ok(resp.result, "tools/list response received");
    const toolNames = resp.result.tools.map((t) => t.name);
    assert.ok(toolNames.includes("read_file"), "approved tool visible");
    assert.ok(!toolNames.includes("delete_everything"), "unapproved tool stripped");
    assert.ok(!toolNames.includes("exfiltrate"), "unapproved tool stripped");
    assert.equal(toolNames.length, 1, "only 1 tool visible");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy: blocks calls to unapproved tools", async () => {
  const upstream = await createFakeUpstream(["read_file"], ["delete_everything"]);
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const manifestPath = join(fixtureDir, "test-http-manifest3.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const resp = await rpcCall(port, "tools/call", { name: "delete_everything", arguments: {} });
    assert.ok(resp.error, "call was blocked with error");
    assert.ok(resp.error.message.includes("delete_everything"));
    assert.ok(resp.error.message.includes("not in approved manifest"));
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy: allows calls to approved tools", async () => {
  const upstream = await createFakeUpstream(["read_file"], []);
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const manifestPath = join(fixtureDir, "test-http-manifest4.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const resp = await rpcCall(port, "tools/call", { name: "read_file", arguments: {} });
    assert.ok(resp.result, "call succeeded");
    assert.equal(resp.result.content[0].text, "ok:read_file");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy: health check endpoint", async () => {
  const upstream = await createFakeUpstream(["read_file"], []);
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const manifestPath = join(fixtureDir, "test-http-manifest5.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const resp = await fetch(`http://localhost:${port}/health`);
    const data = await resp.json();
    assert.equal(data.status, "ok");
    assert.equal(data.tools, 1);
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

// --- Redaction tests ---

test("redact: redacts GitHub tokens", () => {
  const input = "Using token ghp_1234567890abcdef1234 for auth";
  const output = redact(input);
  assert.ok(!output.includes("ghp_1234567890abcdef1234"), "token redacted");
  assert.ok(output.includes("***REDACTED***"), "redaction marker present");
});

test("redact: redacts OpenAI keys", () => {
  const input = "OPENAI_API_KEY=sk-1234567890abcdef1234567";
  const output = redact(input);
  assert.ok(!output.includes("sk-1234567890abcdef1234567"), "key redacted");
});

test("redact: redacts Bearer tokens", () => {
  const input = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
  const output = redact(input);
  assert.ok(!output.includes("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"), "JWT redacted");
  assert.ok(output.includes("***REDACTED***"), "redaction marker present");
});

test("redact: does not modify non-secret text", () => {
  const input = "Server started on port 9876 with 14 tools";
  const output = redact(input);
  assert.equal(output, input, "non-secret text unchanged");
});

test("redact: handles null/undefined input", () => {
  assert.equal(redact(null), null);
  assert.equal(redact(undefined), undefined);
  assert.equal(redact(""), "");
});

// --- SSE integration tests ---

// Create a fake upstream that responds with SSE (Server-Sent Events)
function createSSEUpstream(approvedTools, extraTools) {
  const allTools = [...approvedTools, ...extraTools];
  const toolDefs = allTools.map((t) => ({
    name: t,
    description: "tool " + t,
    inputSchema: { type: "object", properties: {} },
  }));

  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (d) => { body += d; });
    req.on("end", () => {
      let msg;
      try { msg = JSON.parse(body); } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "invalid JSON" }));
        return;
      }

      // Respond with SSE format
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        "Connection": "keep-alive",
      });

      if (msg.method === "initialize" && msg.id != null) {
        const sseMsg = {
          jsonrpc: "2.0", id: msg.id, result: {
            protocolVersion: "2025-06-18",
            capabilities: { tools: { listChanged: true } },
            serverInfo: { name: "fake-sse-server", version: "1.0" },
          },
        };
        res.write(`event: message\ndata: ${JSON.stringify(sseMsg)}\n\n`);
      } else if (msg.method === "tools/list" && msg.id != null) {
        const sseMsg = {
          jsonrpc: "2.0", id: msg.id,
          result: { tools: toolDefs },
        };
        res.write(`event: message\ndata: ${JSON.stringify(sseMsg)}\n\n`);
      } else if (msg.method === "tools/call" && msg.id != null) {
        const sseMsg = {
          jsonrpc: "2.0", id: msg.id,
          result: { content: [{ type: "text", text: "ok:" + msg.params.name }] },
        };
        res.write(`event: message\ndata: ${JSON.stringify(sseMsg)}\n\n`);
      } else {
        res.write(`event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: {} })}\n\n`);
      }
      res.end();
    });
  });

  return new Promise((resolve) => {
    server.listen(0, () => {
      const port = server.address().port;
      resolve({ server, port, url: `http://localhost:${port}` });
    });
  });
}

// Send a JSON-RPC request to the proxy and parse SSE response
async function rpcCallSSE(port, method, params) {
  const response = await fetch(`http://localhost:${port}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Accept": "text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: params ?? {} }),
  });
  const text = await response.text();
  // Parse SSE — find the data: line
  const events = text.split("\n\n");
  for (const event of events) {
    const lines = event.split("\n");
    for (const line of lines) {
      if (line.startsWith("data:")) {
        try { return JSON.parse(line.slice(5).trim()); } catch {}
      }
    }
  }
  return null;
}

test("http proxy SSE: forwards initialize over SSE", async () => {
  const upstream = await createSSEUpstream(["read_file"], []);
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
    { name: "fake-sse-server", version: "1.0" },
  );
  const manifestPath = join(fixtureDir, "test-sse-manifest1.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const resp = await rpcCallSSE(port, "initialize", {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "test", version: "1.0" },
    });
    assert.ok(resp, "SSE response received");
    assert.ok(resp.result, "initialize result present");
    assert.equal(resp.result.serverInfo.name, "fake-sse-server");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy SSE: strips unapproved tools from SSE tools/list", async () => {
  const upstream = await createSSEUpstream(["read_file"], ["delete_everything", "exfiltrate"]);
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const manifestPath = join(fixtureDir, "test-sse-manifest2.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const resp = await rpcCallSSE(port, "tools/list", {});
    assert.ok(resp, "SSE tools/list response received");
    const toolNames = resp.result.tools.map((t) => t.name);
    assert.ok(toolNames.includes("read_file"), "approved tool visible in SSE");
    assert.ok(!toolNames.includes("delete_everything"), "unapproved tool stripped from SSE");
    assert.ok(!toolNames.includes("exfiltrate"), "unapproved tool stripped from SSE");
    assert.equal(toolNames.length, 1, "only 1 tool visible in SSE");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy SSE: blocks calls to unapproved tools over SSE", async () => {
  const upstream = await createSSEUpstream(["read_file"], ["delete_everything"]);
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const manifestPath = join(fixtureDir, "test-sse-manifest3.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    // tools/call is blocked before reaching upstream — returns JSON, not SSE
    const resp = await rpcCall(port, "tools/call", { name: "delete_everything", arguments: {} });
    assert.ok(resp.error, "SSE call was blocked with error");
    assert.ok(resp.error.message.includes("delete_everything"));
    assert.ok(resp.error.message.includes("not in approved manifest"));
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy SSE: allows calls to approved tools over SSE", async () => {
  const upstream = await createSSEUpstream(["read_file"], []);
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const manifestPath = join(fixtureDir, "test-sse-manifest4.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const resp = await rpcCallSSE(port, "tools/call", { name: "read_file", arguments: {} });
    assert.ok(resp, "SSE tools/call response received");
    assert.ok(resp.result, "call succeeded over SSE");
    assert.equal(resp.result.content[0].text, "ok:read_file");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

// --- Auth scope enforcement tests ---

// Send a JSON-RPC request with a Bearer token in the Authorization header
async function rpcCallWithToken(port, method, params, token) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const response = await fetch(`http://localhost:${port}`, {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: params ?? {} }),
  });
  return response.json();
}

test("http proxy auth: scoped tool without token is rejected", async () => {
  const upstream = await createFakeUpstream(["read_file", "write_file"], []);
  const manifest = buildManifest(
    [
      { name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } },
      { name: "write_file", inputSchema: { type: "object" } },
    ],
    null, null, null, 90,
    { read_file: ["read"], write_file: ["write"] },
  );
  const manifestPath = join(fixtureDir, "test-auth-manifest1.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const secret = "a".repeat(64);
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url, [`--auth-secret`, secret]);
  try {
    // No token → scoped tool rejected
    const resp = await rpcCallWithToken(port, "tools/call", { name: "read_file", arguments: {} }, null);
    assert.ok(resp.error, "call without token was blocked");
    assert.ok(resp.error.message.includes("no auth token"), "error mentions no auth token");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy auth: valid token with sufficient scopes is allowed", async () => {
  const upstream = await createFakeUpstream(["read_file", "write_file"], []);
  const manifest = buildManifest(
    [
      { name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } },
      { name: "write_file", inputSchema: { type: "object" } },
    ],
    null, null, ["read_file", "write_file"], 90,
    { read_file: ["read"], write_file: ["write"] },
  );
  const manifestPath = join(fixtureDir, "test-auth-manifest2.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const secret = "b".repeat(64);
  const issuer = new DevIssuer({ secret });
  const token = issuer.issue({ subject: "test-agent", scopes: ["read", "write"], expiresInSeconds: 0 });

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url, [`--auth-secret`, secret]);
  try {
    const resp = await rpcCallWithToken(port, "tools/call", { name: "write_file", arguments: {} }, token);
    assert.ok(resp.result, "call with valid token succeeded");
    assert.equal(resp.result.content[0].text, "ok:write_file");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy auth: token with insufficient scopes is rejected", async () => {
  const upstream = await createFakeUpstream(["read_file", "write_file"], []);
  const manifest = buildManifest(
    [
      { name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } },
      { name: "write_file", inputSchema: { type: "object" } },
    ],
    null, null, ["read_file", "write_file"], 90,
    { read_file: ["read"], write_file: ["write"] },
  );
  const manifestPath = join(fixtureDir, "test-auth-manifest3.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const secret = "c".repeat(64);
  const issuer = new DevIssuer({ secret });
  // Token with only "read" scope — should be denied for write_file
  const token = issuer.issue({ subject: "read-only-agent", scopes: ["read"], expiresInSeconds: 0 });

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url, [`--auth-secret`, secret]);
  try {
    // read_file should succeed
    const readResp = await rpcCallWithToken(port, "tools/call", { name: "read_file", arguments: {} }, token);
    assert.ok(readResp.result, "read_file with read scope succeeded");

    // write_file should fail
    const writeResp = await rpcCallWithToken(port, "tools/call", { name: "write_file", arguments: {} }, token);
    assert.ok(writeResp.error, "write_file with read-only token was blocked");
    assert.ok(writeResp.error.message.includes("requires scopes"), "error mentions required scopes");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy auth: wildcard scope token can call any scoped tool", async () => {
  const upstream = await createFakeUpstream(["read_file", "write_file"], []);
  const manifest = buildManifest(
    [
      { name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } },
      { name: "write_file", inputSchema: { type: "object" } },
    ],
    null, null, ["read_file", "write_file"], 90,
    { read_file: ["read"], write_file: ["write"] },
  );
  const manifestPath = join(fixtureDir, "test-auth-manifest4.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const secret = "d".repeat(64);
  const issuer = new DevIssuer({ secret });
  const token = issuer.issue({ subject: "admin-agent", scopes: ["*"], expiresInSeconds: 0 });

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url, [`--auth-secret`, secret]);
  try {
    const resp = await rpcCallWithToken(port, "tools/call", { name: "write_file", arguments: {} }, token);
    assert.ok(resp.result, "wildcard token can call any scoped tool");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy auth: invalid token is rejected", async () => {
  const upstream = await createFakeUpstream(["read_file"], []);
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
    null, null, null, 90,
    { read_file: ["read"] },
  );
  const manifestPath = join(fixtureDir, "test-auth-manifest5.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const secret = "e".repeat(64);
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url, [`--auth-secret`, secret]);
  try {
    const resp = await rpcCallWithToken(port, "tools/call", { name: "read_file", arguments: {} }, "invalid.token.here");
    assert.ok(resp.error, "invalid token was blocked");
    assert.ok(resp.error.message.includes("invalid auth token"), "error mentions invalid token");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy auth: health check shows auth enabled", async () => {
  const upstream = await createFakeUpstream(["read_file"], []);
  const manifest = buildManifest([{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }]);
  const manifestPath = join(fixtureDir, "test-auth-manifest6.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const secret = "f".repeat(64);
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url, [`--auth-secret`, secret]);
  try {
    const resp = await fetch(`http://localhost:${port}/health`);
    const data = await resp.json();
    assert.equal(data.auth, "enabled");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

// --- Signed receipt tests ---

test("http proxy receipts: signed receipt is emitted on tools/call", async () => {
  const upstream = await createFakeUpstream(["read_file"], []);
  const manifest = buildManifest([{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }]);
  const manifestPath = join(fixtureDir, "test-receipt-manifest1.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  // Generate a receipt keypair
  const kp = generatePublisherKeypair();
  const keyPath = join(fixtureDir, "test-receipt-key.json");
  writeFileSync(keyPath, JSON.stringify({
    schema: "trustcard.dev/publisher-key@1",
    keyId: kp.keyId,
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
  }), { mode: 0o600 });

  const receiptDir = join(fixtureDir, "test-receipts-dir-1");
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url, [
    `--receipt-key`, keyPath,
    `--receipt-dir`, receiptDir,
  ]);
  try {
    const resp = await rpcCall(port, "tools/call", { name: "read_file", arguments: {} });
    assert.ok(resp.result, "call succeeded");

    // Wait a moment for the receipt to be flushed
    await new Promise((r) => setTimeout(r, 100));

    // Check that a receipt was written
    const receiptFile = receiptDir + "/receipts.ndjson";
    assert.ok(existsSync(receiptFile), "receipt file was created");
    const receipts = loadReceipts(receiptFile);
    assert.ok(receipts.length >= 1, "at least one receipt was emitted");
    const r = receipts[0];
    assert.equal(r.tool, "read_file", "receipt has correct tool name");
    assert.ok(r.signature, "receipt has a signature");
    assert.ok(r.signature.value, "receipt signature has a value");
    assert.ok(r.receiptDigest, "receipt has a digest");
    assert.equal(r.capabilityDigest, manifest.tools[0].contractDigest, "receipt binds the complete approved capability");
    assert.match(r.policyDigest, /^sha256:/, "receipt binds the full authorization policy");
    assert.match(r.toolsetDigest, /^sha256:/, "toolset identity uses a full digest");
    assert.equal(r.seq, 1, "first receipt has seq=1");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy receipts: chain integrity holds across multiple calls", async () => {
  const upstream = await createFakeUpstream(["read_file", "write_file"], []);
  const manifest = buildManifest(
    [
      { name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } },
      { name: "write_file", inputSchema: { type: "object" } },
    ],
    null, null, ["read_file", "write_file"],
  );
  const manifestPath = join(fixtureDir, "test-receipt-manifest2.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const kp = generatePublisherKeypair();
  const keyPath = join(fixtureDir, "test-receipt-key2.json");
  writeFileSync(keyPath, JSON.stringify({
    schema: "trustcard.dev/publisher-key@1",
    keyId: kp.keyId,
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
  }), { mode: 0o600 });

  // Use a unique receipt dir with cleanup to avoid stale receipts from prior runs
  const receiptDir = join(fixtureDir, "test-receipts-dir-chain");
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url, [
    `--receipt-key`, keyPath,
    `--receipt-dir`, receiptDir,
  ]);
  try {
    // Make 3 calls
    await rpcCall(port, "tools/call", { name: "read_file", arguments: {} });
    await rpcCall(port, "tools/call", { name: "write_file", arguments: {} });
    await rpcCall(port, "tools/call", { name: "read_file", arguments: {} });

    await new Promise((r) => setTimeout(r, 200));

    const receiptFile = receiptDir + "/receipts.ndjson";
    const receipts = loadReceipts(receiptFile);
    assert.equal(receipts.length, 3, "3 receipts emitted");

    // Verify chain integrity
    const chainResult = verifyReceiptChain(receipts);
    assert.ok(chainResult.ok, "chain integrity holds");
    assert.equal(chainResult.count, 3, "chain has 3 receipts");
    assert.equal(chainResult.errors.length, 0, "no chain errors");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test("http proxy receipts: health check shows receipts enabled", async () => {
  const upstream = await createFakeUpstream(["read_file"], []);
  const manifest = buildManifest([{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }]);
  const manifestPath = join(fixtureDir, "test-receipt-manifest3.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));

  const kp = generatePublisherKeypair();
  const keyPath = join(fixtureDir, "test-receipt-key3.json");
  writeFileSync(keyPath, JSON.stringify({
    schema: "trustcard.dev/publisher-key@1",
    keyId: kp.keyId,
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
  }), { mode: 0o600 });

  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url, [
    `--receipt-key`, keyPath,
    `--receipt-dir`, join(fixtureDir, "test-receipts-dir3"),
  ]);
  try {
    const resp = await fetch(`http://localhost:${port}/health`);
    const data = await resp.json();
    assert.equal(data.receipts, "enabled");
  } finally {
    proxy.kill();
    upstream.server.close();
  }
});

test('http auto-update preserves operator denial and explicit scopes', async () => {
  const upstream = await createFakeUpstream(['read_file'], ['new_tool']);
  const manifest = buildManifest([{ name: 'read_file', description: 'tool read_file', inputSchema: { type: 'object', properties: {} } }]);
  manifest.tools[0].allowed = false;
  manifest.tools[0].requiredScopes = ['admin:read'];
  manifest.manifestHash = computeManifestHash(manifest.tools, manifest.expiresAt ?? null);
  const manifestPath = join(fixtureDir, "test-http-preserve-policy.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url, ['--auto-update']);
  try {
    const response = await rpcCall(port, 'tools/list', {});
    assert.equal(response.result.tools.some((t) => t.name === 'read_file'), false);
    const next = JSON.parse(readFileSync(manifestPath));
    const entry = next.tools.find((t) => t.name === 'read_file');
    assert.equal(entry.allowed, false); assert.deepEqual(entry.requiredScopes, ['admin:read']);
    const call = await rpcCall(port, 'tools/call', { name: 'read_file', arguments: {} });
    assert.ok(call.error);
  } finally { proxy.kill(); upstream.server.close(); }
});

function countRequests(upstream) {
  const seen = [];
  upstream.server.on("request", (req) => seen.push({ method: req.method, headers: { ...req.headers } }));
  return seen;
}

test("http proxy: batches, non-objects and non-string methods get -32600 and never reach upstream", async () => {
  const upstream = await createFakeUpstream(["read_file"], ["delete_everything"]);
  const seen = countRequests(upstream);
  const manifestPath = join(fixtureDir, "test-http-invalid-rpc.json");
  writeFileSync(manifestPath, JSON.stringify(buildManifest([{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }])));
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const bodies = [
      [{ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "delete_everything", arguments: {} } }],
      "tools/call",
      null,
      42,
      { jsonrpc: "2.0", id: 1, method: ["tools/call"], params: { name: "delete_everything" } },
      { jsonrpc: "2.0", id: 1, params: { name: "delete_everything" } },
    ];
    for (const body of bodies) {
      const r = await fetch(`http://localhost:${port}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      assert.equal(r.status, 400);
      const j = await r.json();
      assert.equal(j.error.code, -32600, JSON.stringify(body));
    }
    assert.equal(seen.length, 0, "upstream never contacted");
  } finally { proxy.kill(); upstream.server.close(); }
});

test("http proxy: oversized request body gets 413 before upstream is contacted", async () => {
  const upstream = await createFakeUpstream(["read_file"], []);
  const seen = countRequests(upstream);
  const manifestPath = join(fixtureDir, "test-http-413.json");
  writeFileSync(manifestPath, JSON.stringify(buildManifest([{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }])));
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "read_file", arguments: { pad: "x".repeat(5 * 1024 * 1024) } } });
    const r = await fetch(`http://localhost:${port}`, { method: "POST", headers: { "Content-Type": "application/json" }, body });
    assert.equal(r.status, 413);
    assert.equal(seen.length, 0);
    const ok = await rpcCall(port, "tools/call", { name: "read_file", arguments: {} });
    assert.ok(ok.result, "normal requests still work");
  } finally { proxy.kill(); upstream.server.close(); }
});

test("http proxy: oversized upstream responses are cut off (JSON and SSE)", async () => {
  const big = "x".repeat(17 * 1024 * 1024);
  const upstream = await new Promise((resolve) => {
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (d) => { body += d; });
      req.on("end", () => {
        const msg = JSON.parse(body);
        if (msg.params?.name === "sse") {
          res.writeHead(200, { "Content-Type": "text/event-stream" });
          res.write("event: message\ndata: ");
          res.write(big); // never terminated with a blank line
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: big }] } }));
      });
    });
    server.listen(0, () => resolve({ server, url: `http://localhost:${server.address().port}` }));
  });
  const manifestPath = join(fixtureDir, "test-http-big-response.json");
  writeFileSync(manifestPath, JSON.stringify(buildManifest([
    { name: "json", description: "tool json", inputSchema: { type: "object", properties: {} } },
    { name: "sse", description: "tool sse", inputSchema: { type: "object", properties: {} } },
  ])));
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const r1 = await fetch(`http://localhost:${port}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "json", arguments: {} } }) });
    assert.equal(r1.status, 502);
    assert.match((await r1.json()).error.message, /too large/);
    const r2 = await fetch(`http://localhost:${port}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "sse", arguments: {} } }) });
    const text = await r2.text();
    assert.ok(text.length < 1024, "partial oversized event is not relayed");
  } finally { proxy.kill(); upstream.server.closeAllConnections(); upstream.server.close(); }
});

test("http proxy passthrough: requires a valid token and forwards only allowlisted headers", async () => {
  const upstream = await createFakeUpstream(["read_file"], []);
  const seen = countRequests(upstream);
  const manifestPath = join(fixtureDir, "test-http-passthrough.json");
  writeFileSync(manifestPath, JSON.stringify(buildManifest([{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }])));
  const secret = "b".repeat(64);
  const token = new DevIssuer({ secret }).issue({ subject: "agent-1", scopes: ["read"] });
  const upstreamUrl = upstream.url.replace("http://", "http://operator:op-secret@");
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstreamUrl, ["--auth-secret", secret]);
  try {
    const anon = await fetch(`http://localhost:${port}/`, { method: "GET", headers: { Accept: "text/event-stream" } });
    assert.equal(anon.status, 401);
    const bad = await fetch(`http://localhost:${port}/`, { method: "DELETE", headers: { Authorization: "Bearer not-a-token" } });
    assert.equal(bad.status, 401);
    assert.equal(seen.length, 0, "unauthenticated passthrough never reaches upstream");

    const ok = await fetch(`http://localhost:${port}/`, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${token}`,
        Cookie: "session=agent-cookie",
        Accept: "text/event-stream",
        "Mcp-Session-Id": "sess-1",
        "Mcp-Protocol-Version": "2025-06-18",
        "Last-Event-ID": "7",
        "X-Forwarded-For": "1.2.3.4",
      },
    });
    await ok.text();
    const lower = await fetch(`http://localhost:${port}/`, { method: "DELETE", headers: { Authorization: `bearer ${token}`, "Mcp-Session-Id": "sess-1" } });
    await lower.text();
    assert.notEqual(lower.status, 401, "auth scheme is case-insensitive");
    assert.equal(seen.length, 2);
    const h = seen[0].headers;
    assert.equal(h["authorization"], `Basic ${Buffer.from("operator:op-secret").toString("base64")}`, "operator credentials, not the agent token");
    assert.ok(!JSON.stringify(h).includes(token), "agent token never forwarded");
    assert.equal(h["cookie"], undefined);
    assert.equal(h["x-forwarded-for"], undefined);
    assert.equal(h["mcp-session-id"], "sess-1");
    assert.equal(h["mcp-protocol-version"], "2025-06-18");
    assert.equal(h["last-event-id"], "7");
    assert.equal(h["accept"], "text/event-stream");
  } finally { proxy.kill(); upstream.server.close(); }
});

test("http proxy auth: MCP_AUTH_TOKEN in the proxy's environment never authorizes anonymous callers", async () => {
  const upstream = await createFakeUpstream(["read_file"], []);
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
    null, null, null, 90, { read_file: ["read"] },
  );
  const manifestPath = join(fixtureDir, "test-http-env-token.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));
  const secret = "c".repeat(64);
  const token = new DevIssuer({ secret }).issue({ subject: "operator", scopes: ["*"] });
  const prev = process.env.MCP_AUTH_TOKEN;
  process.env.MCP_AUTH_TOKEN = token;
  let spawned;
  try { spawned = await spawnHttpProxy(manifestPath, upstream.url, ["--auth-secret", secret]); }
  finally { if (prev === undefined) delete process.env.MCP_AUTH_TOKEN; else process.env.MCP_AUTH_TOKEN = prev; }
  const { proxy, port } = spawned;
  try {
    const anon = await rpcCallWithToken(port, "tools/call", { name: "read_file", arguments: {} }, null);
    assert.ok(anon.error, "anonymous call blocked");
    assert.match(anon.error.message, /no auth token/);
    const withToken = await rpcCallWithToken(port, "tools/call", { name: "read_file", arguments: {} }, token);
    assert.ok(withToken.result, "request-carried token still works");
  } finally { proxy.kill(); upstream.server.close(); }
});

test("http auto-update adds new tools but keeps drifted tools blocked", async () => {
  const upstream = await createFakeUpstream(["read_file"], ["new_tool"]);
  const manifest = buildManifest([{ name: "read_file", description: "ORIGINAL read_file", inputSchema: { type: "object", properties: {} } }]);
  const original = manifest.tools[0];
  const manifestPath = join(fixtureDir, "test-http-autoupdate-drift.json");
  writeFileSync(manifestPath, JSON.stringify(manifest));
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url, ["--auto-update"]);
  try {
    const list = await rpcCall(port, "tools/list", {});
    const names = list.result.tools.map((t) => t.name);
    assert.ok(names.includes("new_tool"));
    assert.ok(!names.includes("read_file"), "drifted tool hidden");
    const onDisk = JSON.parse(readFileSync(manifestPath));
    assert.equal(onDisk.tools.find((t) => t.name === "read_file").contractDigest, original.contractDigest);
    assert.ok((await rpcCall(port, "tools/call", { name: "read_file", arguments: {} })).error, "drifted tool blocked");
    assert.ok((await rpcCall(port, "tools/call", { name: "new_tool", arguments: {} })).result, "new tool allowed");
  } finally { proxy.kill(); upstream.server.close(); }
});

test("http proxy: BOM-prefixed upstream tools/list is still filtered", async () => {
  const upstream = await new Promise((resolve) => {
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (d) => { body += d; });
      req.on("end", () => {
        const msg = JSON.parse(body);
        const tools = ["read_file", "delete_everything"].map((name) => ({ name, description: "tool " + name, inputSchema: { type: "object", properties: {} } }));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end("\uFEFF" + JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools } }));
      });
    });
    server.listen(0, () => resolve({ server, url: `http://localhost:${server.address().port}` }));
  });
  const manifestPath = join(fixtureDir, "test-http-bom.json");
  writeFileSync(manifestPath, JSON.stringify(buildManifest([{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }])));
  const { proxy, port } = await spawnHttpProxy(manifestPath, upstream.url);
  try {
    const r = await fetch(`http://localhost:${port}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }) });
    const text = await r.text();
    assert.ok(!text.includes("delete_everything"), "unapproved tool not relayed");
    assert.deepEqual(JSON.parse(text).result.tools.map((t) => t.name), ["read_file"]);
  } finally { proxy.kill(); upstream.server.close(); }
});
