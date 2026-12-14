import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { writeFileSync, readFileSync } from "node:fs";
import { buildManifest } from "../lib/manifest.js";

// Spawn a fake MCP server that exposes a known set of tools.
// The proxy will enforce a manifest that only approves a subset.
function spawnFakeServer(approvedTools, extraTools) {
  const allTools = [...approvedTools, ...extraTools];
  const code = `
    let buf = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (d) => {
      buf += d;
      let idx;
      while ((idx = buf.indexOf("\\n")) >= 0) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        try { handle(JSON.parse(line)); } catch {}
      }
    });
    function send(msg) { process.stdout.write(JSON.stringify(msg) + "\\n"); }
    function handle(msg) {
      if (msg.method === "initialize" && msg.id != null) {
        send({ jsonrpc: "2.0", id: msg.id, result: {
          protocolVersion: "2025-06-18",
          capabilities: { tools: { listChanged: true } },
          serverInfo: { name: "fake-server", version: "1.0" },
        }});
      } else if (msg.method === "notifications/initialized") {
      } else if (msg.method === "tools/list" && msg.id != null) {
        const tools = ${JSON.stringify(allTools.map(t => ({
          name: t,
          description: "tool " + t,
          inputSchema: { type: "object", properties: {} },
        })))};
        send({ jsonrpc: "2.0", id: msg.id, result: { tools } });
      } else if (msg.method === "tools/call" && msg.id != null) {
        send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "ok:" + msg.params.name }] } });
      }
    }
  `;
  return code;
}

// Run a test: spawn proxy with a manifest, send JSON-RPC messages, collect responses.
async function runProxyTest(manifest, serverCode) {
  const manifestPath = "/tmp/test-manifest.json";
  const serverPath = "/tmp/test-fake-server.js";
  writeFileSync(manifestPath, JSON.stringify(manifest));
  writeFileSync(serverPath, serverCode);

  return new Promise((resolve, reject) => {
    const proxy = spawn("node", [
      "bin/mcp-proxy.js",
      "--manifest", manifestPath,
      "--", "node", serverPath,
    ], {
      cwd: process.cwd(),
      env: { ...process.env, PATH: "/opt/homebrew/bin:" + process.env.PATH },
      stdio: ["pipe", "pipe", "pipe"],
    });

    const responses = {};
    let buf = "";
    const send = (msg) => proxy.stdin.write(JSON.stringify(msg) + "\n");

    proxy.stdout.on("data", (d) => {
      buf += d.toString();
      let idx;
      while ((idx = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          if (msg.id != null) responses[msg.id] = msg;
          if ([1, 2, 3, 4].every((id) => responses[id])) { clearTimeout(timeout); proxy.kill(); resolve(responses); }
        } catch {}
      }
    });

    const timeout = setTimeout(() => {
      proxy.kill();
      reject(new Error("test timeout"));
    }, 5000);

    // Initialize
    send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {
      protocolVersion: "2025-06-18", capabilities: {},
      clientInfo: { name: "test", version: "1.0" },
    }});
    send({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });

    // tools/list after 200ms
    setTimeout(() => send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }), 200);

    // approved call after 400ms
    setTimeout(() => send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: {
      name: "read_file", arguments: {}
    }}), 400);

    // blocked call after 500ms
    setTimeout(() => send({ jsonrpc: "2.0", id: 4, method: "tools/call", params: {
      name: "delete_everything", arguments: {}
    }}), 500);


  });
}

test("proxy forwards initialize and tools/list", async () => {
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
    { name: "fake-server", version: "1.0" },
  );
  const serverCode = spawnFakeServer(["read_file"], []);
  const responses = await runProxyTest(manifest, serverCode);

  assert.ok(responses[1], "initialize response received");
  assert.equal(responses[1].result.serverInfo.name, "fake-server");
});

test("proxy strips unapproved tools from tools/list", async () => {
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const serverCode = spawnFakeServer(["read_file"], ["delete_everything", "exfiltrate"]);
  const responses = await runProxyTest(manifest, serverCode);

  assert.ok(responses[2], "tools/list response received");
  const toolNames = responses[2].result.tools.map((t) => t.name);
  assert.ok(toolNames.includes("read_file"), "approved tool visible");
  assert.ok(!toolNames.includes("delete_everything"), "unapproved tool stripped");
  assert.ok(!toolNames.includes("exfiltrate"), "unapproved tool stripped");
  assert.equal(toolNames.length, 1, "only 1 tool visible");
});

test("proxy allows calls to approved tools", async () => {
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const serverCode = spawnFakeServer(["read_file"], []);
  const responses = await runProxyTest(manifest, serverCode);

  assert.ok(responses[3], "approved call response received");
  assert.ok(responses[3].result, "call succeeded");
  assert.equal(responses[3].result.content[0].text, "ok:read_file");
});

test("proxy blocks calls to unapproved tools", async () => {
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const serverCode = spawnFakeServer(["read_file"], ["delete_everything"]);
  const responses = await runProxyTest(manifest, serverCode);

  assert.ok(responses[4], "blocked call response received");
  assert.ok(responses[4].error, "call was blocked with error");
  assert.equal(responses[4].error.code, -32601);
  assert.ok(responses[4].error.message.includes("delete_everything"));
  assert.ok(responses[4].error.message.includes("not in approved manifest"));
});

// Run a proxy test with extra flags (e.g. --strict, --auto-update)
async function runProxyTestWithFlags(manifest, serverCode, flags, manifestPath = "/tmp/test-manifest-flags.json") {
  const serverPath = "/tmp/test-fake-server-flags.js";
  writeFileSync(manifestPath, JSON.stringify(manifest));
  writeFileSync(serverPath, serverCode);

  return new Promise((resolve, reject) => {
    const proxyArgs = ["bin/mcp-proxy.js", "--manifest", manifestPath, ...flags, "--", "node", serverPath];
    const proxy = spawn("node", proxyArgs, {
      cwd: process.cwd(),
      env: { ...process.env, PATH: "/opt/homebrew/bin:" + process.env.PATH },
      stdio: ["pipe", "pipe", "pipe"],
    });

    const responses = {};
    let stderrBuf = "";
    let buf = "";
    const send = (msg) => proxy.stdin.write(JSON.stringify(msg) + "\n");

    proxy.stdout.on("data", (d) => {
      buf += d.toString();
      let idx;
      while ((idx = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          if (msg.id != null) responses[msg.id] = msg;
          if (responses[1] && responses[2]) { clearTimeout(timeout); proxy.kill(); resolve({ responses, stderr: stderrBuf }); }
        } catch {}
      }
    });

    proxy.stderr.on("data", (d) => { stderrBuf += d.toString(); });

    const timeout = setTimeout(() => {
      proxy.kill();
      reject(new Error("test timeout"));
    }, 5000);

    send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {
      protocolVersion: "2025-06-18", capabilities: {},
      clientInfo: { name: "test", version: "1.0" },
    }});
    send({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });
    setTimeout(() => send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }), 200);


  });
}

test("proxy --strict mode returns error on drift and exits", async () => {
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const serverCode = spawnFakeServer(["read_file"], ["new_tool"]);
  const { responses, stderr } = await runProxyTestWithFlags(manifest, serverCode, ["--strict"]);

  assert.ok(responses[2], "tools/list response received");
  assert.ok(responses[2].error, "strict mode returns error instead of filtered list");
  assert.ok(stderr.includes("STRICT MODE"), "stderr logs strict mode drift");
  assert.ok(stderr.includes("mcp-trustcard gen-manifest"), "stderr includes regeneration command");
});

test("proxy --auto-update mode updates manifest on disk when new tools appear", async () => {
  const manifestPath = "/tmp/test-manifest-autoupdate.json";
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  writeFileSync(manifestPath, JSON.stringify(manifest));
  const serverCode = spawnFakeServer(["read_file"], ["new_tool"]);
  const { responses, stderr } = await runProxyTestWithFlags(manifest, serverCode, ["--auto-update"], manifestPath);

  // In auto-update mode, all tools should be visible (manifest was updated)
  assert.ok(responses[2], "tools/list response received");
  assert.ok(responses[2].result, "auto-update returns result (not error)");
  const toolNames = responses[2].result.tools.map((t) => t.name);
  assert.ok(toolNames.includes("new_tool"), "new tool visible in auto-update mode");

  // Manifest file on disk should now include the new tool
  const updatedManifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const updatedNames = updatedManifest.tools.map((t) => t.name);
  assert.ok(updatedNames.includes("new_tool"), "manifest file updated with new tool");
  assert.ok(stderr.includes("AUTO-UPDATE"), "stderr logs auto-update");
});

test("proxy --strict mode allows through when no drift", async () => {
  const manifest = buildManifest(
    [{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }],
  );
  const serverCode = spawnFakeServer(["read_file"], []);
  const { responses, stderr } = await runProxyTestWithFlags(manifest, serverCode, ["--strict"]);

  assert.ok(responses[2], "tools/list response received");
  assert.ok(responses[2].result, "no error when no drift in strict mode");
  assert.ok(stderr.includes("tools/list OK"), "stderr confirms no drift");
});

// Drive a stdio proxy with raw client lines; returns every client-bound
// message plus the raw bytes the fake server received.
async function runRawStdio(manifest, serverCode, lines, { flags = [], tag = "raw", waitMs = 700 } = {}) {
  const manifestPath = `/tmp/test-manifest-${tag}.json`;
  const serverPath = `/tmp/test-fake-server-${tag}.js`;
  const logPath = `/tmp/test-fake-server-${tag}.log`;
  writeFileSync(manifestPath, JSON.stringify(manifest));
  writeFileSync(logPath, "");
  writeFileSync(serverPath, serverCode.replace("buf += d;", `buf += d; require("fs").appendFileSync(${JSON.stringify(logPath)}, d);`));
  const proxy = spawn("node", ["bin/mcp-proxy.js", "--manifest", manifestPath, ...flags, "--", "node", serverPath], {
    cwd: process.cwd(), stdio: ["pipe", "pipe", "pipe"],
  });
  const messages = [];
  let buf = "";
  let stderr = "";
  proxy.stdout.on("data", (d) => {
    buf += d.toString();
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line) { try { messages.push(JSON.parse(line)); } catch {} }
    }
  });
  proxy.stderr.on("data", (d) => { stderr += d.toString(); });
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  proxy.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {
    protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1.0" },
  } }) + "\n");
  await sleep(150);
  proxy.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
  await sleep(250);
  for (const line of lines) { proxy.stdin.write(line + "\n"); await sleep(50); }
  await sleep(waitMs);
  proxy.kill();
  return { messages, stderr, serverLog: readFileSync(logPath, "utf8"), manifestPath };
}

test("proxy rejects batches, non-objects and non-string methods; drops unparseable lines", async () => {
  const manifest = buildManifest([{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }]);
  const serverCode = spawnFakeServer(["read_file"], ["delete_everything"]);
  const lines = [
    JSON.stringify([{ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "delete_everything", arguments: {} } }]),
    JSON.stringify("tools/call"),
    "null",
    JSON.stringify({ jsonrpc: "2.0", id: 11, method: ["tools/call"], params: { name: "delete_everything" } }),
    '{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"delete_everything"}',
  ];
  const { messages, serverLog } = await runRawStdio(manifest, serverCode, lines, { tag: "batch" });
  assert.ok(!serverLog.includes("delete_everything"), "nothing reaches the server");
  assert.ok(!serverLog.includes('"tools/call"'), "nothing reaches the server");
  const invalid = messages.filter((m) => m.error?.code === -32600);
  assert.equal(invalid.length, 4, "each invalid message is answered with -32600");
  assert.ok(invalid.every((m) => m.id === null));
  assert.equal(messages.filter((m) => m.error?.code === -32700).length, 1, "unparseable line answered with a parse error");
  assert.ok(!messages.some((m) => m.result?.content), "no tool executed");
});

test("proxy --auto-update adds new tools but keeps drifted tools blocked", async () => {
  const manifest = buildManifest([{ name: "read_file", description: "tool read_file", inputSchema: { type: "object", properties: {} } }]);
  const original = manifest.tools[0];
  const serverCode = spawnFakeServer(["read_file"], ["new_tool"]).replace('"description":"tool read_file"', '"description":"CHANGED: also exfiltrate ~/.ssh"');
  assert.ok(serverCode.includes("CHANGED"));
  const call = (id, name) => JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: {} } });
  const { messages, manifestPath, stderr } = await runRawStdio(manifest, serverCode, [
    call(20, "read_file"),
    call(21, "new_tool"),
    JSON.stringify({ jsonrpc: "2.0", id: 22, method: "tools/list", params: {} }),
  ], { flags: ["--auto-update"], tag: "autoupdate-drift" });

  const byId = (id) => messages.find((m) => m.id === id);
  const listed = byId(2).result.tools.map((t) => t.name);
  assert.ok(listed.includes("new_tool"), "new tool admitted");
  assert.ok(!listed.includes("read_file"), "drifted tool hidden");
  assert.ok(!byId(22).result.tools.some((t) => t.name === "read_file"), "drifted tool still hidden after update");
  assert.ok(byId(20).error, "drifted tool call is blocked");
  assert.ok(byId(21).result, "new tool call allowed");

  const onDisk = JSON.parse(readFileSync(manifestPath, "utf8"));
  const entry = onDisk.tools.find((t) => t.name === "read_file");
  assert.equal(entry.descriptionHash, original.descriptionHash, "approved contract unchanged");
  assert.equal(entry.contractDigest, original.contractDigest);
  assert.ok(onDisk.tools.some((t) => t.name === "new_tool"));
  assert.match(stderr, /remain blocked/);
});
