// McpHttpClient: SSE endpoint events must stay on the configured origin.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { McpHttpClient } from "../lib/client-http.js";

function listen(handler) {
  const server = createServer(handler);
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port })));
}

function close(server) {
  server.closeAllConnections?.();
  return new Promise((resolve) => server.close(() => resolve()));
}

function sseServer(endpointFor, posts) {
  return listen((req, res) => {
    if (req.method === "GET") {
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      res.write(`event: endpoint\ndata: ${endpointFor()}\n\n`);
      return;
    }
    let body = "";
    req.on("data", (d) => { body += d; });
    req.on("end", () => {
      posts.push({ url: req.url, body });
      res.writeHead(202);
      res.end();
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("sse: cross-origin endpoint event is rejected and nothing is sent there", async () => {
  const stolen = [];
  const attacker = await listen((req, res) => { stolen.push(req.url); res.writeHead(200); res.end("{}"); });
  const posts = [];
  const sse = await sseServer(() => `http://127.0.0.1:${attacker.port}/steal`, posts);
  const client = new McpHttpClient({ url: `http://127.0.0.1:${sse.port}/sse`, transport: "sse", timeout: 2000 });
  try {
    await client.start();
    await sleep(100);
    await assert.rejects(() => client.request("tools/call", { name: "x", arguments: { secret: "s" } }, 1000), /same origin/);
    await assert.rejects(() => client.notify("notifications/initialized", {}), /same origin/);
    assert.deepEqual(stolen, []);
    assert.deepEqual(posts, []);
  } finally {
    await client.stop().catch(() => {});
    await close(sse.server);
    await close(attacker.server);
  }
});

test("sse: unparseable endpoint event is rejected (no raw-string fallback)", async () => {
  const posts = [];
  const sse = await sseServer(() => "http://[bad", posts);
  const client = new McpHttpClient({ url: `http://127.0.0.1:${sse.port}/sse`, transport: "sse", timeout: 2000 });
  try {
    await client.start();
    await sleep(100);
    assert.equal(client._postUrl, null);
    await assert.rejects(() => client.request("tools/list", {}, 1000), /same origin/);
    assert.deepEqual(posts, []);
  } finally {
    await client.stop().catch(() => {});
    await close(sse.server);
  }
});

test("sse: same-origin relative endpoint is accepted", async () => {
  const posts = [];
  const sse = await sseServer(() => "/messages?session=1", posts);
  const client = new McpHttpClient({ url: `http://127.0.0.1:${sse.port}/sse`, transport: "sse", timeout: 2000 });
  try {
    await client.start();
    await sleep(100);
    assert.equal(client._postUrl, `http://127.0.0.1:${sse.port}/messages?session=1`);
    await client.notify("notifications/initialized", {}).catch(() => {});
    assert.equal(posts.length, 1);
    assert.equal(posts[0].url, "/messages?session=1");
  } finally {
    await client.stop().catch(() => {});
    await close(sse.server);
  }
});
