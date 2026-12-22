# Your first five minutes with TrustCard

Run the bundled audit-log server, check its identity, and watch a proxy refuse an unapproved call. Then verify a signed description of the server. You need Node.js 18+, npm and a Bash shell. Use a fresh terminal for the demo.

**Local discovery runs code with your permissions.** An npm server spec can download and start a package. Use a disposable VM without credentials for unfamiliar servers. This exercise uses only the example shipped with TrustCard.

## 1. Install in a temporary directory

```bash
cd "$(mktemp -d)"
npm install --ignore-scripts --no-save mcp-trustcard@4.0.2
```

Keep using the same terminal. These settings put the demo tools on your path and keep demo pins and logs separate from your own.

```bash
export PATH="$PWD/node_modules/.bin:$PATH"
export EX="$PWD/node_modules/mcp-trustcard/examples/bruce-lee/server.js"
export TRUSTCARD_PINS="$PWD/demo-pins.json" BRUCE_LEE_LOG_PATH="$PWD/demo-audit.jsonl"
mcp-trustcard --version
```

## 2. Check the server and remember its tools

```bash
mcp-trustcard scan -- node "$EX"
mcp-trustcard pin -- node "$EX"
mcp-trustcard fingerprint -- node "$EX"
```

Look for **Pin MATCH**. The tool contracts match the first observation at this origin. Only pin a real server after reviewing it. The default pin file is `~/.config/trustcard/pins.json` unless you set `TRUSTCARD_PINS`.

A local command skips npm-specific checks, so its score can be out of 75. A FAIL means you should investigate the findings before proceeding. For a stricter CI check, use `mcp-trustcard scan --strict <spec>` with your reviewed package.

## 3. Create a policy and test the proxy

```bash
mcp-trustcard gen-manifest --save-manifest policy.json -- node "$EX"
mcp-trustcard inspect policy.json
```

Review which tools are allowed. The proxy reads this policy and waits for a client on standard input. This short client asks for the tool list, then requests a made-up tool. It stops the proxy on exit.

```bash
node --input-type=module <<'JS'
import { McpStdioClient } from "mcp-trustcard/lib/client";
const client = new McpStdioClient({
  cmd: process.cwd() + "/node_modules/.bin/mcp-proxy",
  args: ["--manifest", "policy.json", "--", process.execPath, process.env.EX]
});
await client.start();
try {
  await client.request("initialize", {
    protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "demo", version: "1" }
  });
  client.notify("notifications/initialized", {});
  const { tools } = await client.request("tools/list", {});
  console.log("Visible tools", tools.map(t => t.name));
  await client.request("tools/call", { name: "unapproved_demo", arguments: {} });
  throw new Error("Expected a denial");
} catch (error) {
  if (error.data?.reason !== "TOOL_NOT_APPROVED") throw error;
  console.log(error.data.reason, error.message);
} finally {
  await client.stop();
}
JS
```

**TOOL_NOT_APPROVED** means the proxy blocked the request. This tests only the demo route.

## 4. See how a client would connect

Generate a sample client configuration with absolute paths. This leaves your real client untouched.

```bash
node <<'JS'
const path = require("node:path");
const demo = {
  command: path.resolve("node_modules/.bin/mcp-proxy"),
  args: ["--manifest", path.resolve("policy.json"), "--", process.execPath, process.env.EX],
  env: { BRUCE_LEE_LOG_PATH: process.env.BRUCE_LEE_LOG_PATH }
};
require("node:fs").writeFileSync("client.json", JSON.stringify({ mcpServers: { demo } }, null, 2));
JS
cat client.json
mcp-trustcard status --config client.json
```

The inventory should show a gated route. For a real client, use permanent paths and a policy generated for its actual server. Restart the client and test a denial through that route. Inventory alone cannot confirm enforcement.

## 5. Verify a publisher

A publisher signs a description of the toolset. The proxy policy from step 3 stays local. Use new filenames for the keys and keep the private file secret.

```bash
mcp-trustcard keygen --out publisher.key.json --public-out publisher.public.json
mcp-trustcard manifest --key publisher.public.json --out manifest.json -- node "$EX"
mcp-trustcard sign manifest.json --key publisher.key.json --out signed.json
mcp-trustcard verify signed.json --publisher-key ./publisher.public.json
```

**ANCHORED** means the signature matched the key you supplied. Here you played both roles. In production, obtain the public key independently through a trusted channel. A self-asserted signature alone exits 1 under normal verification.

To compare a later observation, run these commands after an update.

```bash
mcp-trustcard manifest --key publisher.public.json --out later.json -- node "$EX"
mcp-trustcard diff manifest.json later.json
```

Close the demo terminal to restore your usual environment. Remove the temporary directory when finished, including its demo private key. For ongoing use see [operations](OPERATIONS.md) and [4.x migration](RELEASE-4.md).
