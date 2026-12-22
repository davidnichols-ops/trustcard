#!/usr/bin/env node
// mcp-proxy — stdio proxy that enforces an approved tool manifest at call time.
//
// Usage:
//   mcp-proxy --manifest <file> -- <server-cmd> [args...]
//   mcp-proxy --manifest <file> --strict -- <server-cmd> [args...]
//   mcp-proxy --manifest <file> --auto-update -- <server-cmd> [args...]
//   mcp-proxy --manifest <file> --allow-all -- <server-cmd> [args...]
//   mcp-proxy --manifest <file> --auth-secret <hex> -- <server-cmd> [args...]
//   mcp-proxy --manifest <file> --auth-introspect <url> [--auth-client-id <id> --auth-client-secret <secret>] -- <server-cmd> [args...]
//
// The proxy spawns the real MCP server as a child process and transparently
// forwards JSON-RPC messages, intercepting two methods:
//
//   tools/list  — compares the live tool list against the manifest, logs drift,
//                 and optionally strips unapproved tools from the response.
//   tools/call  — blocks calls to tools not in the manifest, and (if auth is
//                 configured) validates the caller's token scopes against the
//                 tool's requiredScopes before forwarding.
//
// Modes:
//   default      — logs drift to stderr, strips unapproved tools silently
//   --strict     — exits with error on any drift (added, removed, or schema change)
//   --auto-update — updates the manifest file on disk when new tools are detected,
//                   then allows them through. Logs a warning for each update.
//   --allow-all  — passes all tools through without filtering (including dangerous
//                   ones). Still logs drift and dangerous-tool calls for audit.
//                   Use only when you trust the upstream server.
//
// Auth:
//   --auth-secret-file <path> Read the HMAC secret from a protected file.
//   --auth-secret <hex>      Enable dev-mode token validation with the given HMAC secret.
//                            Tokens are issued by `mcp-trustcard auth-issue`.
//   --auth-introspect <url>  Enable OAuth 2.1 token introspection against an external IdP.
//   --auth-client-id <id>    Optional: client credentials for authenticated introspection.
//   --auth-client-secret <s> Optional: client secret for authenticated introspection.
//   --auth-token-env <var>   Environment variable to read a session-level token from
//                            (default: MCP_AUTH_TOKEN). Per-call tokens in _meta.auth.token
//                            take precedence.
//
// All other methods pass through untouched. The proxy is client-agnostic:
// any MCP client that speaks stdio JSON-RPC works without modification.
import { TRUSTCARD_VERSION } from "../lib/version.js";
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { addToolsToManifest, diffManifest, checkCall, canonicalJson, assertProxyManifest } from "../lib/manifest.js";
import { atomicWriteJson } from "../lib/fleet.js";
import { redact } from "../lib/redact.js";
import { validateArgs } from "../lib/guard.js";
import { DevIssuer, IdpIntrospector, TokenValidator, extractToken, stripAuth } from "../lib/auth.js";
import { readProtectedSecret } from "../lib/secret-file.js";

const argv = process.argv.slice(2);
const dashIdx = argv.indexOf("--");
// The upstream command has its own option namespace.
const args = dashIdx < 0 ? argv : argv.slice(0, dashIdx);
if (args.includes("--help") || args.includes("-h")) {
  console.log("Usage: mcp-proxy --manifest <file> [--strict|--auto-update] [--cwd <dir>] [--auth-secret-file <path>] -- <server-cmd> [args...]");
  process.exit(0);
}
if (args.includes("--version") || args.includes("-v")) {
  console.log(TRUSTCARD_VERSION);
  process.exit(0);
}

// Parse flags
const strictMode = args.includes("--strict");
const autoUpdate = args.includes("--auto-update");
const allowAll = args.includes("--allow-all");
const cwdIdx = args.indexOf("--cwd");
const cwd = cwdIdx !== -1 && args[cwdIdx + 1] ? args[cwdIdx + 1] : undefined;

// Parse auth flags
function readSecret(flag) {
  const fileFlag = flag + "-file";
  const options = args.filter(a => a === flag || a === fileFlag);
  if (!options.length) return null;
  const value = args[args.indexOf(options[0]) + 1];
  if (options.length === 1 && value && !value.startsWith("--")) {
    if (options[0] !== fileFlag) return value;
    try { return readProtectedSecret(value); }
    catch (e) { console.error(`mcp-proxy: ${e.message}`); process.exit(2); }
  }
  console.error(`mcp-proxy: supply exactly one nonempty ${flag} or readable ${fileFlag}`);
  process.exit(2);
}
const authSecret = readSecret("--auth-secret");

const authIntrospectIdx = args.indexOf("--auth-introspect");
const authIntrospectUrl = authIntrospectIdx !== -1 && args[authIntrospectIdx + 1] ? args[authIntrospectIdx + 1] : null;

const authClientIdIdx = args.indexOf("--auth-client-id");
const authClientId = authClientIdIdx !== -1 && args[authClientIdIdx + 1] ? args[authClientIdIdx + 1] : null;

const authClientSecret = readSecret("--auth-client-secret");

const authTokenEnvIdx = args.indexOf("--auth-token-env");
const authTokenEnv = authTokenEnvIdx !== -1 && args[authTokenEnvIdx + 1] ? args[authTokenEnvIdx + 1] : "MCP_AUTH_TOKEN";

// Build token validator if any auth mode is configured
let tokenValidator = null;
if (authSecret || authIntrospectUrl) {
  const components = {};
  if (authSecret) {
    components.devIssuer = new DevIssuer({ secret: authSecret });
  }
  if (authIntrospectUrl) {
    components.idpIntrospector = new IdpIntrospector({
      introspectionEndpoint: authIntrospectUrl,
      clientId: authClientId,
      clientSecret: authClientSecret,
    });
  }
  tokenValidator = new TokenValidator(components);
}

// Parse --manifest <file>
const manifestIdx = args.indexOf("--manifest");
if (manifestIdx === -1 || !args[manifestIdx + 1]) {
  console.error("mcp-proxy: --manifest <file> is required");
  console.error('Usage: mcp-proxy --manifest <file> [--strict|--auto-update] [--cwd <dir>] -- <server-cmd> [args...]');
  process.exit(2);
}
const manifestPath = args[manifestIdx + 1];

// Parse -- <server-cmd> [args...]
if (dashIdx === -1 || !argv[dashIdx + 1]) {
  console.error("mcp-proxy: expected -- <server-cmd> after manifest");
  process.exit(2);
}
const serverCmd = argv[dashIdx + 1];
const serverArgs = argv.slice(dashIdx + 2);

// Load manifest — and refuse to run on one that fails structural validation.
// Manifest integrity is enforced before ANY mode flag (including --allow-all)
// is honored: a malformed or signature-bearing manifest is not a valid
// enforcement policy and must fail closed.
let manifest;
try {
  manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  assertProxyManifest(manifest);
} catch (e) {
  console.error(`mcp-proxy: failed to load manifest: ${e.message}`);
  process.exit(2);
}

let approvedNames = new Set(manifest.tools.map((t) => t.name));
let driftedNames = new Set();
// tool name -> live inputSchema, captured from the latest tools/list. Used to
// validate call arguments for legacy manifests that predate embedded schemas.
const liveSchemas = new Map();

// --- JSON-RPC plumbing ---
// The proxy maintains two stdio pipes:
//   client <-> proxy <-> server
// We buffer line-delimited JSON on both sides.

const serverEnv = { ...process.env };
if (tokenValidator) delete serverEnv[authTokenEnv];
delete serverEnv.TRUSTCARD_AUTH_SECRET;
const server = spawn(serverCmd, serverArgs, {
  env: serverEnv,
  stdio: ["pipe", "pipe", "pipe"],
  cwd: cwd || undefined,
});

let clientBuffer = "";
let serverBuffer = "";
// Two independent id spaces:
//   pendingServer — request ids the CLIENT opened that we forwarded upstream;
//                   a server response is only legitimate while its id is here.
//   pendingClient — request ids the SERVER opened (sampling, roots,
//                   elicitation) that we relayed to the client; the client's
//                   response is only forwarded while its id is here.
const pendingServer = new Map();  // id -> method
const pendingClient = new Set();  // ids of server->client requests in flight

// Log to stderr (stdout is reserved for JSON-RPC to the client)
// All log messages are redacted to prevent secret leakage
function log(msg) {
  process.stderr.write(`[mcp-proxy] ${redact(msg)}\n`);
}

// Send a JSON-RPC message to the client (us → client)
function sendToClient(msg) {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

// Send a JSON-RPC message to the server (us → server)
function sendToServer(msg) {
  server.stdin.write(JSON.stringify(msg) + "\n");
}

// Build a human-readable explanation for a denied call.
// Returns a structured object suitable for display to the agent or user.
function explainDenial(check, toolName, manifest) {
  const entry = manifest.tools.find((t) => t.name === toolName);

  // Manifest expired
  if (check.reason.startsWith("manifest expired")) {
    return {
      tool: toolName,
      reason: "MANIFEST_EXPIRED",
      explanation: "The approved manifest has expired. The danger analysis is stale.",
      manifestExpiresAt: manifest.expiresAt,
      action: "Regenerate the manifest with: mcp-trustcard gen-manifest --save-manifest <file> -- <server-cmd>",
    };
  }

  // Tool not in manifest
  if (!entry) {
    return {
      tool: toolName,
      reason: "TOOL_NOT_APPROVED",
      explanation: `Tool "${toolName}" is not in the approved manifest. It may be new, or the manifest was generated for a different server.`,
      approvedTools: manifest.tools.map((t) => t.name),
      action: "Regenerate the manifest to include the new tool, or remove the call.",
    };
  }

  // Tool blocked as dangerous
  if (entry && entry.allowed !== false) {
    // If the tool is allowed but the call was denied, it's a scope issue
    return {
      tool: toolName,
      reason: "INSUFFICIENT_SCOPES",
      explanation: check.reason,
      requiredScopes: entry.requiredScopes ?? [],
      action: "Provide a token with the required scopes. Use `mcp-trustcard auth-issue` to issue a dev token.",
    };
  }
  return {
    tool: toolName,
    reason: "DANGEROUS_TOOL",
    explanation: `Tool "${toolName}" was flagged as dangerous by the trustcard danger detector.`,
    dangerScore: entry.dangerScore,
    dangerConfidence: entry.dangerConfidence,
    schemaHash: entry.schemaHash,
    action: entry.manualOverride
      ? "This tool was manually overridden but is still blocked. Check the manifest."
      : "If this tool has its own safety constraints, regenerate the manifest with --allow-tool to override.",
  };
}

// Handle a JSON-RPC message from the CLIENT (client → proxy)
async function handleClientMessage(msg) {
  // Only a single JSON-RPC object can be gated. Batch arrays, primitives and
  // messages with a non-string method would reach the server unchecked.
  if (!msg || typeof msg !== "object" || Array.isArray(msg) || (msg.method != null && typeof msg.method !== "string")) {
    log(`DROP: client message is not a single JSON-RPC object${Array.isArray(msg) ? " (batch)" : ""}`);
    sendToClient({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "mcp-proxy: invalid request — only single JSON-RPC objects are accepted" } });
    return;
  }
  // A client message carrying an id but no method is a RESPONSE to a
  // server→client request (sampling/createMessage, roots/list,
  // elicitation/create). Forward it only if we actually relayed that request —
  // otherwise it desynchronizes the server's pending map and is dropped.
  if (msg.id != null && msg.method == null) {
    if (pendingClient.delete(msg.id)) {
      sendToServer(msg);
    } else {
      log(`DROP: client response id=${JSON.stringify(msg.id)} has no pending server request`);
    }
    return;
  }

  if (msg.method === "tools/call") {
    // A tools/call notification (no id) can never be authorized — the gate has
    // no response channel, but the side effect would still execute upstream.
    // Drop it: only id-carrying tools/call requests are enforceable.
    if (msg.id == null) {
      log("DROP: tools/call notification — calls must carry a request id to pass the gate");
      return;
    }
    const toolName = msg.params?.name;
    if (typeof toolName !== "string" || !toolName) {
      log("BLOCKED tools/call: params.name must be a non-empty string");
      sendToClient({
        jsonrpc: "2.0",
        id: msg.id,
        error: {
          code: -32602,
          message: "mcp-proxy: tools/call requires a non-empty string params.name",
          data: { reason: "INVALID_TOOL_NAME" },
        },
      });
      return;
    }

    // Auth: extract and validate token if auth is configured.
    // The token is validated once per call and passed to checkCall for scope checking.
    let authToken = null;
    if (tokenValidator) {
      const rawToken = extractToken(msg, authTokenEnv);
      if (rawToken) {
        try {
          authToken = await tokenValidator.validate(rawToken);
        } catch (e) {
          log(`AUTH ERROR: token validation failed: ${e.message}`);
          sendToClient({
            jsonrpc: "2.0",
            id: msg.id,
            error: {
              code: -32600,
              message: `mcp-proxy: token validation failed: ${e.message}`,
              data: { reason: "AUTH_VALIDATION_ERROR", error: e.message },
            },
          });
          return;
        }
      }
    }

    // --allow-all narrows per-tool admission (unknown/dangerous tools pass)
    // but can never bypass manifest validity, expiry, or requiredScopes —
    // those are enforced inside checkCall regardless of mode.
    const check = driftedNames.has(toolName) && !allowAll
      ? { allowed: false, reason: `tool "${toolName}" contract drifted; explicit reapproval required` }
      : checkCall(manifest, toolName, msg.params?.arguments ?? {}, authToken, { allowAll });
    if (!check.allowed) {
      log(`BLOCKED tools/call: ${check.reason}`);
      // Build a human-readable explanation for the error response.
      const explanation = explainDenial(check, toolName, manifest);
      sendToClient({
        jsonrpc: "2.0",
        id: msg.id,
        error: {
          code: -32601,
          message: `mcp-proxy: ${check.reason}`,
          data: explanation,
        },
      });
      return;
    }
    if (allowAll) {
      const entry = manifest.tools.find((t) => t.name === toolName);
      if (entry?.allowed === false) {
        log(`ALLOW-ALL: dangerous tool "${toolName}" called (score=${entry.dangerScore}, confidence=${entry.dangerConfidence}) — forwarded`);
      }
    }

    // Gate 2 arg enforcement: validate the call arguments against the
    // *approved* inputSchema (embedded in the manifest; for legacy manifests,
    // the schema observed in the latest tools/list) before forwarding.
    const entry = manifest.tools.find((t) => t.name === toolName);
    const schema = entry?.inputSchema ?? liveSchemas.get(toolName);
    if (schema) {
      const problem = validateArgs(schema, msg.params?.arguments ?? {});
      if (problem) {
        log(`BLOCKED tools/call: arguments violate approved inputSchema (${problem})`);
        sendToClient({
          jsonrpc: "2.0",
          id: msg.id,
          error: {
            code: -32602,
            message: `mcp-proxy: ${problem}`,
            data: {
              tool: toolName,
              reason: "ARGS_VIOLATE_SCHEMA",
              explanation: `Arguments for tool "${toolName}" violate the approved inputSchema: ${problem}`,
              action: "Fix the arguments to match the approved schema, or regenerate the manifest if the schema legitimately changed.",
            },
          },
        });
        return;
      }
    }

    // Approved — strip auth metadata and forward to server
    pendingServer.set(msg.id, "tools/call");
    sendToServer(tokenValidator ? stripAuth(msg) : msg);
    return;
  }

  if (msg.method === "tools/list" && msg.id != null) {
    // Forward to server, but remember to diff the response
    pendingServer.set(msg.id, "tools/list");
    sendToServer(msg);
    return;
  }

  // Everything else: requests get tracked so a matching response id is
  // expected; notifications (no id) pass through untracked.
  if (msg.id != null) {
    pendingServer.set(msg.id, msg.method || "unknown");
  }
  sendToServer(msg);
}

// Handle a JSON-RPC message from the SERVER (server → proxy)
function handleServerMessage(msg) {
  // A server message carrying BOTH an id and a method is a server→client
  // REQUEST (sampling/createMessage, roots/list, elicitation/create, ping).
  // Relay it and track the id so the client's response routes back.
  if (msg.id != null && msg.method != null) {
    pendingClient.add(msg.id);
    sendToClient(msg);
    return;
  }

  if (msg.id != null) {
    // A server message with an id and no method is a RESPONSE/ERROR. It is
    // only legitimate while the id is in pendingServer: the first response
    // consumes the pending entry, and forged ids, duplicates, and late
    // same-id messages are dropped here and NEVER reach the client.
    if (!pendingServer.has(msg.id)) {
      log(`DROP: server response id=${JSON.stringify(msg.id)} is not pending`);
      return;
    }
    const method = pendingServer.get(msg.id);
    pendingServer.delete(msg.id);

    if (method === "tools/list" && msg.result) {
      const liveTools = msg.result.tools || [];
      for (const t of liveTools) {
        if (t && typeof t.name === "string") liveSchemas.set(t.name, t.inputSchema);
      }
      const diff = diffManifest(manifest, liveTools);
      driftedNames = new Set(diff.drifted.map((t) => t.name));

      if (diff.added.length > 0) {
        log(`DRIFT: ${diff.added.length} new tool(s) not in manifest: ${diff.added.join(", ")}`);
      }
      if (diff.removed.length > 0) {
        log(`DRIFT: ${diff.removed.length} approved tool(s) missing: ${diff.removed.join(", ")}`);
      }
      if (diff.drifted.length > 0) {
        for (const d of diff.drifted) {
          log(`DRIFT: "${d.name}" schema changed (approved=${d.approved} live=${d.live})`);
        }
      }
      if (diff.ok) {
        log(`tools/list OK: ${liveTools.length} tools match manifest`);
      }

      // --strict mode: exit on any drift
      if (strictMode && !diff.ok) {
        log(`STRICT MODE: drift detected, exiting. Regenerate manifest with:`);
        log(`  mcp-trustcard gen-manifest ${cwd ? "--cwd " + cwd + " " : ""}--save-manifest ${manifestPath} -- ${serverCmd} ${serverArgs.join(" ")}`);
        sendToClient({
          jsonrpc: "2.0",
          id: msg.id,
          error: {
            code: -32603,
            message: `mcp-proxy: manifest drift detected in strict mode — ${diff.added.length} added, ${diff.removed.length} removed, ${diff.drifted.length} drifted`,
          },
        });
        server.kill("SIGTERM");
        process.exit(1);
      }

      // --auto-update mode: update manifest on disk when new tools appear
      if (autoUpdate && diff.added.length > 0) {
        try {
          // Only new tools are added; approved entries (and drifted tools)
          // keep their approved contract and stay blocked until reapproval.
          const newManifest = addToolsToManifest(manifest, liveTools, diff.added);
          const original = readFileSync(manifestPath, "utf8");
          if (canonicalJson(JSON.parse(original)) !== canonicalJson(manifest)) throw new Error("manifest changed on disk; reload policy before auto-update");
          atomicWriteJson(manifestPath, newManifest, { expected: original });
          manifest = newManifest;
          approvedNames = new Set(newManifest.tools.map((t) => t.name));
          log(`AUTO-UPDATE: manifest updated on disk — ${diff.added.length} new tool(s) added: ${diff.added.join(", ")}`);
          if (driftedNames.size > 0) log(`AUTO-UPDATE: ${driftedNames.size} drifted tool(s) remain blocked until explicit reapproval: ${[...driftedNames].join(", ")}`);
          log(`  New hash: ${newManifest.manifestHash}`);
          // Continue through policy filtering even after an automatic update.
        } catch (e) {
          log(`AUTO-UPDATE FAILED: could not write manifest: ${e.message}`);
          // Fall through to default filtering behavior
        }
      }

      // --allow-all mode: pass all tools through without filtering
      if (allowAll) {
        const dangerousCount = liveTools.filter((t) => {
          const entry = manifest.tools.find((m) => m.name === t.name);
          return entry?.allowed === false;
        }).length;
        if (dangerousCount > 0) {
          log(`ALLOW-ALL: passing through ${dangerousCount} dangerous tool(s) unfiltered`);
        }
        sendToClient(msg);
        return;
      }

      // Default: strip unapproved AND dangerous tools from the response
      // so the client never sees them
      const filteredTools = liveTools.filter((t) => {
        if (!approvedNames.has(t.name) || driftedNames.has(t.name)) return false;
        // Also check if the tool is marked as dangerous in the manifest
        const entry = manifest.tools.find((m) => m.name === t.name);
        if (entry && entry.allowed === false) {
          log(`BLOCKED dangerous tool "${t.name}" (score=${entry.dangerScore}, confidence=${entry.dangerConfidence}) — stripped from tools/list`);
          return false;
        }
        return true;
      });
      const blockedCount = liveTools.length - filteredTools.length;
      if (blockedCount > 0) {
        log(`Filtered ${blockedCount} tool(s) from response (unapproved or dangerous)`);
        // Log the regeneration command so the user knows what to do
        log(`To approve new tools, regenerate manifest:`);
        log(`  mcp-trustcard gen-manifest ${cwd ? "--cwd " + cwd + " " : ""}--save-manifest ${manifestPath} -- ${serverCmd} ${serverArgs.join(" ")}`);
      }
      sendToClient({
        ...msg,
        result: { ...msg.result, tools: filteredTools },
      });
      return;
    }

    if (method === "tools/call") {
      // Log the call for audit trail
      log(`ALLOWED tools/call (id=${msg.id})`);
    }

    // The pending request consumed — forward the (first, only) response.
    sendToClient(msg);
    return;
  }

  // No id: server notification — pass through (e.g. tools/list_changed,
  // progress, log messages). Legitimate traffic must not be eaten.
  sendToClient(msg);
}

// --- stdio piping ---

// Read from client (our stdin) → forward to server (with interception)
process.stdin.setEncoding("utf8");
process.stdin.on("data", (data) => {
  clientBuffer += data;
  let idx;
  while ((idx = clientBuffer.indexOf("\n")) >= 0) {
    const line = clientBuffer.slice(0, idx).trim();
    clientBuffer = clientBuffer.slice(idx + 1);
    if (!line) continue;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      // Not valid JSON — never forward unparsed bytes past the gate.
      log("DROP: client line is not valid JSON");
      sendToClient({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "mcp-proxy: parse error" } });
      continue;
    }
    handleClientMessage(msg).catch((e) => {
      log(`ERROR handling client message: ${e.message}`);
    });
  }
});

// Read from server → forward to client (with interception)
server.stdout.setEncoding("utf8");
server.stdout.on("data", (data) => {
  serverBuffer += data;
  let idx;
  while ((idx = serverBuffer.indexOf("\n")) >= 0) {
    const line = serverBuffer.slice(0, idx).trim();
    serverBuffer = serverBuffer.slice(idx + 1);
    if (!line) continue;
    try {
      const msg = JSON.parse(line);
      handleServerMessage(msg);
    } catch {
      // Not valid JSON — forward raw to client
      process.stdout.write(line + "\n");
    }
  }
});

// Pass server stderr through (redacted, for debugging)
server.stderr.on("data", (data) => {
  process.stderr.write(redact(data.toString()));
});

// Lifecycle
server.on("exit", (code, signal) => {
  log(`server exited (code=${code} signal=${signal})`);
  process.exit(code ?? 1);
});

process.stdin.on("end", () => {
  log("client disconnected");
  server.kill("SIGTERM");
});

process.on("SIGTERM", () => {
  server.kill("SIGTERM");
  process.exit(0);
});

process.on("SIGINT", () => {
  server.kill("SIGTERM");
  process.exit(0);
});

const modeLabel = strictMode ? "strict" : autoUpdate ? "auto-update" : allowAll ? "allow-all" : "default";
const authLabel = tokenValidator
  ? `auth: ${authSecret ? "dev-issuer" : ""}${authIntrospectUrl ? "idp-introspect" : ""}`
  : "auth: off";
const scopedTools = manifest.tools.filter((t) => t.requiredScopes?.length > 0).length;
log(`proxy started — waiting for an MCP client on stdin — mode: ${modeLabel}, ${authLabel}, manifest: ${manifest.tools.length} tools (${scopedTools} scoped), server: ${serverCmd} ${serverArgs.join(" ")}`);
