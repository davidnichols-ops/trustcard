// The pin store: TOFU (trust-on-first-use) continuity for servers and publishers.
//
// Two kinds of pins live here:
//   server pins    — serverKey → { toolsetDigest, serverDigest, toolDigests, tools }
//   publisher pins — keyId    → { publicKey, firstSeen, source }
//
// TOFU is the right default for a decentralized ecosystem: the first time you
// connect you pin what you saw; every subsequent connection must match or
// produce an auditable, classified diff. The pinning file is the client's
// ground truth — it is what turns "the server said so" into "the server said
// the same thing it said last time".
import { readFileSync, writeFileSync, mkdirSync, renameSync, existsSync, realpathSync, lstatSync } from "node:fs";
import { hashJson } from "./hash.js";
import { basename, dirname, join, resolve } from "node:path";
import { homedir } from "node:os";

export const PINFILE_SCHEMA = "trustcard.dev/pins@1";

// Resolve a path for pin identity. Existing symlinks are expanded so retargeting
// one changes the origin. A missing ordinary path stays lexical. A dangling
// symlink is rejected: pinning it would keep matching after it is planted.
function canonicalPinPath(input) {
  const abs = resolve(input);
  try { return realpathSync(abs); }
  catch (err) { if (err?.code !== "ENOENT") throw err; }

  const missing = [];
  let cursor = abs;
  for (;;) {
    let st;
    try { st = lstatSync(cursor); }
    catch (err) {
      if (err?.code !== "ENOENT") throw err;
      const parent = dirname(cursor);
      if (parent === cursor) return abs;
      missing.push(basename(cursor));
      cursor = parent;
      continue;
    }
    try { cursor = realpathSync(cursor); }
    catch (err) {
      if (err?.code === "ENOENT" && st.isSymbolicLink()) throw new Error("local pin path is a dangling symlink");
      if (err?.code !== "ENOENT") throw err;
    }
    break;
  }
  return missing.length ? join(cursor, ...missing.reverse()) : cursor;
}

function canonicalCommand(cmd, cwd) {
  if (typeof cmd !== "string" || cmd.length === 0) return cmd;
  if (!(cmd.includes("/") || cmd.includes("\\") || cmd.startsWith("."))) return cmd;
  return canonicalPinPath(resolve(cwd, cmd));
}

// Keep argv boundaries and working directory without storing raw command secrets.
// cwd and path-like commands are realpath'd so a symlink swap is a different origin.
export function localOrigin({ cmd, args = [], cwd }) {
  const dir = canonicalPinPath(cwd || ".");
  return hashJson(["stdio", dir, canonicalCommand(cmd, dir), args]);
}

export function defaultPinPath() {
  return process.env.TRUSTCARD_PINS ?? join(homedir(), ".config", "trustcard", "pins.json");
}

export class PinStore {
  constructor(path = defaultPinPath()) {
    this.path = path;
    this.data = { schema: PINFILE_SCHEMA, servers: {}, publishers: {} };
    this._load();
  }

  _load() {
    try {
      if (existsSync(this.path)) {
        const parsed = JSON.parse(readFileSync(this.path, "utf8"));
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          this.corrupt = true;
          this.corruptReason = "pin store is not a JSON object";
          return;
        }
        if (parsed.schema !== PINFILE_SCHEMA) {
          this.corrupt = true;
          this.corruptReason = `unsupported pin store schema ${JSON.stringify(parsed.schema)} (expected "${PINFILE_SCHEMA}")`;
          return;
        }
        if (typeof parsed.servers !== "object" || parsed.servers === null || Array.isArray(parsed.servers)) {
          this.corrupt = true;
          this.corruptReason = "pin store servers field is invalid";
          return;
        }
        this.data = parsed;
      }
    } catch (e) {
      // A corrupt pin file must never silently become "no pins": keep the
      // corrupt file for forensics and start empty-but-loud.
      this.corrupt = true;
      this.corruptReason = e?.message ?? "unreadable pin store";
    }
  }

  save({ force = false } = {}) {
    if (this.corrupt) {
      if (!force) {
        throw new Error(`refusing to overwrite corrupt pin store at ${this.path}: ${this.corruptReason ?? "corrupt"} (pass --force to reset)`);
      }
      this.corrupt = false;
      this.corruptReason = null;
    }
    mkdirSync(dirname(this.path), { recursive: true });
    const tmp = this.path + ".tmp";
    writeFileSync(tmp, JSON.stringify(this.data, null, 2) + "\n");
    renameSync(tmp, this.path); // atomic replace — a crashed write never halves the pin file
  }

  // --- server pins ---
  //
  // Keying contract: a server self-reports name+version, which any impostor can
  // copy. When the caller knows the *origin* it connected through (the npm spec
  // or command line the operator configured), the key binds both:
  //   {name:"s",version:"1",origin:"npx -y @acme/s"} → "s@1::npx -y @acme/s"
  // A server with no usable self-report falls back to the origin alone instead
  // of "?@?", so two unnamed servers from different origins never collide.
  // Pins written before origin binding keep their bare "name@version" keys;
  // only an explicit re-pin migrates them to a configured origin.
  serverKey(serverId) {
    if (typeof serverId === "string") return serverId;
    const name = serverId?.name ?? "?";
    const version = serverId?.version ?? "?";
    const origin = typeof serverId?.origin === "string" && serverId.origin.trim() ? serverId.origin.trim() : null;
    // Server-controlled fields must never introduce the origin delimiter.
    const escape = value => String(value).replaceAll("%", "%25").replaceAll(":", "%3A").replaceAll("@", "%40");
    const base = `${escape(name)}@${escape(version)}`;
    return origin ? `${base}::${origin}` : base;
  }

  // The pre-origin-binding key for an origin-bound key ("s@1::src" → "s@1").
  static legacyKeyOf(key) {
    const i = typeof key === "string" ? key.indexOf("::") : -1;
    return i === -1 ? null : key.slice(0, i);
  }

  getServerPin(serverId) {
    const key = this.serverKey(serverId);
    return this.data.servers[key] ?? null;
  }

  pinServer(serverId, observation, publisherKeyId = null, { force = false } = {}) {
    const key = this.serverKey(serverId);
    // Migrate a bare "name@version" pin to its origin-bound key, preserving
    // continuity metadata (firstPinnedAt/repinCount) instead of restarting TOFU.
    const legacy = PinStore.legacyKeyOf(key);
    if (legacy && !this.data.servers[key] && this.data.servers[legacy]) {
      this.data.servers[key] = this.data.servers[legacy];
      delete this.data.servers[legacy];
    }
    const existing = this.data.servers[key];
    const origin = typeof serverId === "object" && serverId?.origin?.trim() ? serverId.origin.trim() : null;
    this.data.servers[key] = {
      toolsetDigest: observation.toolsetDigest,
      serverDigest: observation.serverDigest,
      toolDigests: observation.toolDigests ?? {},
      tools: observation.tools,
      protocolVersion: observation.protocolVersion,
      publisherKeyId,
      origin: origin ?? existing?.origin ?? null,
      firstPinnedAt: existing?.firstPinnedAt ?? new Date().toISOString(),
      lastPinnedAt: new Date().toISOString(),
      repinCount: (existing?.repinCount ?? 0) + (existing ? 1 : 0),
    };
    this.save({ force });
    return this.data.servers[key];
  }

  removeServerPin(serverId) {
    const key = this.serverKey(serverId);
    delete this.data.servers[key];
    // Allow `unpin <name@version>` to also clear a legacy (unbound) record.
    const legacy = PinStore.legacyKeyOf(key);
    if (legacy) delete this.data.servers[legacy];
    this.save();
  }

  // --- capability-descriptor pins (v2, additive) ------------------------------
  // Pin by descriptor content-address rather than by server name. This is the
  // smallest step that lets the new descriptor model be pinned WITHOUT the
  // assumption that "server == trusted object": the pinned thing is a signed
  // (interface, implementation, provenance) binding, keyed by its own digest.
  descriptorKey(descriptorDigest) {
    return descriptorDigest;
  }

  getDescriptorPin(descriptorDigest) {
    return (this.data.descriptors ?? {})[this.descriptorKey(descriptorDigest)] ?? null;
  }

  pinDescriptor(descriptor, publisherKeyId = null) {
    if (!this.data.descriptors) this.data.descriptors = {};
    const key = this.descriptorKey(descriptor.descriptorDigest);
    const existing = this.data.descriptors[key];
    this.data.descriptors[key] = {
      descriptorDigest: descriptor.descriptorDigest,
      interfaceDigest: descriptor.capability?.interfaceDigest ?? null,
      namespace: descriptor.capability?.namespace ?? null,
      implementation: descriptor.implementation ?? { kind: "unresolved" },
      publisherKeyId: publisherKeyId ?? descriptor.provenance?.keyId ?? null,
      firstPinnedAt: existing?.firstPinnedAt ?? new Date().toISOString(),
      lastPinnedAt: new Date().toISOString(),
    };
    this.save();
    return this.data.descriptors[key];
  }

  // --- publisher pins (TOFU on Ed25519 keys) ---
  getPublisherPin(keyId) {
    return this.data.publishers[keyId] ?? null;
  }

  // Returns { status: "pinned" | "tofu-new" | "drift", pin }
  pinPublisherTofu(keyId, publicKey, source = "manifest") {
    const existing = this.data.publishers[keyId];
    if (existing) {
      if (existing.publicKey !== publicKey) {
        // Same keyId, different bytes should be impossible (keyId = hash of
        // bytes) — if it happens, treat as an attack signal, never overwrite.
        return { status: "drift", pin: existing };
      }
      return { status: "pinned", pin: existing };
    }
    const pin = { publicKey, firstSeen: new Date().toISOString(), source };
    this.data.publishers[keyId] = pin;
    this.save();
    return { status: "tofu-new", pin };
  }

  list() {
    return this.data;
  }
}
