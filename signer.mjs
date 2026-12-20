import { createHash, randomUUID } from "node:crypto";
import { lstat, readFile, unlink, chmod } from "node:fs/promises";
import { createServer } from "node:net";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { decode } from "nostr-tools/nip19";
import { finalizeEvent, getPublicKey, verifyEvent } from "nostr-tools/pure";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const ALIAS = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
const CONTROL_OR_FORMAT = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
const SECRET = /(?:nsec1[0-9a-z]{6,}|sk-[A-Za-z0-9_-]{8,}|(?:^|[^a-fA-F0-9])[0-9a-fA-F]{64}(?:$|[^a-fA-F0-9]))/i;
const KEYS = ["channel", "text", "dry_run", "alias"];
const VIA_LABEL = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,47}$/;
function attributionMode() {
  const mode = process.env.BUZZ_ATTRIBUTION ?? "legacy";
  if (mode !== "legacy" && mode !== "client") throw new Error("invalid attribution mode");
  return mode;
}
function loadViaLabels() {
  let labels;
  try { labels = JSON.parse(process.env.BUZZ_VIA_LABELS ?? "{}"); } catch { throw new Error("invalid via labels"); }
  if (!labels || Object.getPrototypeOf(labels) !== Object.prototype ||
      Object.entries(labels).some(([key, value]) => !ALIAS.test(key) || typeof value !== "string"))
    throw new Error("invalid via labels");
  return labels;
}
function publicViaLabel(alias, labels) {
  const label = Object.hasOwn(labels, alias) ? labels[alias] : "automation";
  return VIA_LABEL.test(label) && label === label.trim() && !SECRET.test(label) ? label : "automation";
}

function validate(input, channels) {
  if (!input || Object.getPrototypeOf(input) !== Object.prototype ||
      Object.keys(input).some(k => !KEYS.includes(k)) ||
      !KEYS.every(k => Object.hasOwn(input, k))) throw new Error();
  if (typeof input.channel !== "string" || !UUID.test(input.channel) ||
      (!(channels.has("*")) && !channels.has(input.channel)) ||
      typeof input.alias !== "string" || !ALIAS.test(input.alias) ||
      SECRET.test(input.alias) || typeof input.text !== "string" ||
      !input.text.trim() || input.text.includes("🤖") || Buffer.byteLength(input.text, "utf8") > 10000 ||
      CONTROL_OR_FORMAT.test(input.text.replaceAll("\n", "")) || SECRET.test(input.text) ||
      ![true, false].includes(input.dry_run) ||
      input.text.normalize("NFKC").split("\n").some(line =>
        /^[\s\p{P}\p{S}]*(?:via(?:[\s\p{P}]|$)|(?:from|author|signed by)\s*:)/iu.test(line)))
    throw new Error();
  return input;
}

const HEX64 = /^[0-9a-f]{64}$/;
const CHANNEL_NAME = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const OP_KEYS = {
  buzz_list_members: ["op", "channel", "dry_run", "owner"],
  buzz_add_member: ["op", "channel", "pubkey", "dry_run", "owner"],
  buzz_remove_member: ["op", "channel", "pubkey", "dry_run", "owner"],
  buzz_create_channel: ["op", "name", "dry_run", "owner"],
  buzz_lookup: ["op", "pubkey", "dry_run", "owner"],
};

function conditionsApply(conditions, event) {
  if (typeof conditions !== "string") return false;
  if (conditions === "") return true;
  return conditions.split("&").every(clause => {
    if (/^kind=(0|[1-9][0-9]{0,4})$/.test(clause))
      return Number(clause.slice(5)) <= 65535 && Number(clause.slice(5)) === event.kind;
    const match = /^created_at([<>])(0|[1-9][0-9]{0,9})$/.exec(clause);
    if (!match || Number(match[2]) > 4294967295) return false;
    return match[1] === "<" ? event.created_at < Number(match[2]) : event.created_at > Number(match[2]);
  });
}

function nip98(secret, endpoint, body) {
  const serialized = JSON.stringify(body);
  const auth = finalizeEvent({
    kind: 27235, content: "", created_at: Math.floor(Date.now() / 1000),
    tags: [["u", endpoint], ["method", "POST"],
      ["payload", createHash("sha256").update(serialized).digest("hex")], ["nonce", randomUUID()]],
  }, secret);
  return `Nostr ${Buffer.from(JSON.stringify(auth)).toString("base64")}`;
}

async function signedPost(url, path, body, secret, fetchImpl) {
  if (process.env.BUZZ_SIGNER_LIVE !== "1" || !secret) throw new Error("signer disabled");
  const endpoint = `${url.origin}${path}`;
  const serialized = JSON.stringify(body);
  const response = await fetchImpl(endpoint, {
    method: "POST", redirect: "error", signal: AbortSignal.timeout(4000),
    headers: { authorization: nip98(secret, endpoint, body), "content-type": "application/json" },
    body: serialized,
  });
  if (!response.ok) throw new Error("relay rejected request");
  return response.json();
}

async function query(url, filter, secret, fetchImpl) {
  const events = await signedPost(url, "/query", [filter], secret, fetchImpl);
  if (!Array.isArray(events) || events.some(event => !verifyEvent(event))) throw new Error("invalid relay response");
  return events;
}

async function publish(url, event, secret, fetchImpl) {
  const response = await signedPost(url, "/events", event, secret, fetchImpl);
  if (!response?.accepted && !response?.message?.startsWith("duplicate")) throw new Error("event rejected");
}

function tagValues(event, key) {
  return event.tags.filter(tag => Array.isArray(tag) && tag[0] === key);
}
function oneTag(event, key) {
  const tags = tagValues(event, key);
  if (tags.length !== 1 || typeof tags[0][1] !== "string") throw new Error("invalid event tags");
  return tags[0][1];
}
function projectChannel(metadata, roster, id) {
  if (metadata.kind !== 39000 || roster.kind !== 39002 || metadata.pubkey !== roster.pubkey ||
      oneTag(metadata, "d") !== id || oneTag(roster, "d") !== id) throw new Error("channel mismatch");
  const names = tagValues(metadata, "name");
  const vis = [...tagValues(metadata, "visibility"),
    ...tagValues(metadata, "private").map(tag => ["visibility", "private"]),
    ...tagValues(metadata, "public").map(tag => ["visibility", "public"])];
  const types = tagValues(metadata, "t");
  if (names.length !== 1 || vis.length !== 1 || !types.length) throw new Error("invalid metadata");
  if (typeof names[0][1] !== "string" || CONTROL_OR_FORMAT.test(names[0][1])) throw new Error("invalid name");
  const visibility = vis[0][1];
  if (!new Set(["private", "public"]).has(visibility)) throw new Error("invalid visibility");
  if (typeof types[0][1] !== "string") throw new Error("invalid type");
  const memberTags = tagValues(roster, "p");
  const seen = new Set();
  const members = memberTags.map(tag => {
    if (tag.length < 4 || !HEX64.test(tag[1]) || typeof tag[3] !== "string" || !tag[3]) throw new Error("invalid member");
    if (seen.has(tag[1])) throw new Error("duplicate member");
    seen.add(tag[1]);
    return { pubkey: tag[1], role: tag[3] };
  });
  const owners = members.filter(member => member.role === "owner");
  if (owners.length !== 1) throw new Error("missing or ambiguous owner");
  return { channel_id: id, name: names[0][1], visibility: visibility === "public" ? "open" : "private",
    type: types[0][1], owner: owners[0].pubkey, members };
}

async function lookupProfile(url, key, secret, fetchImpl) {
  const events = await query(url, { kinds: [0], authors: [key], limit: 1 }, secret, fetchImpl);
  const event = events.find(candidate => candidate.kind === 0 && candidate.pubkey === key);
  if (!event) return null;
  let content;
  try { content = JSON.parse(event.content); } catch { return null; }
  if (!content || typeof content !== "object" || Array.isArray(content)) return null;
  const auth = tagValues(event, "auth");
  let owner = null;
  if (auth.length === 1 && auth[0].length === 4 && HEX64.test(auth[0][1]) &&
      /^[0-9a-f]{128}$/.test(auth[0][3]) && conditionsApply(auth[0][2], event)) {
    try {
      const { schnorr } = await import("@noble/curves/secp256k1.js");
      const message = createHash("sha256").update(`nostr:agent-auth:${key}:${auth[0][2]}`).digest();
      if (schnorr.verify(Buffer.from(auth[0][3], "hex"), message, Buffer.from(auth[0][1], "hex"))) owner = auth[0][1];
    } catch { /* Invalid or unsupported attestation is not a verified owner. */ }
  }
  const profile = { pubkey: key, name: typeof content.name === "string" ? content.name : null,
    display_name: typeof content.display_name === "string" ? content.display_name : null,
    identity: owner ? "agent" : auth.length ? "unverified" : "user", owner_pubkey: owner };
  return profile;
}

export function createSigner({ relay, pubkey, channels, secret, fetchImpl = fetch, now = () => Math.floor(Date.now() / 1000) }) {
  const url = new URL(relay);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash ||
      url.pathname !== "/" || !HEX64.test(pubkey) || (secret && getPublicKey(secret) !== pubkey))
    throw new Error("Invalid signer configuration");
  const allowed = new Set(channels);
  const mode = attributionMode();
  const viaLabels = mode === "client" ? loadViaLabels() : null;
  return async raw => {
    try {
      if (!raw || Object.getPrototypeOf(raw) !== Object.prototype) throw new Error();
      if (raw.dry_run === false && (!secret || process.env.BUZZ_SIGNER_LIVE !== "1")) throw new Error();
      if (raw.op === undefined) {
        const request = validate(raw, allowed);
        const content = mode === "client" ? request.text.trimEnd() :
          `🤖 ${request.text.trimEnd()}\n🤖 from "${request.alias}" via lite-llm MCP 🤖`;
        const attribution = mode === "client" ? [["buzz:via", publicViaLabel(request.alias, viaLabels)]] : [];
        if (request.dry_run) return mode === "client" ? { preview: content, tags: attribution } : { preview: content };
        const tags = [["h", request.channel], ["ms", String(Date.now() % 1000)], ...attribution];
        const event = finalizeEvent({ kind: 9, created_at: now(), content, tags }, secret);
        await publish(url, event, secret, fetchImpl);
        return { id: event.id };
      }
      if (typeof raw.op !== "string" || !Object.hasOwn(OP_KEYS, raw.op)) throw new Error();
      if (Object.hasOwn(raw, "pubkey") && typeof raw.pubkey !== "string") throw new Error();
      const keys = OP_KEYS[raw.op];
      if (!keys || Object.keys(raw).some(key => !keys.includes(key)) || keys.some(key => !Object.hasOwn(raw, key))) throw new Error();
      if (raw.owner !== pubkey || typeof raw.dry_run !== "boolean") throw new Error();
      if (raw.op === "buzz_create_channel") {
        if (!allowed.has("*") || typeof raw.name !== "string" || !CHANNEL_NAME.test(raw.name) || SECRET.test(raw.name)) throw new Error();
        const id = randomUUID();
        const projected = { channel_id: id, name: raw.name, visibility: "private", type: "stream",
          owner: pubkey, members: [{ pubkey, role: "owner" }] };
        if (raw.dry_run) return { preview: projected };
        const event = finalizeEvent({ kind: 9007, created_at: now(), content: "", tags: [
          ["h", id], ["name", raw.name], ["visibility", "private"], ["channel_type", "stream"],
        ] }, secret);
        await publish(url, event, secret, fetchImpl);
        return { result: projected };
      }
      if (raw.op === "buzz_lookup") {
        if (!HEX64.test(raw.pubkey)) throw new Error();
        const profile = await lookupProfile(url, raw.pubkey, secret, fetchImpl);
        return { result: profile };
      }
      if (typeof raw.channel !== "string" || !UUID.test(raw.channel) ||
          (!allowed.has("*") && !allowed.has(raw.channel))) throw new Error();
      if (raw.op !== "buzz_list_members" && !HEX64.test(raw.pubkey)) throw new Error();
      const id = raw.channel;
      const [metadataRows, rosterRows] = await Promise.all([
        query(url, { kinds: [39000], "#d": [id], limit: 1 }, secret, fetchImpl),
        query(url, { kinds: [39002], "#d": [id], limit: 1 }, secret, fetchImpl),
      ]);
      if (metadataRows.length !== 1 || rosterRows.length !== 1) throw new Error();
      const channel = projectChannel(metadataRows[0], rosterRows[0], id);
      if (raw.op === "buzz_list_members") return { result: channel };
      if (channel.owner !== pubkey || channel.type !== "stream") throw new Error();
      if (raw.pubkey === pubkey) throw new Error();
      const member = channel.members.find(candidate => candidate.pubkey === raw.pubkey);
      if (raw.op === "buzz_add_member" && member) throw new Error();
      if (raw.op === "buzz_remove_member" && (!member || member.role !== "member")) throw new Error();
      if (raw.dry_run) return { preview: { ...channel, action: raw.op, pubkey: raw.pubkey } };
      const event = finalizeEvent({ kind: raw.op === "buzz_add_member" ? 9000 : 9001,
        created_at: now(), content: "", tags: [["h", id], ["p", raw.pubkey],
          ...(raw.op === "buzz_add_member" ? [["role", "member"]] : [])] }, secret);
      await publish(url, event, secret, fetchImpl);
      return { result: { event_id: event.id, accepted: true } };
    } catch { return { error: true }; }
  };
}

async function loadSecret(pubkey) {
  if (process.env.BUZZ_SIGNER_LIVE !== "1") return undefined;
  const secretFile = process.env.BUZZ_SIGNER_SECRET_FILE;
  if (!secretFile) throw new Error("Signer unavailable");
  const encoded = (await readFile(secretFile, "utf8")).trim();
  const decoded = decode(encoded);
  if (decoded.type !== "nsec" || getPublicKey(decoded.data) !== pubkey)
    throw new Error("Signer unavailable");
  return decoded.data;
}

export async function start({ socketPath, relay, pubkey, channels, secret }) {
  process.umask(0o077);
  const key = secret ?? await loadSecret(pubkey);
  const sign = createSigner({ relay, pubkey, channels, secret: key });
  try {
    const info = await lstat(socketPath);
    if (!info.isSocket()) throw new Error("Signer unavailable");
    await unlink(socketPath);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  const server = createServer(socket => {
    let data = "";
    let handled = false;
    socket.setEncoding("utf8");
    socket.setTimeout(5000, () => {
      if (!handled) socket.end('{"error":true}\n');
      handled = true;
    });
    socket.on("data", chunk => {
      if (handled) return;
      data += chunk;
      if (Buffer.byteLength(data, "utf8") > 20000) {
        handled = true;
        socket.end('{"error":true}\n');
        return;
      }
      const newline = data.indexOf("\n");
      if (newline < 0) return;
      handled = true;
      if (data.indexOf("\n", newline + 1) >= 0 || data.slice(newline + 1).length) {
        socket.end('{"error":true}\n');
        return;
      }
      void (async () => {
        try { socket.end(`${JSON.stringify(await sign(JSON.parse(data.slice(0, newline))))}\n`); }
        catch { socket.end('{"error":true}\n'); }
      })();
    });
    socket.on("error", () => {});
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, resolve);
  });
  await chmod(socketPath, 0o600);
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const channels = process.env.BUZZ_CHANNELS;
  try {
    if (!process.env.BUZZ_SIGNER_SOCKET || !process.env.BUZZ_RELAY ||
        !process.env.BUZZ_PUBKEY || !channels ||
        (channels !== "*" && channels.split(",").some(c => !UUID.test(c))))
      throw new Error();
    await start({
      socketPath: process.env.BUZZ_SIGNER_SOCKET,
      relay: process.env.BUZZ_RELAY,
      pubkey: process.env.BUZZ_PUBKEY,
      channels: channels.split(","),
    });
  } catch {
    process.stderr.write("buzz-mcp-signer: startup failed\n");
    process.exitCode = 1;
  }
}
