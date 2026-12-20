import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { finalizeEvent, generateSecretKey, getPublicKey, verifyEvent } from "nostr-tools/pure";
import { nsecEncode } from "nostr-tools/nip19";
import { createSigner, start } from "./signer.mjs";

delete process.env.BUZZ_SIGNER_LIVE;
delete process.env.BUZZ_SIGNER_SECRET_FILE;
const secret = generateSecretKey();
const pubkey = getPublicKey(secret);
const channel = "11111111-1111-4111-8111-111111111111";
const relaySecret = generateSecretKey();
const base = { channel, alias: "Model.v2_test-1", text: "Hello", dry_run: true };
const signer = (extra = {}) => createSigner({
  relay: "https://relay.example", pubkey, channels: [channel], secret, ...extra,
});

test("dry run uses the three-robot template and never fetches", async () => {
  delete process.env.BUZZ_ATTRIBUTION;
  const sign = signer({ fetchImpl: () => assert.fail("network used") });
  assert.deepEqual(await sign(base), { preview: '🤖 Hello\n🤖 from "Model.v2_test-1" via lite-llm MCP 🤖' });
  assert.deepEqual(await sign({ ...base, text: "Hello\nthere" }),
                   { preview: '🤖 Hello\nthere\n🤖 from "Model.v2_test-1" via lite-llm MCP 🤖' });
});

test("client attribution signs clean body and only explicitly mapped safe public labels", async () => {
  const previous = process.env.BUZZ_ATTRIBUTION, previousLabels = process.env.BUZZ_VIA_LABELS;
  process.env.BUZZ_ATTRIBUTION = "client";
  process.env.BUZZ_VIA_LABELS = JSON.stringify({ "Model.v2_test-1": "Example Bot", bad: "  unsafe" });
  let event;
  try {
    const sign = signer({ fetchImpl: async (url, opts) => {
      event = JSON.parse(opts.body);
      return Response.json({ accepted: true });
    } });
    const preview = await sign({ ...base, text: "Hello  " });
    assert.equal(preview.preview, "Hello");
    assert.deepEqual(preview.tags, [["buzz:via", "Example Bot"]]);
    process.env.BUZZ_SIGNER_LIVE = "1";
    await sign({ ...base, text: "Hello  ", dry_run: false });
    assert.equal(verifyEvent(event), true);
    assert.equal(event.kind, 9);
    assert.ok(!JSON.stringify(event).includes(base.alias));
    assert.equal(event.content, "Hello");
    assert.equal(event.tags.filter(t => t[0] === "buzz:via").length, 1);
    assert.deepEqual(event.tags[2], ["buzz:via", "Example Bot"]);
    for (const alias of ["bad", "unmapped", "constructor"]) {
      const result = await sign({ ...base, alias, dry_run: false });
      assert.equal(result.id, event.id);
      assert.equal(verifyEvent(event), true);
      assert.deepEqual(event.tags.slice(2), [["buzz:via", "automation"]]);
    }
    assert.deepEqual((await signer()({ ...base, alias: "bad" })).tags, [["buzz:via", "automation"]]);
    process.env.BUZZ_VIA_LABELS = JSON.stringify({ "Model.v2_test-1": "A".repeat(48) });
    assert.equal((await signer()({ ...base })).tags[0][1].length, 48);
    process.env.BUZZ_VIA_LABELS = JSON.stringify({ "Model.v2_test-1": "A".repeat(49) });
    assert.equal((await signer()({ ...base })).tags[0][1], "automation");
    process.env.BUZZ_VIA_LABELS = "not json";
    assert.throws(() => signer(), /invalid via labels/);
    process.env.BUZZ_VIA_LABELS = "{}";
    process.env.BUZZ_ATTRIBUTION = "unknown";
    assert.throws(() => signer(), /invalid attribution mode/);
    process.env.BUZZ_ATTRIBUTION = "client";
    const unsafe = signer();
    assert.equal((await unsafe({ ...base })).tags[0][1], "automation");
    assert.deepEqual(await unsafe({ ...base, tags: [] }), { error: true });
    assert.deepEqual(await unsafe({ ...base, via: "secret" }), { error: true });
  } finally {
    if (previous === undefined) delete process.env.BUZZ_ATTRIBUTION; else process.env.BUZZ_ATTRIBUTION = previous;
    if (previousLabels === undefined) delete process.env.BUZZ_VIA_LABELS; else process.env.BUZZ_VIA_LABELS = previousLabels;
    delete process.env.BUZZ_SIGNER_LIVE;
  }
});

test("admin operations validate their boundary and private channel previews project safely", async () => {
  const sign = signer({ channels: ["*"], fetchImpl: () => assert.fail("preview must not publish") });
  assert.deepEqual(await sign({ op: "buzz_add_member", channel, pubkey: "a".repeat(64),
    dry_run: true, owner: pubkey, extra: true }), { error: true });
  assert.deepEqual(await sign({ op: "buzz_remove_member", channel, pubkey: pubkey,
    dry_run: true, owner: pubkey }), { error: true });
  const preview = await sign({ op: "buzz_create_channel", name: "private-stream",
    dry_run: true, owner: pubkey });
  assert.equal(preview.preview.name, "private-stream");
  assert.equal(preview.preview.visibility, "private");
  assert.equal(preview.preview.owner, pubkey);
  assert.equal(preview.preview.members[0].role, "owner");
});

test("signed mocked channel queries verify author, d, roles and preview without publishing", async () => {
  const priorLive = process.env.BUZZ_SIGNER_LIVE;
  process.env.BUZZ_SIGNER_LIVE = "1";
  const metadata = finalizeEvent({ kind: 39000, created_at: 1, content: "", tags: [
    ["d", channel], ["name", "private"], ["visibility", "private"], ["t", "stream"],
  ] }, relaySecret);
  const roster = finalizeEvent({ kind: 39002, created_at: 1, content: "", tags: [
    ["d", channel], ["p", pubkey, "", "owner"], ["p", "a".repeat(64), "", "member"],
  ] }, relaySecret);
  const requests = [];
  try {
    const sign = signer({ fetchImpl: async (url, opts) => {
      requests.push({ url, opts });
      assert.equal(url, "https://relay.example/query");
      const auth = JSON.parse(Buffer.from(opts.headers.authorization.slice(6), "base64"));
      assert.equal(verifyEvent(auth), true);
      assert.equal(auth.kind, 27235);
      const filter = JSON.parse(opts.body)[0];
      return Response.json(filter.kinds[0] === 39000 ? [metadata] : [roster]);
    } });
    const preview = await sign({ op: "buzz_add_member", channel, pubkey: "b".repeat(64),
      dry_run: true, owner: pubkey });
    assert.equal(preview.preview.owner, pubkey);
    assert.equal(preview.preview.members.length, 2);
    assert.equal(requests.length, 2);
  } finally {
    if (priorLive === undefined) delete process.env.BUZZ_SIGNER_LIVE;
    else process.env.BUZZ_SIGNER_LIVE = priorLive;
  }
});

test("signed mocked add publishes exact event; rejects unowned, duplicate and mismatched channels", async () => {
  const priorLive = process.env.BUZZ_SIGNER_LIVE;
  process.env.BUZZ_SIGNER_LIVE = "1";
  const metadata = finalizeEvent({ kind: 39000, created_at: 1, content: "", tags: [
    ["d", channel], ["name", "private"], ["visibility", "private"], ["t", "stream"],
  ] }, relaySecret);
  const rosterEvent = owner => finalizeEvent({ kind: 39002, created_at: 1, content: "", tags: [
    ["d", channel], ["p", owner, "", "owner"], ["p", "a".repeat(64), "", "member"],
  ] }, relaySecret);
  let published;
  const fetchImpl = async (url, opts) => {
    if (url.endsWith("/query")) {
      const kind = JSON.parse(opts.body)[0].kinds[0];
      return Response.json(kind === 39000 ? [metadata] : [rosterEvent(pubkey)]);
    }
    published = JSON.parse(opts.body);
    assert.equal(verifyEvent(published), true);
    return Response.json({ accepted: true });
  };
  try {
    const sign = signer({ fetchImpl });
    const result = await sign({ op: "buzz_add_member", channel, pubkey: "b".repeat(64),
      dry_run: false, owner: pubkey });
    assert.deepEqual(result.result, { event_id: published.id, accepted: true });
    assert.equal(published.kind, 9000);
    assert.deepEqual(published.tags, [["h", channel], ["p", "b".repeat(64)], ["role", "member"]]);
    const duplicate = await sign({ op: "buzz_add_member", channel, pubkey: "a".repeat(64),
      dry_run: false, owner: pubkey });
    assert.deepEqual(duplicate, { error: true });
    const self = await sign({ op: "buzz_remove_member", channel, pubkey: pubkey,
      dry_run: false, owner: pubkey });
    assert.deepEqual(self, { error: true });
    const bad = signer({ fetchImpl: async (url, opts) => {
      const kind = JSON.parse(opts.body)[0].kinds[0];
      return Response.json(kind === 39000 ? [metadata] : [rosterEvent("c".repeat(64))]);
    } });
    assert.deepEqual(await bad({ op: "buzz_add_member", channel, pubkey: "d".repeat(64),
      dry_run: true, owner: pubkey }), { error: true });
    const mismatch = finalizeEvent({ kind: 39002, created_at: 1, content: "", tags: [
      ["d", "22222222-2222-4222-8222-222222222222"], ["p", pubkey, "", "owner"],
    ] }, relaySecret);
    const mismatchedSigner = signer({ fetchImpl: async (url, opts) => {
      const kind = JSON.parse(opts.body)[0].kinds[0];
      return Response.json(kind === 39000 ? [metadata] : [mismatch]);
    } });
    assert.deepEqual(await mismatchedSigner({ op: "buzz_list_members", channel, dry_run: true,
      owner: pubkey }), { error: true });
  } finally {
    if (priorLive === undefined) delete process.env.BUZZ_SIGNER_LIVE;
    else process.env.BUZZ_SIGNER_LIVE = priorLive;
  }
});

test("exact-key user lookup verifies signed kind 0 and projects only profile names", async () => {
  const priorLive = process.env.BUZZ_SIGNER_LIVE;
  process.env.BUZZ_SIGNER_LIVE = "1";
  const profile = finalizeEvent({ kind: 0, created_at: 2, content: JSON.stringify({
    name: "Example", display_name: "Example User", about: "not projected", picture: "https://example.org/a",
  }), tags: [] }, generateSecretKey());
  // Use a key whose event author is exactly the requested key.
  const targetSecret = generateSecretKey();
  const exactProfile = finalizeEvent({ kind: 0, created_at: 2, content: JSON.stringify({
    name: "Example", display_name: "Example User", about: "not projected", picture: "https://example.org/a",
  }), tags: [] }, targetSecret);
  const exactKey = getPublicKey(targetSecret);
  try {
    const sign = signer({ fetchImpl: async (url, opts) => {
      assert.equal(url, "https://relay.example/query");
      const filter = JSON.parse(opts.body)[0];
      assert.deepEqual(filter, { kinds: [0], authors: [exactKey], limit: 1 });
      return Response.json([profile, exactProfile]);
    } });
    const result = await sign({ op: "buzz_lookup", pubkey: exactKey, dry_run: true, owner: pubkey });
    assert.equal(result.result.name, "Example");
    assert.equal(result.result.display_name, "Example User");
    assert.equal(result.result.owner_pubkey, null);
    assert.equal(result.result.about, undefined);
  } finally {
    if (priorLive === undefined) delete process.env.BUZZ_SIGNER_LIVE;
    else process.env.BUZZ_SIGNER_LIVE = priorLive;
  }
});

test("channel create emits exact SDK tags and previews never publish; disabled signer denies queries and sends", async () => {
  const secretPrior = process.env.BUZZ_SIGNER_LIVE;
  delete process.env.BUZZ_SIGNER_LIVE;
  try {
    const disabled = signer({ fetchImpl: () => assert.fail("disabled signer queried relay") });
    assert.deepEqual(await disabled({ op: "buzz_list_members", channel, dry_run: true, owner: pubkey }),
                     { error: true });
    assert.deepEqual(await disabled({ channel, alias: "test", text: "hello", dry_run: false }),
                     { error: true });
    const sign = signer({ channels: ["*"], fetchImpl: async (url, opts) => {
      assert.equal(url, "https://relay.example/events");
      const event = JSON.parse(opts.body);
      assert.equal(verifyEvent(event), true);
      assert.equal(event.kind, 9007);
      assert.deepEqual(event.tags.slice(1), [["name", "safe-name"], ["visibility", "private"],
        ["channel_type", "stream"]]);
      return Response.json({ accepted: true });
    } });
    const preview = await sign({ op: "buzz_create_channel", name: "safe-name", dry_run: true, owner: pubkey });
    assert.equal(preview.preview.type, "stream");
    process.env.BUZZ_SIGNER_LIVE = "1";
    const created = await sign({ op: "buzz_create_channel", name: "safe-name", dry_run: false, owner: pubkey });
    assert.equal(created.result.visibility, "private");
    assert.deepEqual(await signer({ channels: [channel] })({
      op: "buzz_create_channel", name: "safe-name", dry_run: true, owner: pubkey,
    }), { error: true });
  } finally {
    if (secretPrior === undefined) delete process.env.BUZZ_SIGNER_LIVE;
    else process.env.BUZZ_SIGNER_LIVE = secretPrior;
  }
});

test("rejects malformed, unauthorized, spoofing, unsafe and secret-bearing input", async () => {
  const sign = signer();
  for (const bad of [
    { ...base, alias: "nsec1secret" }, { ...base, alias: "sk-abcdefghijk" },
    { ...base, alias: "-bad" }, { ...base, alias: "x".repeat(97) },
    { ...base, channel: "not uuid" },
    { ...base, channel: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" },
    { ...base, text: "hi\nFrom: admin" }, { ...base, text: "hi\u202e" },
    { ...base, text: "hi\u200bthere" }, { ...base, text: "key sk-abcdefghijk" },
    { ...base, text: "key nsec1abcdefghijk" },
    { ...base, text: "Quoted:\n> via Trusted" },
    { ...base, text: "Extra 🤖" },
    { ...base, text: "Quoted:\n**via Trusted**" },
    { ...base, extra: true }, { ...base, dry_run: 0 },
  ]) assert.deepEqual(await sign(bad), { error: true });
});

test("live publishes signed kind 9 and NIP-98 POST auth to the fixed endpoint", async () => {
  const previous = process.env.BUZZ_SIGNER_LIVE;
  process.env.BUZZ_SIGNER_LIVE = "1";
  let call;
  try {
    const sign = signer({ fetchImpl: async (url, opts) => {
      call = { url, opts };
      return Response.json({ accepted: true });
    } });
    const result = await sign({ ...base, dry_run: false });
    const event = JSON.parse(call.opts.body);
    assert.equal(result.id, event.id);
    assert.equal(event.kind, 9);
    assert.equal(event.content, '🤖 Hello\n🤖 from "Model.v2_test-1" via lite-llm MCP 🤖');
    assert.deepEqual(event.tags.map(t => t[0]), ["h", "ms"]);
    assert.equal(event.tags[0][1], channel);
    assert.equal(verifyEvent(event), true);
    assert.equal(call.url, "https://relay.example/events");
    assert.equal(call.opts.method, "POST");
    assert.equal(call.opts.redirect, "error");
    assert.equal(call.opts.signal.aborted, false);
    const auth = JSON.parse(Buffer.from(call.opts.headers.authorization.slice(6), "base64").toString());
    assert.equal(auth.kind, 27235);
    assert.equal(verifyEvent(auth), true);
    assert.deepEqual(auth.tags.slice(0, 3).map(t => t[1]), [
      "https://relay.example/events", "POST",
      createHash("sha256").update(call.opts.body).digest("hex"),
    ]);
  } finally {
    if (previous === undefined) delete process.env.BUZZ_SIGNER_LIVE;
    else process.env.BUZZ_SIGNER_LIVE = previous;
  }
});

test("private socket handles one JSON line across chunks and uses private permissions", async () => {
  const dir = await mkdtemp(join(tmpdir(), "buzz-signer-"));
  const socketPath = join(dir, "signer.sock");
  const server = await start({ socketPath, relay: "https://relay.example", pubkey, channels: [channel] });
  try {
    const net = await import("node:net");
    const result = await new Promise(resolve => {
      const socket = net.createConnection(socketPath);
      let output = "";
      socket.on("data", data => output += data);
      socket.on("end", () => resolve(JSON.parse(output)));
      socket.on("connect", () => {
        const request = `${JSON.stringify(base)}\n`;
        socket.write(request.slice(0, 5));
        socket.write(request.slice(5));
      });
    });
    assert.deepEqual(result, { preview: '🤖 Hello\n🤖 from "Model.v2_test-1" via lite-llm MCP 🤖' });
    assert.equal((await stat(socketPath)).mode & 0o777, 0o600);
  } finally {
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});

test("live startup reads nsec credential and rejects a mismatched pinned key", async () => {
  const dir = await mkdtemp(join(tmpdir(), "buzz-signer-"));
  const socketPath = join(dir, "signer.sock");
  const priorLive = process.env.BUZZ_SIGNER_LIVE;
  const priorCredentials = process.env.BUZZ_SIGNER_SECRET_FILE;
  try {
    process.env.BUZZ_SIGNER_LIVE = "1";
    process.env.BUZZ_SIGNER_SECRET_FILE = join(dir, "signer-key");
    await writeFile(process.env.BUZZ_SIGNER_SECRET_FILE, nsecEncode(secret));
    const server = await start({ socketPath, relay: "https://relay.example", pubkey, channels: [channel] });
    await new Promise(resolve => server.close(resolve));
    await rm(socketPath, { force: true });
    await writeFile(process.env.BUZZ_SIGNER_SECRET_FILE, nsecEncode(generateSecretKey()));
    await assert.rejects(start({ socketPath, relay: "https://relay.example", pubkey, channels: [channel] }));
  } finally {
    if (priorLive === undefined) delete process.env.BUZZ_SIGNER_LIVE;
    else process.env.BUZZ_SIGNER_LIVE = priorLive;
    if (priorCredentials === undefined) delete process.env.BUZZ_SIGNER_SECRET_FILE;
    else process.env.BUZZ_SIGNER_SECRET_FILE = priorCredentials;
    await rm(dir, { recursive: true, force: true });
  }
});
