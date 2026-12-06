import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { test } from "node:test";
import worker, { RelayRoom, verifyGateToken } from "../src/index.ts";

const subtle = globalThis.crypto?.subtle ?? webcrypto.subtle;

async function makeGateSubprotocol(secret, roomId, role, tsMin) {
  const enc = new TextEncoder();
  const key = await subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await subtle.sign("HMAC", key, enc.encode(`${roomId}|${role}|${tsMin}`)));
  const hex = Array.from(sig, (b) => b.toString(16).padStart(2, "0")).join("");
  return `cw-v2.${role}.${tsMin}.${hex}`;
}

function makeFakeWs(tag) {
  let attachment = null;
  return {
    tag,
    readyState: 1, // OPEN
    sent: [],
    closed: null,
    serializeAttachment(v) { attachment = structuredClone(v); },
    deserializeAttachment() { return attachment ? structuredClone(attachment) : null; },
    send(msg) { this.sent.push(msg); },
    close(code, reason) {
      // Simulate workerd rejecting reserved codes 1004/1005/1006/1015
      const valid = code === undefined || (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1011) || (code >= 3000 && code <= 4999);
      if (!valid) {
        throw new Error(`InvalidAccessError: reserved close code ${code}`);
      }
      this.readyState = 2; // CLOSING (stays in getWebSockets until async close!)
      this.closed = { code, reason };
    },
  };
}

test("verifyGateToken accepts valid HMAC within skew window and rejects tampering/expiry", async () => {
  const nowMs = 29900000 * 60_000 + 15_000;
  const proto = await makeGateSubprotocol("test-gate-secret-1234", "room_alpha_01", "watch", 29900000);

  const ok = await verifyGateToken("test-gate-secret-1234", "room_alpha_01", proto, nowMs);
  assert.deepEqual(ok, { ok: true, role: "watch", negotiatedProtocol: proto });

  // Wrong room
  assert.deepEqual(await verifyGateToken("test-gate-secret-1234", "room_other_99", proto, nowMs), { ok: false });
  // Wrong secret
  assert.deepEqual(await verifyGateToken("wrong-secret", "room_alpha_01", proto, nowMs), { ok: false });
  // Expired (> 2 min skew)
  assert.deepEqual(await verifyGateToken("test-gate-secret-1234", "room_alpha_01", proto, nowMs + 5 * 60_000), { ok: false });
  // Multi-protocol header list (bounded to 4 cw-v2 candidates)
  const okList = await verifyGateToken("test-gate-secret-1234", "room_alpha_01", `foo, ${proto}, bar`, nowMs);
  assert.deepEqual(okList, { ok: true, role: "watch", negotiatedProtocol: proto });

  const paddedBad = Array.from({ length: 5 }, (_, i) => `cw-v2.watch.29900000.${String(i).repeat(64)}`).join(", ");
  assert.deepEqual(await verifyGateToken("test-gate-secret-1234", "room_alpha_01", `${paddedBad}, ${proto}`, nowMs), { ok: false });
});

test("Worker fetch returns 404 without calling Durable Object on invalid probes", async () => {
  let doLookups = 0;
  const env = {
    RELAY_GATE_SECRET: "secret-123",
    RELAY_ROOM: {
      idFromName() {
        doLookups += 1;
        return "id";
      },
      get() {
        return { fetch: async () => new Response("ok") };
      },
    },
  };

  const r1 = await worker.fetch(new Request("https://x.workers.dev/r/room_alpha_01"), env);
  assert.equal(r1.status, 404);
  const r2 = await worker.fetch(
    new Request("https://x.workers.dev/r/room_alpha_01", { headers: { Upgrade: "websocket" } }),
    env,
  );
  assert.equal(r2.status, 404);
  const r3 = await worker.fetch(
    new Request("https://x.workers.dev/r/room_alpha_01", {
      headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": "cw-v2.watch.29900000." + "00".repeat(32) },
    }),
    env,
  );
  assert.equal(r3.status, 404);
  assert.equal(doLookups, 0, "Probes must NEVER touch Durable Objects");

  const nowMin = Math.floor(Date.now() / 60_000);
  const validProto = await makeGateSubprotocol("secret-123", "room_alpha_01", "host", nowMin);
  const r4 = await worker.fetch(
    new Request("https://x.workers.dev/r/room_alpha_01", {
      headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": validProto },
    }),
    env,
  );
  assert.equal(r4.status, 200);
  assert.equal(doLookups, 1);
});

test("RelayRoom forwards opaque binary frames, enforces 960 KiB cap, and blocks spoofed relay_event", async () => {
  const sockets = [];
  const hostWs = makeFakeWs("host");
  const watchWs = makeFakeWs("watch");
  sockets.push(hostWs, watchWs);

  const fakeCtx = {
    getWebSockets(tag) {
      return tag ? sockets.filter((s) => s.tag === tag) : [...sockets];
    },
    getTags(ws) {
      return [ws.tag];
    },
  };
  const room = new RelayRoom(fakeCtx, {});

  // Binary E2EE frame watch -> host (including >512 KiB up to 960 KiB)
  const bin = new Uint8Array([0xe2, 0x01, 0, 0, 0, 1, 9, 8, 7]).buffer;
  await room.webSocketMessage(watchWs, bin);
  assert.equal(hostWs.sent.length, 1);
  assert.deepEqual(new Uint8Array(hostWs.sent[0]), new Uint8Array([0xe2, 0x01, 0, 0, 0, 1, 9, 8, 7]));

  const med = new Uint8Array(700 * 1024).buffer;
  await room.webSocketMessage(watchWs, med);
  assert.equal(hostWs.sent.length, 2);

  // Spoofed relay_event text frame rejected with 1008
  await room.webSocketMessage(watchWs, JSON.stringify({ relay_event: "peer_offline" }));
  assert.equal(watchWs.closed?.code, 1008);

  // Oversized frame rejected (> 960 KiB)
  const watchWs2 = makeFakeWs("watch");
  sockets.push(watchWs2);
  const huge = new Uint8Array(961 * 1024).buffer;
  await room.webSocketMessage(watchWs2, huge);
  assert.equal(watchWs2.closed?.code, 1009);
});

test("RelayRoom async eviction close NEVER blasts spurious peer_offline, and webSocketError / 1005 close notify cleanly", async () => {
  const sockets = [];
  const oldHost = makeFakeWs("host");
  const newHost = makeFakeWs("host");
  const watchWs = makeFakeWs("watch");
  sockets.push(oldHost, watchWs);

  const fakeCtx = {
    getWebSockets(tag) {
      return tag ? sockets.filter((s) => s.tag === tag) : [...sockets];
    },
    getTags(ws) {
      return [ws.tag];
    },
  };
  const room = new RelayRoom(fakeCtx, {});

  // Simulate eviction of oldHost while newHost replaces it (like fetch())
  oldHost.serializeAttachment({ replaced: true, offlineNotified: true });
  oldHost.close(4009, "replaced");
  sockets.push(newHost);

  // In-flight frame from replaced oldHost MUST be dropped
  await room.webSocketMessage(oldHost, new Uint8Array([1, 2, 3]).buffer);
  assert.equal(watchWs.sent.length, 0);

  // Delayed async webSocketClose on evicted oldHost MUST NOT send peer_offline to watch
  await room.webSocketClose(oldHost, 4009, "replaced");
  assert.equal(watchWs.sent.length, 0, "Evicted host close must never blast peer_offline to watch");

  // Codeless 1005 close on active newHost must not throw and MUST notify watch once
  await room.webSocketClose(newHost, 1005, "");
  assert.equal(watchWs.sent.length, 1);
  assert.deepEqual(JSON.parse(watchWs.sent[0]), { relay_event: "peer_offline" });

  // webSocketError on active watch must notify a newly connected host once
  const host3 = makeFakeWs("host");
  sockets.push(host3);
  await room.webSocketError(watchWs);
  assert.equal(host3.sent.length, 1);
  assert.deepEqual(JSON.parse(host3.sent[0]), { relay_event: "peer_offline" });
  // Subsequent webSocketClose after webSocketError must be idempotent (no duplicate peer_offline)
  await room.webSocketClose(watchWs, 1011, "socket_error");
  assert.equal(host3.sent.length, 1);
});
