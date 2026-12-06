/**
 * Zero-Knowledge E2EE WebSocket Relay for Claude Watch (Cloudflare Workers + SQLite Durable Objects).
 *
 * Security & Free-Plan Design:
 * - Stateless edge HMAC-SHA256 pre-auth gate verified in Worker `fetch()` BEFORE `env.RELAY_ROOM.idFromName()`.
 *   Random internet probes receive an instant 404 in <0.1 ms with ZERO Durable Object lookups or wake-ups.
 * - Per-(IP, room) in-isolate burst guard protects the Workers Free 100k/day quota from noisy scanners
 *   without locking out valid users sharing corporate Zscaler / CGNAT egress IPs.
 * - Uses Durable Objects WebSocket Hibernation API (`ctx.acceptWebSocket`); RFC 6455 Ping/Pong control
 *   frames are answered natively at the edge with 0 hibernation wake-ups.
 * - Hard 2-slot room cap (`host` and `watch`). Evicted sockets are tagged `replaced: true` via
 *   `serializeAttachment()` so async `webSocketClose` never blasts spurious `peer_offline` to new sessions.
 */

export interface Env {
  RELAY_ROOM: DurableObjectNamespace;
  RELAY_GATE_SECRET: string;
}

interface SocketAttachment {
  replaced?: boolean;
  offlineNotified?: boolean;
}

const ROOM_RE = /^\/r\/([A-Za-z0-9_-]{8,64})$/;
const SUBPROTO_PREFIX = "cw-v2.";
const MAX_FRAME_BYTES = 960 * 1024; // 960 KiB cap (comfortably fits 512 KiB raw Opus -> ~685 KiB Base64+E2EE)
const MAX_SUBPROTO_CANDIDATES = 4;
const GATE_SKEW_MINUTES = 2;

// Lightweight per-isolate (IP, room) failure rate limiter (blocks scanner floods before hitting DO)
const ipFailBuckets = new Map<string, { minute: number; count: number }>();
const MAX_FAILED_PROBES_PER_MIN = 30;

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(hex)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function verifyGateToken(
  secret: string,
  roomId: string,
  subprotocolHeader: string | null,
  nowMs: number = Date.now(),
): Promise<{ ok: true; role: "host" | "watch"; negotiatedProtocol: string } | { ok: false }> {
  if (!secret || !subprotocolHeader) return { ok: false };
  const candidates = subprotocolHeader
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.startsWith(SUBPROTO_PREFIX))
    .slice(0, MAX_SUBPROTO_CANDIDATES);

  if (candidates.length === 0) return { ok: false };

  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const nowMin = Math.floor(nowMs / 60_000);

  for (const cand of candidates) {
    // Format: cw-v2.<role>.<ts_min>.<hmac_hex>
    const parts = cand.split(".");
    if (parts.length !== 4) continue;
    const [, role, tsMinStr, hmacHex] = parts;
    if (role !== "host" && role !== "watch") continue;
    if (!/^\d{6,12}$/.test(tsMinStr)) continue;
    const tsMin = Number(tsMinStr);
    if (!Number.isSafeInteger(tsMin) || Math.abs(nowMin - tsMin) > GATE_SKEW_MINUTES) continue;

    const sigBytes = hexToBytes(hmacHex);
    if (!sigBytes) continue;
    const msg = enc.encode(`${roomId}|${role}|${tsMin}`);
    const valid = await crypto.subtle.verify("HMAC", key, sigBytes, msg);
    if (valid) {
      return { ok: true, role, negotiatedProtocol: cand };
    }
  }
  return { ok: false };
}

function recordFailedProbe(bucketKey: string, nowMs: number): boolean {
  const curMin = Math.floor(nowMs / 60_000);
  const entry = ipFailBuckets.get(bucketKey);
  if (!entry || entry.minute !== curMin) {
    if (ipFailBuckets.size > 2048) ipFailBuckets.clear();
    ipFailBuckets.set(bucketKey, { minute: curMin, count: 1 });
    return false;
  }
  entry.count += 1;
  return entry.count > MAX_FAILED_PROBES_PER_MIN;
}

function isPeerSpoofedRelayEvent(message: string): boolean {
  if (!message.includes('"relay_event"')) return false;
  try {
    const parsed = JSON.parse(message);
    return parsed !== null && typeof parsed === "object" && "relay_event" in parsed;
  } catch {
    return false;
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const nowMs = Date.now();
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";

    // Reject non-WebSocket traffic and invalid routes immediately (0 DO calls)
    const upgrade = request.headers.get("Upgrade");
    if (!upgrade || upgrade.toLowerCase() !== "websocket") {
      return new Response("Not found", { status: 404 });
    }

    const url = new URL(request.url);
    const match = ROOM_RE.exec(url.pathname);
    if (!match) {
      return new Response("Not found", { status: 404 });
    }
    const roomId = match[1];
    const bucketKey = `${ip}:${roomId}`;

    const prevBucket = ipFailBuckets.get(bucketKey);
    const curMin = Math.floor(nowMs / 60_000);
    if (prevBucket && prevBucket.minute === curMin && prevBucket.count > MAX_FAILED_PROBES_PER_MIN) {
      return new Response("Not found", { status: 404 });
    }

    const auth = await verifyGateToken(
      env.RELAY_GATE_SECRET || "",
      roomId,
      request.headers.get("Sec-WebSocket-Protocol"),
      nowMs,
    );
    if (!auth.ok) {
      recordFailedProbe(bucketKey, nowMs);
      return new Response("Not found", { status: 404 });
    }

    // Route verified peer into the room's SQLite Durable Object
    const id = env.RELAY_ROOM.idFromName(roomId);
    const stub = env.RELAY_ROOM.get(id);
    const forwardedHeaders = new Headers(request.headers);
    forwardedHeaders.set("X-CW-Role", auth.role);
    forwardedHeaders.set("X-CW-Negotiated-Protocol", auth.negotiatedProtocol);
    return stub.fetch(new Request(request.url, { method: "GET", headers: forwardedHeaders }));
  },
};

export class RelayRoom {
  private ctx: DurableObjectState;

  constructor(ctx: DurableObjectState, _env: Env) {
    this.ctx = ctx;
  }

  private getAttachment(ws: WebSocket): SocketAttachment {
    try {
      const att = (ws as any).deserializeAttachment?.();
      if (att && typeof att === "object") return att as SocketAttachment;
    } catch {
      // ignore
    }
    return {};
  }

  private setAttachment(ws: WebSocket, patch: Partial<SocketAttachment>): void {
    try {
      const prev = this.getAttachment(ws);
      (ws as any).serializeAttachment?.({ ...prev, ...patch });
    } catch {
      // ignore in unit-test mocks without attachment support
    }
  }

  private getActiveSockets(role: "host" | "watch", exclude?: WebSocket): WebSocket[] {
    const out: WebSocket[] = [];
    for (const s of this.ctx.getWebSockets(role)) {
      if (s === exclude) continue;
      if (this.getAttachment(s).replaced) continue;
      const rs = (s as any).readyState;
      // WebSocket.OPEN === 1; allow undefined in lightweight test fakes
      if (rs !== undefined && rs !== 1) continue;
      out.push(s);
    }
    return out;
  }

  private notifyPeerOfflineIfLast(ws: WebSocket): void {
    const att = this.getAttachment(ws);
    if (att.replaced || att.offlineNotified) return;
    this.setAttachment(ws, { offlineNotified: true });

    const tags = this.ctx.getTags(ws);
    const senderRole = tags[0];
    if (senderRole !== "host" && senderRole !== "watch") return;

    // Never send peer_offline if another active socket already holds senderRole!
    if (this.getActiveSockets(senderRole, ws).length > 0) return;

    const oppositeRole = senderRole === "host" ? "watch" : "host";
    for (const peer of this.getActiveSockets(oppositeRole)) {
      try {
        peer.send(JSON.stringify({ relay_event: "peer_offline" }));
      } catch {
        // ignore send errors
      }
    }
  }

  async fetch(request: Request): Promise<Response> {
    const role = request.headers.get("X-CW-Role");
    const negotiated = request.headers.get("X-CW-Negotiated-Protocol") || "";
    if (role !== "host" && role !== "watch") {
      return new Response("Not found", { status: 404 });
    }

    // Tag & evict any stale socket previously holding this same role BEFORE closing it
    for (const existing of this.ctx.getWebSockets(role)) {
      this.setAttachment(existing, { replaced: true, offlineNotified: true });
      try {
        existing.close(4009, "replaced");
      } catch {
        // ignore close errors on stale sockets
      }
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.ctx.acceptWebSocket(server, [role]);
    this.setAttachment(server, { replaced: false, offlineNotified: false });

    // Notify peers if both active roles are now present so host starts a clean E2EE challenge
    const oppositeRole = role === "host" ? "watch" : "host";
    const oppositeSockets = this.getActiveSockets(oppositeRole);
    if (oppositeSockets.length > 0) {
      if (role === "host") {
        // Guarantee Watch resets any prior E2EE state strictly BEFORE the new Host sends plaintext ws_auth_challenge!
        for (const w of oppositeSockets) {
          try {
            w.send(JSON.stringify({ relay_event: "peer_offline" }));
          } catch {
            // ignore send errors
          }
        }
        try {
          server.send(JSON.stringify({ relay_event: "peer_ready" }));
        } catch {
          // ignore send errors
        }
      } else {
        for (const h of oppositeSockets) {
          try {
            h.send(JSON.stringify({ relay_event: "peer_ready" }));
          } catch {
            // ignore send errors
          }
        }
      }
    }

    const respHeaders = new Headers();
    if (negotiated) {
      respHeaders.set("Sec-WebSocket-Protocol", negotiated);
    }
    return new Response(null, { status: 101, webSocket: client, headers: respHeaders });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    // Drop any in-flight frames from an already-replaced socket (prevents stale E2EE poisoning)
    if (this.getAttachment(ws).replaced) {
      return;
    }

    const byteLen =
      typeof message === "string"
        ? new TextEncoder().encode(message).byteLength
        : message.byteLength;
    if (byteLen > MAX_FRAME_BYTES) {
      try {
        ws.close(1009, "frame_too_large");
      } catch {
        // ignore
      }
      return;
    }

    // Reject peer-originated control-event spoofing
    if (typeof message === "string" && isPeerSpoofedRelayEvent(message)) {
      try {
        ws.close(1008, "reserved_event");
      } catch {
        // ignore
      }
      return;
    }

    const tags = this.ctx.getTags(ws);
    const senderRole = tags[0];
    if (senderRole !== "host" && senderRole !== "watch") return;
    const targetRole = senderRole === "host" ? "watch" : "host";

    const targets = this.getActiveSockets(targetRole, ws);
    let delivered = 0;
    for (const peer of targets) {
      try {
        peer.send(message);
        delivered += 1;
      } catch {
        try {
          peer.close(1011, "forward_failed");
        } catch {
          // ignore
        }
      }
    }

    if (delivered === 0) {
      try {
        ws.send(JSON.stringify({ relay_event: "peer_offline" }));
      } catch {
        // ignore
      }
    }
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    try {
      // Never echo reserved close codes (1004, 1005, 1006, 1015) which throw InvalidAccessError in workerd
      const isValidCloseCode =
        (code >= 1000 && code <= 1003) ||
        (code >= 1007 && code <= 1011) ||
        (code >= 3000 && code <= 4999);
      if (isValidCloseCode) {
        ws.close(code, reason);
      } else {
        ws.close();
      }
    } catch {
      // ignore
    }
    this.notifyPeerOfflineIfLast(ws);
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    try {
      ws.close(1011, "socket_error");
    } catch {
      // ignore
    }
    this.notifyPeerOfflineIfLast(ws);
  }
}
