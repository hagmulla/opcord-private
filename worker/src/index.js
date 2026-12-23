// OpCord Private signaling Worker.
// Relays ONLY WebRTC SDP/ICE + presence between peers in a room.
// Stores NO messages, NO voice, NO usernames on disk. Room state is
// in-memory in a Durable Object and disappears when the room empties.
//
// Auth model: the invite code never reaches this Worker. Clients send
//   roomId = SHA-256("opcord-room:" + code)   (in the URL)
//   proof  = SHA-256("opcord-auth:" + code)   (in the join message)
// The first joiner registers SHA-256(proof) in memory (TOFU); later
// joiners must present a proof hashing to the same value. Knowing the
// roomId alone is not enough to join. Text/voice stay E2E encrypted
// peer-to-peer regardless — this Worker cannot read them.

const MAX_PEERS = 12;
const MAX_MESSAGE_BYTES = 65536; // SDP can be large; chat never passes here
const MAX_MSGS_PER_MIN = 600;    // ICE candidates burst; still bounded
const PEER_ID_RE = /^p[0-9a-f]{16}$/;
const ROOM_RE = /^[0-9a-f]{32}$/;
const PROOF_RE = /^[0-9a-f]{64}$/;

function allowedOrigin(request, env) {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  const list = (env.ALLOWED_ORIGINS || "")
    .split(",").map((s) => s.trim()).filter(Boolean);
  if (list.length === 0) return true; // set ALLOWED_ORIGINS in production
  return list.includes(origin);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/health") return new Response("ok");
    if (request.headers.get("Upgrade") !== "websocket")
      return new Response("OpCord signaling: websocket only", { status: 426 });
    if (!allowedOrigin(request, env))
      return new Response("origin not allowed", { status: 403 });
    const room = url.searchParams.get("room") || "";
    if (!ROOM_RE.test(room)) return new Response("bad room", { status: 400 });
    const id = env.ROOMS.idFromName(room);
    return env.ROOMS.get(id).fetch(request);
  },
};

export class Room {
  constructor() {
    this.sessions = new Map(); // ws -> {peerId, username, vc, count, windowStart}
    this.proofHash = null;     // in-memory only, never persisted
  }

  async fetch(request) {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();
    const session = { peerId: null, username: null, vc: null, count: 0, windowStart: Date.now() };
    this.sessions.set(server, session);

    server.addEventListener("message", async (event) => {
      try { await this.onMessage(server, session, event.data); }
      catch { this.send(server, { type: "error", message: "bad message" }); }
    });
    const cleanup = () => {
      this.sessions.delete(server);
      if (session.peerId) this.broadcast({ type: "peer-left", peerId: session.peerId }, server);
      if (this.sessions.size === 0) this.proofHash = null; // room forgets everything
    };
    server.addEventListener("close", cleanup);
    server.addEventListener("error", cleanup);
    return new Response(null, { status: 101, webSocket: client });
  }

  send(ws, obj) { try { ws.send(JSON.stringify(obj)); } catch {} }
  broadcast(obj, except) {
    for (const ws of this.sessions.keys()) if (ws !== except) this.send(ws, obj);
  }
  peers(exceptWs) {
    const out = [];
    for (const [ws, s] of this.sessions)
      if (ws !== exceptWs && s.peerId)
        out.push({ peerId: s.peerId, username: s.username, vc: s.vc });
    return out;
  }

  async onMessage(ws, session, data) {
    if (typeof data !== "string" || data.length > MAX_MESSAGE_BYTES) {
      this.send(ws, { type: "error", message: "message too large" });
      return ws.close(1009, "too large");
    }
    const now = Date.now();
    if (now - session.windowStart > 60000) { session.windowStart = now; session.count = 0; }
    if (++session.count > MAX_MSGS_PER_MIN) {
      this.send(ws, { type: "error", message: "rate limited" });
      return ws.close(1008, "rate limited");
    }
    let msg;
    try { msg = JSON.parse(data); } catch { return; }
    if (!msg || typeof msg.type !== "string") return;

    if (msg.type === "join") {
      if (session.peerId) return;
      if (!PEER_ID_RE.test(msg.peerId || "") || !PROOF_RE.test(msg.proof || "")) {
        this.send(ws, { type: "error", message: "invalid join" });
        return ws.close(1008, "invalid join");
      }
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(msg.proof));
      const hash = [...new Uint8Array(digest)].map((x) => x.toString(16).padStart(2, "0")).join("");
      if (this.proofHash === null) this.proofHash = hash;
      else if (hash !== this.proofHash) {
        this.send(ws, { type: "error", message: "Wrong invite code for this room" });
        return ws.close(1008, "wrong code");
      }
      if (this.peers(ws).length >= MAX_PEERS) {
        this.send(ws, { type: "error", message: "Room is full (12)" });
        return ws.close(1008, "room full");
      }
      // Duplicate peerId: drop the older session.
      for (const [otherWs, s] of this.sessions)
        if (otherWs !== ws && s.peerId === msg.peerId) { try { otherWs.close(1000, "replaced"); } catch {} }
      session.peerId = msg.peerId;
      session.username = String(msg.username || "Friend")
        .replace(/[^\p{L}\p{N} _.-]/gu, "").trim().slice(0, 24) || "Friend";
      this.send(ws, { type: "welcome", peers: this.peers(ws) });
      this.broadcast({ type: "peer-joined", peerId: session.peerId,
        username: session.username, vc: null }, ws);
      return;
    }

    if (!session.peerId) return; // must join first

    if (msg.type === "presence") {
      session.vc = ["Lounge", "Gaming VC"].includes(msg.vc) ? msg.vc : null;
      this.broadcast({ type: "presence", peerId: session.peerId, vc: session.vc }, ws);
    } else if (msg.type === "signal") {
      // Relay only to a peer in this same room; payload is opaque SDP/ICE.
      if (!PEER_ID_RE.test(msg.to || "") || typeof msg.data !== "object" || msg.data === null) return;
      for (const [otherWs, s] of this.sessions)
        if (s.peerId === msg.to) {
          this.send(otherWs, { type: "signal", from: session.peerId, data: msg.data });
          break;
        }
    }
  }
}
