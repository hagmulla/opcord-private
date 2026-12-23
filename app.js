"use strict";
/* OpCord Private — invite-code P2P voice/text.
   Text: AES-GCM (key derived from invite code) over RTCDataChannel.
   Voice: WebRTC DTLS-SRTP peer-to-peer.
   Signaling only relays SDP/ICE/presence; it never sees message content. */
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const state = {
  me: null, username: "", code: "", roomId: "", proof: "", key: null,
  peers: new Map(), // peerId -> {pc, dc, username, vc, audioEl, analyser, polite, makingOffer, ignoreOffer}
  members: new Map(), // peerId -> {username, vc}
  signal: null, textChannel: "general", vc: null,
  localStream: null, muted: true, deafened: false, openMic: false, ptt: false,
  audioCtx: null, myAnalyser: null,
};
const ICE = { iceServers: [
  { urls: "stun:stun.cloudflare.com:3478" },
  { urls: "stun:stun.l.google.com:19302" },
]};

/* ---------- crypto helpers ---------- */
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function sha256hex(text) {
  const h = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(h)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
async function deriveKey(code) {
  const base = await crypto.subtle.importKey("raw", enc.encode(code), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: enc.encode("opcord-private-v1"), iterations: 150000, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function encryptText(plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, state.key, enc.encode(plain));
  return { iv: b64(iv), ct: b64(ct) };
}
async function decryptText(payload) {
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(payload.iv) }, state.key, unb64(payload.ct));
  return dec.decode(pt);
}
function makeCode() {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // no 0/O/1/I/L confusion
  const bytes = crypto.getRandomValues(new Uint8Array(10));
  const chars = [...bytes].map((b) => alphabet[b % alphabet.length]).join("");
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 10)}`;
}
const normalizeCode = (c) => c.toUpperCase().replace(/[^A-Z0-9]/g, "");
const formatCode = (c) => { const n = normalizeCode(c); return `${n.slice(0,4)}-${n.slice(4,8)}-${n.slice(8,10)}`; };
const cleanName = (n) => n.replace(/[^\p{L}\p{N} _.-]/gu, "").trim().slice(0, 24);

/* ---------- UI helpers (XSS-safe: textContent only) ---------- */
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function systemMsg(text) {
  const m = el("div", "system", text);
  $("messages").appendChild(m);
  $("messages").scrollTop = $("messages").scrollHeight;
}
function addMessage(username, text, channel) {
  if (channel !== state.textChannel) return;
  const wrap = el("div", "msg");
  const av = el("div", "avatar", (username[0] || "?").toUpperCase());
  const body = el("div", "body");
  const meta = el("div", "meta");
  meta.appendChild(el("strong", "", username));
  meta.appendChild(el("span", "", new Date().toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })));
  body.appendChild(meta);
  body.appendChild(el("div", "text", text));
  wrap.appendChild(av); wrap.appendChild(body);
  $("messages").appendChild(wrap);
  $("messages").scrollTop = $("messages").scrollHeight;
}
function renderMembers() {
  const list = $("memberList");
  list.replaceChildren();
  const all = [[state.me, { username: state.username, vc: state.vc }], ...state.members.entries()];
  for (const [id, m] of all) {
    const row = el("div", "member");
    const av = el("div", "avatar", (m.username[0] || "?").toUpperCase());
    av.id = `avatar-${id}`;
    row.appendChild(av);
    const info = el("div");
    info.appendChild(el("strong", "", m.username + (id === state.me ? " (you)" : "")));
    info.appendChild(el("div", "sub", m.vc ? `🔊 ${m.vc}` : "Online"));
    row.appendChild(info);
    row.appendChild(el("span", "dot"));
    list.appendChild(row);
  }
  $("memberCount").textContent = `${all.length} member${all.length === 1 ? "" : "s"}`;
  const vm = $("voiceMembers");
  vm.replaceChildren();
  for (const [, m] of all) if (m.vc) vm.appendChild(el("div", "", `🎙️ ${m.username} — ${m.vc}`));
}

/* ---------- signaling transports ---------- */
class WorkerSignal {
  constructor(url) { this.url = url.replace(/\/$/, ""); }
  connect(handlers) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(`${this.url}/?room=${state.roomId}`);
      this.ws = ws;
      const timer = setTimeout(() => reject(new Error("Signaling timeout — check Worker URL")), 10000);
      ws.onopen = () => ws.send(JSON.stringify({
        type: "join", peerId: state.me, username: state.username, proof: state.proof }));
      ws.onmessage = (ev) => {
        let msg; try { msg = JSON.parse(ev.data); } catch { return; }
        if (msg.type === "welcome") { clearTimeout(timer); handlers.onWelcome(msg.peers); resolve(); }
        else if (msg.type === "error") { clearTimeout(timer); reject(new Error(msg.message || "Signaling error")); }
        else handlers.onMessage(msg);
      };
      ws.onerror = () => { clearTimeout(timer); reject(new Error("Could not connect to signaling Worker")); };
      ws.onclose = () => handlers.onClose();
    });
  }
  send(obj) { if (this.ws && this.ws.readyState === 1) this.ws.send(JSON.stringify(obj)); }
  signal(to, data) { this.send({ type: "signal", to, data }); }
  presence() { this.send({ type: "presence", vc: state.vc }); }
  close() { try { this.ws.close(); } catch {} }
}

/* Minimal MQTT 3.1.1 QoS0 client for the public-broker fallback.
   No third-party JS dependency. Public broker sees metadata + SDP (IPs),
   never message content (text stays AES-GCM encrypted P2P). */
class MqttSignal {
  constructor() { this.topic = `opcord/${state.roomId}`; this.seen = new Map(); }
  connect(handlers) {
    this.handlers = handlers;
    return new Promise((resolve, reject) => {
      const ws = new WebSocket("wss://broker.emqx.io:8084/mqtt", "mqtt");
      ws.binaryType = "arraybuffer";
      this.ws = ws;
      const timer = setTimeout(() => reject(new Error("Public broker timeout")), 10000);
      ws.onopen = () => {
        ws.send(mqttPacket(0x10, mqttConnectPayload(state.me)));
      };
      ws.onmessage = (ev) => {
        const bytes = new Uint8Array(ev.data);
        const type = bytes[0] >> 4;
        if (type === 2) { // CONNACK
          ws.send(mqttPacket(0x82, mqttSubscribePayload(this.topic)));
          this.announce();
          this.heartbeat = setInterval(() => { this.announce(); this.expire(); }, 3000);
          clearTimeout(timer); handlers.onWelcome([]); resolve();
        } else if (type === 3) { // PUBLISH
          const { payload } = mqttParsePublish(bytes);
          let msg; try { msg = JSON.parse(dec.decode(payload)); } catch { return; }
          if (!msg.from || msg.from === state.me) return;
          if (msg.kind === "presence") {
            const isNew = !this.seen.has(msg.from);
            this.seen.set(msg.from, Date.now());
            if (msg.proof !== state.proof) return; // wrong code: ignore entirely
            if (isNew) handlers.onMessage({ type: "peer-joined", peerId: msg.from, username: msg.username, vc: msg.vc });
            else handlers.onMessage({ type: "presence", peerId: msg.from, vc: msg.vc });
          } else if (msg.kind === "signal" && msg.to === state.me) {
            handlers.onMessage({ type: "signal", from: msg.from, data: msg.data });
          } else if (msg.kind === "leave") {
            this.seen.delete(msg.from);
            handlers.onMessage({ type: "peer-left", peerId: msg.from });
          }
        }
      };
      ws.onerror = () => { clearTimeout(timer); reject(new Error("Public broker connection failed")); };
      ws.onclose = () => handlers.onClose();
    });
  }
  publish(obj) {
    if (this.ws && this.ws.readyState === 1)
      this.ws.send(mqttPacket(0x30, mqttPublishPayload(this.topic, JSON.stringify(obj))));
  }
  announce() { this.publish({ kind: "presence", from: state.me, username: state.username, vc: state.vc, proof: state.proof }); }
  expire() {
    const now = Date.now();
    for (const [id, t] of this.seen) if (now - t > 10000) {
      this.seen.delete(id);
      this.handlers.onMessage({ type: "peer-left", peerId: id });
    }
  }
  signal(to, data) { this.publish({ kind: "signal", from: state.me, to, data }); }
  presence() { this.announce(); }
  close() {
    clearInterval(this.heartbeat);
    this.publish({ kind: "leave", from: state.me });
    try { this.ws.close(); } catch {}
  }
}
function mqttLen(n) { const out = []; do { let b = n % 128; n = Math.floor(n / 128); if (n) b |= 0x80; out.push(b); } while (n); return out; }
function mqttPacket(header, payload) { return new Uint8Array([header, ...mqttLen(payload.length), ...payload]); }
function mqttStr(s) { const b = enc.encode(s); return [b.length >> 8, b.length & 255, ...b]; }
function mqttConnectPayload(clientId) {
  return [...mqttStr("MQTT"), 4, 0x02, 0, 30, ...mqttStr(clientId)];
}
function mqttSubscribePayload(topic) { return [0, 1, ...mqttStr(topic), 0]; }
function mqttPublishPayload(topic, text) { return [...mqttStr(topic), ...enc.encode(text)]; }
function mqttParsePublish(bytes) {
  let i = 1, mult = 1, len = 0;
  while (true) { const b = bytes[i++]; len += (b & 127) * mult; mult *= 128; if (!(b & 128)) break; }
  const topicLen = (bytes[i] << 8) | bytes[i + 1];
  const payloadStart = i + 2 + topicLen;
  return { payload: bytes.slice(payloadStart, i + len) };
}

/* ---------- peer connections (perfect negotiation) ---------- */
function ensurePeer(peerId, username, vc) {
  if (state.peers.has(peerId)) return state.peers.get(peerId);
  const pc = new RTCPeerConnection(ICE);
  const peer = { pc, dc: null, username: username || "Friend", vc: vc || null,
    polite: state.me > peerId, makingOffer: false, ignoreOffer: false, audioEl: null, analyser: null };
  state.peers.set(peerId, peer);
  state.members.set(peerId, { username: peer.username, vc: peer.vc });

  pc.onicecandidate = ({ candidate }) => {
    if (candidate) state.signal.signal(peerId, { candidate });
  };
  pc.onnegotiationneeded = async () => {
    try {
      peer.makingOffer = true;
      await pc.setLocalDescription();
      state.signal.signal(peerId, { description: pc.localDescription });
    } catch (e) { console.warn("negotiation", e); }
    finally { peer.makingOffer = false; }
  };
  pc.ondatachannel = (ev) => setupDataChannel(peerId, ev.channel);
  pc.ontrack = (ev) => {
    if (!peer.audioEl) {
      peer.audioEl = document.createElement("audio");
      peer.audioEl.autoplay = true;
      $("audioSink").appendChild(peer.audioEl);
    }
    peer.audioEl.srcObject = ev.streams[0];
    updateAudioRouting();
    watchSpeaking(peerId, ev.streams[0]);
  };
  pc.onconnectionstatechange = () => {
    if (["failed", "closed"].includes(pc.connectionState)) removePeer(peerId, false);
  };
  if (state.localStream) for (const t of state.localStream.getAudioTracks()) pc.addTrack(t, state.localStream);
  // Lower peerId creates the data channel to avoid duplicates.
  if (state.me < peerId) setupDataChannel(peerId, pc.createDataChannel("chat"));
  renderMembers();
  return peer;
}
function setupDataChannel(peerId, dc) {
  const peer = state.peers.get(peerId);
  if (!peer) return;
  peer.dc = dc;
  dc.onmessage = async (ev) => {
    let msg; try { msg = JSON.parse(ev.data); } catch { return; }
    if (msg.kind === "chat" && typeof msg.text === "object") {
      try {
        const plain = await decryptText(msg.text);
        const data = JSON.parse(plain);
        if (typeof data.text === "string")
          addMessage(peer.username, data.text.slice(0, 1000), data.channel === "random" ? "random" : "general");
      } catch { /* wrong key / tampered: drop silently */ }
    }
  };
}
async function handleSignal(from, data) {
  const peer = ensurePeer(from, state.members.get(from)?.username, state.members.get(from)?.vc);
  const pc = peer.pc;
  try {
    if (data.description) {
      const offerCollision = data.description.type === "offer" &&
        (peer.makingOffer || pc.signalingState !== "stable");
      peer.ignoreOffer = !peer.polite && offerCollision;
      if (peer.ignoreOffer) return;
      await pc.setRemoteDescription(data.description);
      if (data.description.type === "offer") {
        await pc.setLocalDescription();
        state.signal.signal(from, { description: pc.localDescription });
      }
    } else if (data.candidate) {
      try { await pc.addIceCandidate(data.candidate); }
      catch (e) { if (!peer.ignoreOffer) console.warn("ice", e); }
    }
  } catch (e) { console.warn("signal", e); }
}
function removePeer(peerId, announce = true) {
  const peer = state.peers.get(peerId);
  if (peer) {
    try { peer.pc.close(); } catch {}
    if (peer.audioEl) peer.audioEl.remove();
    state.peers.delete(peerId);
  }
  const m = state.members.get(peerId);
  state.members.delete(peerId);
  if (announce && m) systemMsg(`${m.username} left`);
  renderMembers();
}

/* ---------- voice ---------- */
async function joinVc(channel) {
  if (!state.localStream) {
    state.localStream = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true } });
    for (const peer of state.peers.values())
      for (const t of state.localStream.getAudioTracks()) peer.pc.addTrack(t, state.localStream);
    watchSpeaking(state.me, state.localStream);
  }
  state.vc = channel;
  applyMicState();
  $("vcBar").classList.remove("hidden");
  $("vcLabel").textContent = `🔊 ${channel}`;
  $("myStatus").textContent = `In ${channel}`;
  document.querySelectorAll("[data-vc]").forEach((b) =>
    b.classList.toggle("in-vc", b.dataset.vc === channel));
  state.signal.presence();
  updateAudioRouting();
  renderMembers();
}
function leaveVc() {
  state.vc = null;
  applyMicState();
  $("vcBar").classList.add("hidden");
  $("myStatus").textContent = "Not in VC";
  document.querySelectorAll("[data-vc]").forEach((b) => b.classList.remove("in-vc"));
  state.signal.presence();
  updateAudioRouting();
  renderMembers();
}
function applyMicState() {
  const live = !!state.vc && !state.muted && !state.deafened && (state.openMic || state.ptt);
  if (state.localStream) for (const t of state.localStream.getAudioTracks()) t.enabled = live;
  $("muteBtn").textContent = state.muted ? "🔇" : "🎤";
  $("muteBtn").classList.toggle("off", state.muted);
  $("deafenBtn").classList.toggle("off", state.deafened);
  $("pttBtn").classList.toggle("talking", live && state.ptt);
}
function updateAudioRouting() {
  for (const peer of state.peers.values()) {
    if (peer.audioEl) peer.audioEl.muted = state.deafened || !state.vc || peer.vc !== state.vc;
  }
}
function watchSpeaking(peerId, stream) {
  try {
    state.audioCtx = state.audioCtx || new (window.AudioContext || window.webkitAudioContext)();
    const src = state.audioCtx.createMediaStreamSource(stream);
    const analyser = state.audioCtx.createAnalyser();
    analyser.fftSize = 512;
    src.connect(analyser);
    const data = new Uint8Array(analyser.frequencyBinCount);
    const tick = () => {
      if (peerId !== state.me && !state.peers.has(peerId)) return;
      analyser.getByteFrequencyData(data);
      const level = data.reduce((a, b) => a + b, 0) / data.length;
      const av = $(`avatar-${peerId}`);
      if (av) av.classList.toggle("speaking", level > 18);
      if (peerId === state.me) $("myAvatar").classList.toggle("speaking", level > 18 && !state.muted);
      requestAnimationFrame(tick);
    };
    tick();
  } catch {}
}

/* ---------- join flow ---------- */
async function start(create) {
  const username = cleanName($("username").value);
  if (!username) { $("joinError").textContent = "Enter a username first."; return; }
  let code = create ? makeCode() : formatCode($("roomCode").value);
  if (normalizeCode(code).length !== 10) { $("joinError").textContent = "Invite code must look like XXXX-XXXX-XX"; return; }
  const mode = $("signalMode").value;
  const url = $("signalUrl").value.trim();
  if (mode === "worker" && !/^wss:\/\/[^\s]+$/.test(url)) {
    $("joinError").textContent = "Enter your Worker wss:// URL, or choose the public fallback in settings.";
    return;
  }
  $("joinError").textContent = "Connecting…";
  try {
    state.username = username;
    state.code = code;
    state.me = "p" + [...crypto.getRandomValues(new Uint8Array(8))]
      .map((b) => b.toString(16).padStart(2, "0")).join("");
    const normalized = normalizeCode(code);
    state.roomId = (await sha256hex("opcord-room:" + normalized)).slice(0, 32);
    state.proof = await sha256hex("opcord-auth:" + normalized);
    state.key = await deriveKey(normalized);
    state.signal = mode === "worker" ? new WorkerSignal(url) : new MqttSignal();
    localStorage.setItem("opcord-username", username);
    localStorage.setItem("opcord-signal-mode", mode);
    if (url) localStorage.setItem("opcord-signal-url", url);

    await state.signal.connect({
      onWelcome(peers) {
        for (const p of peers || []) {
          ensurePeer(p.peerId, cleanName(p.username || "Friend"), p.vc);
          systemMsg(`${cleanName(p.username || "Friend")} is here`);
        }
      },
      onMessage(msg) {
        if (msg.type === "peer-joined") {
          ensurePeer(msg.peerId, cleanName(msg.username || "Friend"), msg.vc);
          systemMsg(`${cleanName(msg.username || "Friend")} joined`);
        } else if (msg.type === "peer-left") removePeer(msg.peerId);
        else if (msg.type === "presence") {
          const peer = state.peers.get(msg.peerId);
          if (peer) peer.vc = msg.vc;
          const m = state.members.get(msg.peerId);
          if (m) m.vc = msg.vc;
          updateAudioRouting(); renderMembers();
        } else if (msg.type === "signal") handleSignal(msg.from, msg.data);
      },
      onClose() { if (state.me) systemMsg("Signaling disconnected — existing calls may continue."); },
    });

    $("joinScreen").classList.add("hidden");
    $("app").classList.remove("hidden");
    $("inviteCode").textContent = code;
    $("myName").textContent = username;
    $("myAvatar").textContent = username[0].toUpperCase();
    renderMembers();
    systemMsg(create ? "Private room created. Share the invite code privately with friends."
                     : "Joined private room.");
    if (mode === "public")
      systemMsg("⚠️ Public broker fallback: broker sees connection metadata, not message content.");
  } catch (e) {
    $("joinError").textContent = e.message || "Could not join.";
  }
}

/* ---------- wiring ---------- */
$("createBtn").onclick = () => start(true);
$("joinBtn").onclick = () => start(false);
$("username").value = localStorage.getItem("opcord-username") || "";
$("signalMode").value = localStorage.getItem("opcord-signal-mode") || "worker";
$("signalUrl").value = localStorage.getItem("opcord-signal-url") ||
  (window.OPCORD_CONFIG && window.OPCORD_CONFIG.signalingUrl) || "";
$("signalMode").onchange = () => {
  $("signalHint").textContent = $("signalMode").value === "public"
    ? "⚠️ Public broker sees room metadata + connection IPs. Messages/voice stay encrypted P2P. Use private Worker for best privacy."
    : "Worker only relays connection setup. It never receives your messages or voice.";
};
$("copyBtn").onclick = async () => {
  try { await navigator.clipboard.writeText(state.code); $("copyBtn").textContent = "Copied!"; }
  catch { $("copyBtn").textContent = state.code; }
  setTimeout(() => $("copyBtn").textContent = "Copy", 1500);
};
document.querySelectorAll("[data-text]").forEach((b) => b.onclick = () => {
  state.textChannel = b.dataset.text;
  document.querySelectorAll("[data-text]").forEach((x) => x.classList.toggle("active", x === b));
  $("channelTitle").textContent = `# ${state.textChannel}`;
  $("messageInput").placeholder = `Message #${state.textChannel} (encrypted)`;
  $("sidebar").classList.remove("open");
});
document.querySelectorAll("[data-vc]").forEach((b) => b.onclick = async () => {
  try { await joinVc(b.dataset.vc); $("sidebar").classList.remove("open"); }
  catch { systemMsg("Microphone permission denied — allow mic to talk in VC."); }
});
$("disconnectVc").onclick = leaveVc;
$("muteBtn").onclick = () => { state.muted = !state.muted; applyMicState(); };
$("deafenBtn").onclick = () => {
  state.deafened = !state.deafened;
  if (state.deafened) state.muted = true;
  applyMicState(); updateAudioRouting();
};
$("openMic").onchange = (e) => { state.openMic = e.target.checked; if (state.openMic) state.muted = false; applyMicState(); };
const pttDown = (e) => { e.preventDefault(); state.ptt = true; state.muted = false; applyMicState(); };
const pttUp = () => { state.ptt = false; applyMicState(); };
$("pttBtn").addEventListener("pointerdown", pttDown);
$("pttBtn").addEventListener("pointerup", pttUp);
$("pttBtn").addEventListener("pointerleave", pttUp);
window.addEventListener("keydown", (e) => {
  if (e.code === "Space" && state.vc && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) pttDown(e);
});
window.addEventListener("keyup", (e) => { if (e.code === "Space") pttUp(); });
$("composer").onsubmit = async (e) => {
  e.preventDefault();
  const text = $("messageInput").value.trim().slice(0, 1000);
  if (!text) return;
  $("messageInput").value = "";
  addMessage(state.username, text, state.textChannel);
  const encrypted = await encryptText(JSON.stringify({ text, channel: state.textChannel }));
  const payload = JSON.stringify({ kind: "chat", text: encrypted });
  let sent = 0;
  for (const peer of state.peers.values())
    if (peer.dc && peer.dc.readyState === "open") { peer.dc.send(payload); sent++; }
  if (!sent && state.peers.size) systemMsg("Still connecting to friends — message shown only to you.");
};
$("openSidebar").onclick = () => $("sidebar").classList.add("open");
$("closeSidebar").onclick = () => $("sidebar").classList.remove("open");
$("membersBtn").onclick = () => $("members").classList.toggle("open");
$("leaveBtn").onclick = () => {
  if (state.signal) state.signal.close();
  if (state.localStream) for (const t of state.localStream.getTracks()) t.stop();
  location.reload();
};
window.addEventListener("beforeunload", () => { if (state.signal) state.signal.close(); });
