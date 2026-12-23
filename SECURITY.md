# OpCord Private — Security Report

Built under Op's Website Security Baseline (2026-12-23): inspect first,
server-enforced auth, no secrets in frontend, XSS/CSRF/DoS mitigations,
HTTPS + CSP, backups/recovery, verified claims only.

## Architecture inspected

- Frontend: static `index.html` + `styles.css` + `config.js` + `app.js`
  (GitHub Pages). **No third-party JS/CSS/fonts/CDN at all** — the public
  broker fallback uses a hand-written minimal MQTT client, so there is no
  supply-chain/SRI surface.
- Backend: Cloudflare Worker + Durable Object (`worker/`), signaling only.
- Database: **none**. Cookies: **none**. Uploads: **none**. Admin routes: **none**.
- Secrets in repo: **none** (verified by grep). `.gitignore` blocks
  `.env*`, `.dev.vars`, `.wrangler/`.

## Findings

### Critical
- None found.

### High
- None found.

### Medium
1. **GitHub Pages cannot set custom HTTP headers** — no HSTS /
   X-Frame-Options / nosniff header control. Mitigated with meta CSP
   (`default-src 'none'; script-src 'self'; connect-src wss:; …`),
   `referrer: no-referrer`, and Pages' built-in HTTPS. Clickjacking via
   framing cannot be fully blocked on Pages; the app has no sensitive
   click actions and no auth cookies, so impact is low. Full header
   control would require moving the frontend to Cloudflare Pages.
2. **Invite code is a bearer credential** (~49 bits, PBKDF2 150k).
   Anyone with the code can join/read. No per-user identity, ban, or
   revocation except creating a new room. Accepted design for friends VC;
   rate limits + Worker proof check slow online guessing, and the room
   hash gives an attacker no offline oracle for the code itself beyond
   brute-forcing the code space against a captured proof hash — the
   Worker only ever holds `SHA-256(proof)` in memory.
3. **Metadata exposure**: signaling Worker / STUN / optional public MQTT
   broker see IPs, usernames, room hash, join/leave times. Content is
   E2E encrypted. Public fallback is labelled in-app as less private.

### Low
- Usernames are self-chosen (impersonation inside a room is possible —
  friends-only trust model).
- No TURN relay: strict-NAT peers may fail to connect (availability, not security).
- P2P mesh: a malicious room member can spam DataChannel messages to peers;
  client caps message length (1000 chars) and renders via `textContent` only.
- `ALLOWED_ORIGINS` ships empty (allow-any) for first deploy; README
  instructs locking it to the Pages origin immediately after.

## Controls implemented

- **Auth enforced server-side**: Worker validates room-id format, peer-id
  format, and invite-code proof (TOFU hash compare) before relaying
  anything; signal relay only to peers in the same room; duplicate
  peerId replaces the old session; max 12 peers/room.
- **Rate/size limits**: 64 KB max signaling message, 600 msgs/min/socket,
  socket closed on violation. Chat never transits the Worker.
- **Origin check**: `ALLOWED_ORIGINS` allowlist in the Worker.
- **XSS**: zero `innerHTML`/`eval`/`document.write`; all user text via
  `textContent`; usernames sanitized client- and server-side; strict CSP
  with `script-src 'self'` (no inline scripts).
- **Crypto**: AES-256-GCM text (random 96-bit IV per message), PBKDF2
  150k-iteration key derivation, domain-separated room/auth hashes,
  WebRTC DTLS-SRTP voice. Invite code/key never stored or transmitted.
- **No storage**: Worker keeps room state in memory only and forgets the
  proof hash when the room empties. No logs of content exist to leak.
- **CSRF/session**: no cookies, no sessions, no state-changing HTTP routes
  (`/health` + websocket upgrade only).
- **DoS**: bounded message size/rate/room size; Cloudflare edge absorbs
  volumetric traffic on the free plan.

## Tests performed (results)

- `node tests/crypto.test.mjs` — **passed**: AES-GCM roundtrip with
  invite-code key; wrong code cannot decrypt; tampered ciphertext
  rejected (GCM tag); roomId/proof domain separation.
- `node --check app.js`, `config.js`, `worker/src/index.js` — **passed**.
- Grep audit for `innerHTML|eval|document.write`, stored code/key, and
  hard-coded secret patterns — **no hits**.
- **Not yet verified** (needs deployment + two real devices): live
  two-browser voice/text, Worker proof rejection end-to-end, Pages CSP
  in production, strict-NAT behavior. Do not claim these until tested
  after deploy.

## Remaining risks / recommended next steps

1. Deploy Worker, set `ALLOWED_ORIGINS` to the Pages origin, redeploy.
2. Enable 2FA on GitHub + Cloudflare (account compromise = defacement).
3. Optional: move frontend to Cloudflare Pages for full security headers.
4. Optional: add TURN (e.g. Cloudflare Realtime free tier) if friends on
   strict NAT can't connect — re-audit metadata impact first.
5. Rotate rooms (new invite code) if a code is shared beyond the group.
