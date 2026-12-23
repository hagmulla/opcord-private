# OpCord Private

Private, invite-code voice chat for friends — Discord-style layout, original
name/assets. Hosted on **GitHub Pages** (static frontend) + a free
**Cloudflare Worker** for signaling. No account, no email, no database.

## Privacy design

| Layer | How it works |
|---|---|
| Invite code | `XXXX-XXXX-XX` (~49 bits). The code itself never leaves your device. |
| Room lookup | Client sends `SHA-256("opcord-room:"+code)` — server can't reverse it to the code. |
| Room auth | Client sends `SHA-256("opcord-auth:"+code)` proof; Worker stores only its hash, in memory, first-joiner (TOFU). Wrong code = rejected by the Worker. |
| Text | AES-256-GCM, key = PBKDF2(code, 150k iterations). Sent peer-to-peer over WebRTC DataChannel. **No server ever sees or stores messages.** |
| Voice | WebRTC peer-to-peer, DTLS-SRTP encrypted in transit. |
| Signaling Worker | Relays only SDP/ICE/presence between room members. Stores nothing on disk; room state vanishes when the last person leaves. |
| Accounts | Username only, kept in your browser's localStorage. Invite code/key are never stored. |

### Honest limits

- **Metadata:** the signaling Worker (and STUN servers) see IP addresses,
  usernames, room hash, and when you join/leave. They cannot read text/voice.
- **Public broker fallback** (optional): a public MQTT broker additionally
  sees that metadata. Use your own Worker for best privacy.
- **Anyone with the invite code** can join and read that room. Share privately;
  make a new room if a code leaks. There is no per-user ban — the code *is* the key.
- **NAT:** voice/text are direct P2P via STUN. On strict/symmetric NAT
  (some mobile networks) connections may fail without a TURN relay, which is
  not included (free TURN would see encrypted traffic metadata). Same-Wi-Fi
  and most home broadband work.
- **No history:** messages exist only in open tabs. Closing the tab deletes them.
- **Mesh size:** P2P mesh suits small friend groups (Worker caps rooms at 12;
  voice quality is best under ~6).

## Deploy

### 1. Signaling Worker (Cloudflare, free, no card)

```bash
cd worker
npx wrangler login
npx wrangler deploy
```

Copy the deployed URL, e.g. `https://opcord-signaling.<you>.workers.dev`.
Then set `ALLOWED_ORIGINS` in `worker/wrangler.toml` to your Pages origin
(e.g. `https://hagmulla.github.io`) and deploy again.

### 2. Frontend (GitHub Pages)

1. Create a GitHub repo (e.g. `opcord-private`) and push this folder.
2. Repo **Settings → Pages → Deploy from branch → `main` / root**.
3. Put the Worker URL into `config.js` as `wss://opcord-signaling.<you>.workers.dev`
   so friends don't type it, commit, and share the Pages link + invite codes.

Friends: open the Pages link → username → paste invite code → join a voice
channel → allow microphone. Hold **Hold to talk** / Space, or enable Open mic.

## Backup & recovery

- **Code:** the GitHub repo is the backup. Keep a second clone (Codespace/local)
  and tag releases (`git tag v1`). Never force-push `main`.
- **Worker:** redeploy any time with `npx wrangler deploy`; it holds no data,
  so there is nothing to restore. Roll back via Cloudflare dashboard →
  Workers → Deployments → Rollback, or `git revert` + redeploy.
- **Pages:** rollback by reverting the commit; Pages republishes automatically.
- **Rooms/messages:** nothing to back up by design — no server storage.
  A lost invite code means creating a new room.
- **Accounts:** protect GitHub + Cloudflare with 2FA; account compromise is
  the main defacement path for any static site.

## Develop / test

```bash
node tests/crypto.test.mjs   # AES-GCM + key derivation tests
node --check app.js && node --check worker/src/index.js
python3 -m http.server 8000  # local preview (mic needs localhost/https)
```

See `SECURITY.md` for the audit report.
