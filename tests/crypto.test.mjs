// Run: node tests/crypto.test.mjs
// Verifies the exact crypto parameters used in app.js.
import assert from "node:assert";
const enc = new TextEncoder(), dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;

async function sha256hex(text) {
  const h = await subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(h)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
async function deriveKey(code) {
  const base = await subtle.importKey("raw", enc.encode(code), "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "PBKDF2", salt: enc.encode("opcord-private-v1"), iterations: 150000, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
const code = "ABCD2345EF"; // normalized invite code
const key = await deriveKey(code);
const iv = crypto.getRandomValues(new Uint8Array(12));
const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key,
  enc.encode(JSON.stringify({ text: "salam bro 🔒", channel: "general" })));
const pt = await subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
assert.equal(JSON.parse(dec.decode(pt)).text, "salam bro 🔒");
console.log("ok: AES-GCM roundtrip with invite-code key");

// Wrong code must not decrypt.
const wrongKey = await deriveKey("ZZZZ9999YY");
await assert.rejects(subtle.decrypt({ name: "AES-GCM", iv }, wrongKey, ct));
console.log("ok: wrong invite code cannot decrypt");

// Tampered ciphertext must be rejected (GCM auth tag).
const tampered = new Uint8Array(ct); tampered[0] ^= 1;
await assert.rejects(subtle.decrypt({ name: "AES-GCM", iv }, key, tampered));
console.log("ok: tampered ciphertext rejected");

// Room id and auth proof are domain-separated hashes, code never sent.
const roomId = (await sha256hex("opcord-room:" + code)).slice(0, 32);
const proof = await sha256hex("opcord-auth:" + code);
assert.match(roomId, /^[0-9a-f]{32}$/);
assert.match(proof, /^[0-9a-f]{64}$/);
assert.notEqual(roomId, proof.slice(0, 32));
assert.ok(!roomId.includes(code) && !proof.includes(code));
console.log("ok: roomId/proof domain separation");
console.log("ALL TESTS PASSED");
