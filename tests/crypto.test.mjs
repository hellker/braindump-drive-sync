import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const cryptoMod = require("../src/crypto.js");

const {
  MAGIC,
  AAD_CHECK,
  AAD_MANIFEST,
  AAD_BLOB,
  bytesToBase64,
  base64ToBytes,
  deriveKey,
  encryptBytes,
  decryptBytes,
  encryptText,
  decryptText,
  sha256Hex,
  createVaultMeta,
  unlockVaultMeta,
  randomUuid
} = cryptoMod;

function makePatternBytes(length) {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = (i * 31 + (i >>> 8) * 17 + 5) & 0xff;
  }
  return out;
}

test("bytesToBase64 and base64ToBytes round-trip including 5.2 MB buffer", () => {
  const cases = [
    new Uint8Array(0),
    new Uint8Array([0]),
    new Uint8Array([0, 255]),
    new Uint8Array([1, 2, 3]),
    new TextEncoder().encode("braindump-drive-sync-base64-check"),
    makePatternBytes(Math.floor(5.2 * 1024 * 1024))
  ];
  for (const input of cases) {
    const encoded = bytesToBase64(input);
    const decoded = base64ToBytes(encoded);
    assert.equal(decoded.byteLength, input.byteLength);
    assert.deepEqual(decoded, input);
  }
});

test("encryptText and decryptText round-trip with BDS1 header and random IV", async () => {
  const { key } = await createVaultMeta("correct-horse-battery-staple", 1000);
  const sample = "Unicode note: café, 日本語, 🚀 — end-to-end encrypted.";
  const enc1 = await encryptText(sample, key, AAD_BLOB);
  const enc2 = await encryptText(sample, key, AAD_BLOB);

  assert.equal(new TextDecoder().decode(enc1.slice(0, 4)), MAGIC);
  assert.notDeepEqual(enc1.slice(4, 16), enc2.slice(4, 16));

  const dec1 = await decryptText(enc1, key, AAD_BLOB);
  const dec2 = await decryptText(enc2, key, AAD_BLOB);
  assert.equal(dec1, sample);
  assert.equal(dec2, sample);
});

test("encryptBytes and decryptBytes handle 5.2 MB binary payload", async () => {
  const salt = new Uint8Array(32).fill(7);
  const key = await deriveKey("binary-test-passphrase", salt, 1000);
  const payload = makePatternBytes(Math.floor(5.2 * 1024 * 1024));
  const envelope = await encryptBytes(payload, key, AAD_BLOB);
  assert.equal(envelope.byteLength, 4 + 12 + payload.byteLength + 16);
  const recovered = await decryptBytes(envelope, key, AAD_BLOB);
  assert.deepEqual(recovered, payload);
});

test("unlockVaultMeta rejects wrong passphrase and corrupted metadata", async () => {
  const { meta, key } = await createVaultMeta("right-passphrase", 1000);
  const unlocked = await unlockVaultMeta("right-passphrase", meta);
  const check = await encryptText("ok", unlocked, AAD_MANIFEST);
  assert.equal(await decryptText(check, key, AAD_MANIFEST), "ok");

  await assert.rejects(
    () => unlockVaultMeta("wrong-passphrase", meta),
    /Invalid passphrase or corrupted vault metadata/
  );
  await assert.rejects(
    () => unlockVaultMeta("right-passphrase", { ...meta, format: "unknown" }),
    /Invalid passphrase or corrupted vault metadata/
  );
  await assert.rejects(
    () => unlockVaultMeta("right-passphrase", { ...meta, kdf: "scrypt" }),
    /Invalid passphrase or corrupted vault metadata/
  );
  await assert.rejects(
    () => unlockVaultMeta("right-passphrase", { ...meta, checkBase64: "AAAA" }),
    /Invalid passphrase or corrupted vault metadata/
  );
});

test("decryptBytes rejects tampered ciphertext, wrong AAD, and bad header", async () => {
  const { key } = await createVaultMeta("tamper-check", 1000);
  const enc = await encryptText("sensitive payload", key, AAD_MANIFEST);

  // Wrong AAD
  await assert.rejects(() => decryptBytes(enc, key, AAD_CHECK), /Decryption failed/);
  await assert.rejects(() => decryptBytes(enc, key, AAD_BLOB), /Decryption failed/);

  // Tampered ciphertext byte
  const tampered = enc.slice();
  tampered[tampered.length - 1] ^= 0xff;
  await assert.rejects(() => decryptBytes(tampered, key, AAD_MANIFEST), /Decryption failed/);

  // Bad magic header
  const badMagic = enc.slice();
  badMagic[0] = 0x58;
  await assert.rejects(() => decryptBytes(badMagic, key, AAD_MANIFEST), /BDS1 header/);

  // Truncated envelope
  await assert.rejects(() => decryptBytes(enc.slice(0, 10), key, AAD_MANIFEST), /too short/);
});

test("sha256Hex matches known SHA-256 test vectors", async () => {
  const enc = new TextEncoder();
  assert.equal(
    await sha256Hex(enc.encode("")),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  );
  assert.equal(
    await sha256Hex(enc.encode("abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
});

test("randomUuid generates distinct UUID v4 strings", () => {
  const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  const a = randomUuid();
  const b = randomUuid();
  assert.match(a, uuidRegex);
  assert.match(b, uuidRegex);
  assert.notEqual(a, b);
});
