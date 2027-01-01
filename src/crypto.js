"use strict";

const MAGIC = "BDS1";
const MAGIC_BYTES = new Uint8Array([0x42, 0x44, 0x53, 0x31]);
const PBKDF2_ITERATIONS = 310000;
const SALT_LEN = 32;
const IV_LEN = 12;
const GCM_TAG_LEN = 16;
const BASE64_CHUNK_SIZE = 32768;

const AAD_CHECK = "BDS1:CHECK";
const AAD_MANIFEST = "BDS1:MANIFEST";
const AAD_BLOB = "BDS1:BLOB";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function getCrypto() {
  if (!globalThis.crypto || !globalThis.crypto.subtle || typeof globalThis.crypto.getRandomValues !== "function") {
    throw new Error("Web Crypto API is unavailable in this environment");
  }
  return globalThis.crypto;
}

function asUint8(input) {
  if (input instanceof Uint8Array) {
    return input.byteOffset === 0 && input.byteLength === input.buffer.byteLength
      ? input
      : input.slice();
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength));
  }
  throw new TypeError("Expected Uint8Array, ArrayBuffer, or ArrayBufferView");
}

function bytesToBase64(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : asUint8(bytes);
  const parts = [];
  for (let i = 0; i < view.length; i += BASE64_CHUNK_SIZE) {
    const end = Math.min(i + BASE64_CHUNK_SIZE, view.length);
    let chunk = "";
    for (let j = i; j < end; j++) {
      chunk += String.fromCharCode(view[j]);
    }
    parts.push(chunk);
  }
  return globalThis.btoa(parts.join(""));
}

function base64ToBytes(str) {
  if (typeof str !== "string") {
    throw new TypeError("Expected Base64 string");
  }
  const clean = str.replace(/\s+/g, "");
  const binary = globalThis.atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function deriveKey(passphrase, saltBytes, iterations = PBKDF2_ITERATIONS) {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new Error("Passphrase must be a non-empty string");
  }
  const salt = asUint8(saltBytes);
  if (salt.byteLength === 0) {
    throw new Error("Salt must not be empty");
  }
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > 5000000) {
    throw new Error("Invalid PBKDF2 iteration count");
  }
  const { subtle } = getCrypto();
  const baseKey = await subtle.importKey(
    "raw",
    textEncoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    baseKey,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptBytes(plainBytes, cryptoKey, aadString) {
  const cryptoApi = getCrypto();
  const plain = asUint8(plainBytes);
  const iv = cryptoApi.getRandomValues(new Uint8Array(IV_LEN));
  const params = { name: "AES-GCM", iv };
  if (aadString !== undefined && aadString !== null) {
    params.additionalData = textEncoder.encode(String(aadString));
  }
  const cipherBuf = await cryptoApi.subtle.encrypt(params, cryptoKey, plain);
  const cipher = new Uint8Array(cipherBuf);
  const envelope = new Uint8Array(MAGIC_BYTES.length + IV_LEN + cipher.byteLength);
  envelope.set(MAGIC_BYTES, 0);
  envelope.set(iv, MAGIC_BYTES.length);
  envelope.set(cipher, MAGIC_BYTES.length + IV_LEN);
  return envelope;
}

async function decryptBytes(envelopeBytes, cryptoKey, aadString) {
  const { subtle } = getCrypto();
  const envelope = asUint8(envelopeBytes);
  if (envelope.byteLength < MAGIC_BYTES.length + IV_LEN + GCM_TAG_LEN) {
    throw new Error("Invalid encrypted envelope: data is too short");
  }
  for (let i = 0; i < MAGIC_BYTES.length; i++) {
    if (envelope[i] !== MAGIC_BYTES[i]) {
      throw new Error("Invalid encrypted envelope: missing BDS1 header");
    }
  }
  const iv = envelope.slice(MAGIC_BYTES.length, MAGIC_BYTES.length + IV_LEN);
  const ciphertext = envelope.slice(MAGIC_BYTES.length + IV_LEN);
  const params = { name: "AES-GCM", iv };
  if (aadString !== undefined && aadString !== null) {
    params.additionalData = textEncoder.encode(String(aadString));
  }
  try {
    const plainBuf = await subtle.decrypt(params, cryptoKey, ciphertext);
    return new Uint8Array(plainBuf);
  } catch (_err) {
    throw new Error("Decryption failed: wrong key, tampered ciphertext, or AAD mismatch");
  }
}

async function encryptText(text, cryptoKey, aadString) {
  return encryptBytes(textEncoder.encode(String(text)), cryptoKey, aadString);
}

async function decryptText(envelopeBytes, cryptoKey, aadString) {
  const plain = await decryptBytes(envelopeBytes, cryptoKey, aadString);
  return textDecoder.decode(plain);
}

async function sha256Hex(uint8) {
  const { subtle } = getCrypto();
  const digest = await subtle.digest("SHA-256", asUint8(uint8));
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

async function createVaultMeta(passphrase, iterations = PBKDF2_ITERATIONS) {
  const cryptoApi = getCrypto();
  const salt = cryptoApi.getRandomValues(new Uint8Array(SALT_LEN));
  const key = await deriveKey(passphrase, salt, iterations);
  const sentinel = JSON.stringify({ v: 1, ok: "braindump-drive-sync" });
  const checkEnvelope = await encryptText(sentinel, key, AAD_CHECK);
  return {
    meta: {
      format: "bds1",
      kdf: "pbkdf2-sha256",
      iterations,
      saltBase64: bytesToBase64(salt),
      checkBase64: bytesToBase64(checkEnvelope)
    },
    key
  };
}

async function verifyVaultMetaKey(cryptoKey, meta) {
  if (!meta || typeof meta !== "object") {
    throw new Error("Invalid passphrase or corrupted vault metadata");
  }
  if (meta.format !== "bds1" || meta.kdf !== "pbkdf2-sha256") {
    throw new Error("Invalid passphrase or corrupted vault metadata");
  }
  if (typeof meta.checkBase64 !== "string" || meta.checkBase64.length === 0) {
    throw new Error("Invalid passphrase or corrupted vault metadata");
  }
  try {
    const checkBytes = base64ToBytes(meta.checkBase64);
    const decoded = await decryptText(checkBytes, cryptoKey, AAD_CHECK);
    const parsed = JSON.parse(decoded);
    if (!parsed || parsed.v !== 1 || parsed.ok !== "braindump-drive-sync") {
      throw new Error("Sentinel mismatch");
    }
    return true;
  } catch (_err) {
    throw new Error("Invalid passphrase or corrupted vault metadata");
  }
}

async function unlockVaultMeta(passphrase, meta) {
  if (!meta || typeof meta !== "object") {
    throw new Error("Invalid passphrase or corrupted vault metadata");
  }
  if (meta.format !== "bds1" || meta.kdf !== "pbkdf2-sha256") {
    throw new Error("Invalid passphrase or corrupted vault metadata");
  }
  if (!Number.isInteger(meta.iterations) || meta.iterations < 1 || meta.iterations > 5000000) {
    throw new Error("Invalid passphrase or corrupted vault metadata");
  }
  if (typeof meta.saltBase64 !== "string" || typeof meta.checkBase64 !== "string") {
    throw new Error("Invalid passphrase or corrupted vault metadata");
  }
  try {
    const salt = base64ToBytes(meta.saltBase64);
    const key = await deriveKey(passphrase, salt, meta.iterations);
    await verifyVaultMetaKey(key, meta);
    return key;
  } catch (_err) {
    throw new Error("Invalid passphrase or corrupted vault metadata");
  }
}

function randomUuid() {
  const cryptoApi = getCrypto();
  if (typeof cryptoApi.randomUUID === "function") {
    return cryptoApi.randomUUID();
  }
  const bytes = cryptoApi.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return (
    hex.slice(0, 8) +
    "-" +
    hex.slice(8, 12) +
    "-" +
    hex.slice(12, 16) +
    "-" +
    hex.slice(16, 20) +
    "-" +
    hex.slice(20)
  );
}

module.exports = {
  MAGIC,
  PBKDF2_ITERATIONS,
  SALT_LEN,
  IV_LEN,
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
  verifyVaultMetaKey,
  unlockVaultMeta,
  randomUuid
};
