/*
 * BrainDump Drive Sync - Obsidian Plugin Bundle
 * Generated deterministically by scripts/build.mjs (zero external dependencies).
 */
"use strict";

const __modules = {
  "./crypto.js": function (module, exports, __require) {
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
  },

  "./drive.js": function (module, exports, __require) {
    "use strict";

    const { randomUuid } = __require("./crypto.js");

    const DEVICE_CODE_URL = "https://oauth2.googleapis.com/device/code";
    const TOKEN_URL = "https://oauth2.googleapis.com/token";
    const DRIVE_SCOPE = "https://www.googleapis.com/auth/drive.file";
    const DRIVE_API = "https://www.googleapis.com/drive/v3";
    const DRIVE_UPLOAD_API = "https://www.googleapis.com/upload/drive/v3";
    const FOLDER_MIME = "application/vnd.google-apps.folder";
    const MULTIPART_THRESHOLD = 4 * 1024 * 1024;
    const RESUMABLE_CHUNK_SIZE = 4 * 1024 * 1024;

    const textEncoder = new TextEncoder();
    const textDecoder = new TextDecoder();

    function normalizeHeaders(headers) {
      const out = {};
      if (!headers) return out;
      if (typeof headers.forEach === "function" && typeof headers.get === "function") {
        headers.forEach((value, key) => {
          out[String(key).toLowerCase()] = String(value);
        });
        return out;
      }
      if (typeof headers === "object") {
        for (const key of Object.keys(headers)) {
          if (headers[key] !== undefined && headers[key] !== null) {
            out[key.toLowerCase()] = String(headers[key]);
          }
        }
      }
      return out;
    }

    function getHeader(headers, name) {
      if (!headers || !name) return null;
      const target = String(name).toLowerCase();
      if (typeof headers.get === "function") {
        const val = headers.get(name);
        if (val !== null && val !== undefined) return String(val);
        const valLower = headers.get(target);
        return valLower !== null && valLower !== undefined ? String(valLower) : null;
      }
      for (const key of Object.keys(headers)) {
        if (key.toLowerCase() === target) {
          return headers[key] !== undefined && headers[key] !== null ? String(headers[key]) : null;
        }
      }
      return null;
    }

    function toArrayBuffer(body) {
      if (body instanceof ArrayBuffer) return body;
      if (body instanceof Uint8Array) {
        return body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength);
      }
      if (ArrayBuffer.isView(body)) {
        return body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength);
      }
      return body;
    }

    function concatBytes(chunks) {
      let total = 0;
      for (let i = 0; i < chunks.length; i++) {
        total += chunks[i].byteLength;
      }
      const out = new Uint8Array(total);
      let offset = 0;
      for (let i = 0; i < chunks.length; i++) {
        out.set(chunks[i], offset);
        offset += chunks[i].byteLength;
      }
      return out;
    }

    function formEncode(params) {
      const sp = new URLSearchParams();
      for (const key of Object.keys(params)) {
        if (params[key] !== undefined && params[key] !== null && params[key] !== "") {
          sp.set(key, String(params[key]));
        }
      }
      return sp.toString();
    }

    function safeParseJson(text) {
      if (typeof text !== "string" || text.trim() === "") return null;
      try {
        return JSON.parse(text);
      } catch (_err) {
        return null;
      }
    }

    function responseText(res) {
      if (typeof res.text === "string") return res.text;
      if (res.arrayBuffer) return textDecoder.decode(new Uint8Array(res.arrayBuffer));
      return "";
    }

    function responseJson(res) {
      if (res && res.json !== undefined && res.json !== null) return res.json;
      return safeParseJson(responseText(res));
    }

    function createFetchAdapter(fetchImpl) {
      const doFetch = fetchImpl || globalThis.fetch;
      if (typeof doFetch !== "function") {
        throw new Error("Fetch API is unavailable");
      }
      return async function httpRequest({ url, method = "GET", headers = {}, body }) {
        const reqInit = { method, headers: { ...headers } };
        if (body !== undefined && body !== null) {
          reqInit.body = body instanceof Uint8Array || body instanceof ArrayBuffer ? body : String(body);
        }
        const res = await doFetch(url, reqInit);
        const arrayBuffer = await res.arrayBuffer();
        const normHeaders = normalizeHeaders(res.headers);
        let cachedText;
        let cachedJson;
        return {
          status: res.status,
          headers: normHeaders,
          arrayBuffer,
          get text() {
            if (cachedText === undefined) {
              cachedText = textDecoder.decode(new Uint8Array(arrayBuffer));
            }
            return cachedText;
          },
          get json() {
            if (cachedJson === undefined) {
              cachedJson = safeParseJson(this.text);
            }
            return cachedJson;
          }
        };
      };
    }

    function createObsidianRequestAdapter(requestUrl) {
      if (typeof requestUrl !== "function") {
        throw new Error("Obsidian requestUrl function is required");
      }
      return async function httpRequest({ url, method = "GET", headers = {}, body }) {
        const params = {
          url,
          method,
          headers: { ...headers },
          throw: false
        };
        if (body !== undefined && body !== null) {
          if (typeof body === "string") {
            params.body = body;
          } else {
            params.body = toArrayBuffer(body);
          }
        }
        const res = await requestUrl(params);
        const normHeaders = normalizeHeaders(res.headers);
        const arrayBuffer = res.arrayBuffer || new ArrayBuffer(0);
        let cachedText;
        let cachedJson;
        return {
          status: res.status,
          headers: normHeaders,
          arrayBuffer,
          get text() {
            if (cachedText === undefined) {
              try {
                cachedText = typeof res.text === "string"
                  ? res.text
                  : textDecoder.decode(new Uint8Array(arrayBuffer));
              } catch (_err) {
                cachedText = textDecoder.decode(new Uint8Array(arrayBuffer));
              }
            }
            return cachedText;
          },
          get json() {
            if (cachedJson === undefined) {
              try {
                cachedJson = res.json !== undefined ? res.json : safeParseJson(this.text);
              } catch (_err) {
                cachedJson = safeParseJson(this.text);
              }
            }
            return cachedJson;
          }
        };
      };
    }

    function formatOAuthError(res, fallback) {
      const data = responseJson(res);
      if (data && (data.error_description || data.error)) {
        return `${fallback}: ${data.error_description || data.error}`;
      }
      return `${fallback} (HTTP ${res.status})`;
    }

    async function requestDeviceCode({ httpRequest, clientId, scope = DRIVE_SCOPE }) {
      if (!clientId) {
        throw new Error("OAuth clientId is required");
      }
      const res = await httpRequest({
        url: DEVICE_CODE_URL,
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: formEncode({ client_id: clientId, scope })
      });
      if (res.status < 200 || res.status >= 300) {
        throw new Error(formatOAuthError(res, "Device code request failed"));
      }
      const data = responseJson(res);
      if (!data || !data.device_code || !data.user_code) {
        throw new Error("Device code response was missing required fields");
      }
      return {
        device_code: data.device_code,
        user_code: data.user_code,
        verification_url: data.verification_url || data.verification_uri || "https://www.google.com/device",
        expires_in: Number(data.expires_in) || 1800,
        interval: Number(data.interval) || 5
      };
    }

    async function pollDeviceToken({ httpRequest, clientId, clientSecret, deviceCode }) {
      const params = {
        client_id: clientId,
        device_code: deviceCode,
        grant_type: "urn:ietf:params:oauth:grant-type:device_code"
      };
      if (clientSecret) {
        params.client_secret = clientSecret;
      }
      const res = await httpRequest({
        url: TOKEN_URL,
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: formEncode(params)
      });
      const data = responseJson(res) || {};
      if (res.status >= 200 && res.status < 300 && data.access_token) {
        const expiresIn = Number(data.expires_in) || 3600;
        return {
          status: "ok",
          tokens: {
            accessToken: data.access_token,
            refreshToken: data.refresh_token || "",
            expiresAt: Date.now() + expiresIn * 1000,
            scope: data.scope || "",
            tokenType: data.token_type || "Bearer"
          }
        };
      }
      if (data.error === "authorization_pending") return { status: "pending" };
      if (data.error === "slow_down") return { status: "slow_down" };
      if (data.error === "expired_token") return { status: "expired" };
      if (data.error === "access_denied") return { status: "denied" };
      throw new Error(formatOAuthError(res, "OAuth token polling failed"));
    }

    async function refreshAccessToken({ httpRequest, clientId, clientSecret, refreshToken }) {
      if (!clientId || !refreshToken) {
        throw new Error("OAuth clientId and refreshToken are required to refresh access token");
      }
      const params = {
        client_id: clientId,
        refresh_token: refreshToken,
        grant_type: "refresh_token"
      };
      if (clientSecret) {
        params.client_secret = clientSecret;
      }
      const res = await httpRequest({
        url: TOKEN_URL,
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: formEncode(params)
      });
      const data = responseJson(res) || {};
      if (res.status < 200 || res.status >= 300 || !data.access_token) {
        const err = new Error(formatOAuthError(res, "OAuth token refresh failed"));
        err.status = res.status;
        err.oauthError = data.error || "";
        throw err;
      }
      const expiresIn = Number(data.expires_in) || 3600;
      return {
        accessToken: data.access_token,
        expiresAt: Date.now() + expiresIn * 1000,
        scope: data.scope || "",
        tokenType: data.token_type || "Bearer"
      };
    }

    function escapeDriveQueryValue(value) {
      return String(value).replace(/\\/g, "\\\\").replace(/'/g, "\\'");
    }

    function normalizeFileMeta(item) {
      if (!item) return null;
      const meta = {
        id: item.id,
        name: item.name,
        mimeType: item.mimeType,
        size: item.size !== undefined && item.size !== null ? Number(item.size) : undefined,
        modifiedTime: item.modifiedTime,
        version: item.version !== undefined && item.version !== null ? String(item.version) : undefined
      };
      if (item.trashed !== undefined) {
        meta.trashed = Boolean(item.trashed);
      }
      return meta;
    }

    function sleep(ms) {
      return new Promise((resolve) => globalThis.setTimeout(resolve, ms));
    }

    function isTransientStatus(status) {
      return status === 429 || status === 500 || status === 502 || status === 503 || status === 504;
    }

    function parseApiError(res) {
      const data = responseJson(res);
      if (data && data.error) {
        if (typeof data.error === "string") return data.error;
        if (typeof data.error.message === "string") return data.error.message;
      }
      const text = responseText(res);
      return text ? text.slice(0, 240) : `HTTP ${res.status}`;
    }

    class DriveClient {
      constructor(options) {
        if (!options || typeof options.httpRequest !== "function" || typeof options.getAccessToken !== "function") {
          throw new Error("DriveClient requires httpRequest and getAccessToken functions");
        }
        this.httpRequest = options.httpRequest;
        this.getAccessToken = options.getAccessToken;
        this.onAuthRefresh = options.onAuthRefresh || options.refreshAccessToken || null;
        this.retryDelaysMs = Array.isArray(options.retryDelaysMs) ? options.retryDelaysMs : [250, 750];
      }

      async _request(req, options = {}) {
        const allowStatuses = options.allowStatuses || [];
        let authRetried = false;
        let transientAttempt = 0;

        while (true) {
          const token = await this.getAccessToken();
          const headers = { ...(req.headers || {}), Authorization: `Bearer ${token}` };
          const res = await this.httpRequest({
            url: req.url,
            method: req.method || "GET",
            headers,
            body: req.body
          });

          if (res.status === 401 && !authRetried && typeof this.onAuthRefresh === "function") {
            authRetried = true;
            await this.onAuthRefresh();
            continue;
          }

          if (isTransientStatus(res.status) && transientAttempt < this.retryDelaysMs.length) {
            const delay = this.retryDelaysMs[transientAttempt++];
            await sleep(delay);
            continue;
          }

          if ((res.status >= 200 && res.status < 300) || allowStatuses.includes(res.status)) {
            return res;
          }

          const err = new Error(`Google Drive API error (${res.status}): ${parseApiError(res)}`);
          err.status = res.status;
          throw err;
        }
      }

      async findFile(name, parentId, mimeType) {
        const clauses = [`name = '${escapeDriveQueryValue(name)}'`, "trashed = false"];
        if (parentId) {
          clauses.push(`'${escapeDriveQueryValue(parentId)}' in parents`);
        }
        if (mimeType) {
          clauses.push(`mimeType = '${escapeDriveQueryValue(mimeType)}'`);
        }
        const q = encodeURIComponent(clauses.join(" and "));
        const fields = encodeURIComponent("files(id,name,mimeType,size,modifiedTime,version),nextPageToken");
        const res = await this._request({
          url: `${DRIVE_API}/files?q=${q}&pageSize=10&fields=${fields}`,
          method: "GET"
        });
        const data = responseJson(res);
        const files = data && Array.isArray(data.files) ? data.files : [];
        return files.length > 0 ? normalizeFileMeta(files[0]) : null;
      }

      async listChildren(parentId) {
        const all = [];
        let pageToken = "";
        const q = encodeURIComponent(`'${escapeDriveQueryValue(parentId)}' in parents and trashed = false`);
        const fields = encodeURIComponent("files(id,name,mimeType,size,modifiedTime,version),nextPageToken");

        do {
          const tokenParam = pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : "";
          const res = await this._request({
            url: `${DRIVE_API}/files?q=${q}&pageSize=1000&fields=${fields}${tokenParam}`,
            method: "GET"
          });
          const data = responseJson(res) || {};
          const files = Array.isArray(data.files) ? data.files : [];
          for (const item of files) {
            all.push(normalizeFileMeta(item));
          }
          pageToken = data.nextPageToken || "";
        } while (pageToken);

        return all;
      }

      async ensureFolder(name, parentId) {
        const existing = await this.findFile(name, parentId, FOLDER_MIME);
        if (existing) return existing.id;
        const body = { name, mimeType: FOLDER_MIME };
        if (parentId) body.parents = [parentId];
        const res = await this._request({
          url: `${DRIVE_API}/files?fields=id,name,mimeType,modifiedTime,version`,
          method: "POST",
          headers: { "Content-Type": "application/json; charset=UTF-8" },
          body: JSON.stringify(body)
        });
        const data = responseJson(res);
        if (!data || !data.id) {
          throw new Error(`Failed to create Drive folder: ${name}`);
        }
        return data.id;
      }

      async downloadFileBytes(fileId) {
        const res = await this._request({
          url: `${DRIVE_API}/files/${encodeURIComponent(fileId)}?alt=media`,
          method: "GET"
        });
        return new Uint8Array(res.arrayBuffer);
      }

      async uploadFileBytes({ name, parentId, fileId, bytes, mimeType = "application/octet-stream" }) {
        const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        const metadata = fileId
          ? { name }
          : parentId
            ? { name, parents: [parentId] }
            : { name };
        const fields = "id,name,size,modifiedTime,version";

        if (data.byteLength <= MULTIPART_THRESHOLD) {
          const boundary = `bds-${randomUuid()}`;
          const partHeader = textEncoder.encode(
            `--${boundary}\r\n` +
              `Content-Type: application/json; charset=UTF-8\r\n\r\n` +
              `${JSON.stringify(metadata)}\r\n` +
              `--${boundary}\r\n` +
              `Content-Type: ${mimeType}\r\n\r\n`
          );
          const partFooter = textEncoder.encode(`\r\n--${boundary}--`);
          const body = concatBytes([partHeader, data, partFooter]);
          const url = fileId
            ? `${DRIVE_UPLOAD_API}/files/${encodeURIComponent(fileId)}?uploadType=multipart&fields=${fields}`
            : `${DRIVE_UPLOAD_API}/files?uploadType=multipart&fields=${fields}`;
          const res = await this._request({
            url,
            method: fileId ? "PATCH" : "POST",
            headers: { "Content-Type": `multipart/related; boundary=${boundary}` },
            body
          });
          const result = responseJson(res);
          if (!result || !result.id) {
            throw new Error(`Multipart upload did not return file metadata for ${name}`);
          }
          return normalizeFileMeta(result);
        }

        const initUrl = fileId
          ? `${DRIVE_UPLOAD_API}/files/${encodeURIComponent(fileId)}?uploadType=resumable&fields=${fields}`
          : `${DRIVE_UPLOAD_API}/files?uploadType=resumable&fields=${fields}`;
        const initRes = await this._request({
          url: initUrl,
          method: fileId ? "PATCH" : "POST",
          headers: {
            "Content-Type": "application/json; charset=UTF-8",
            "X-Upload-Content-Type": mimeType,
            "X-Upload-Content-Length": String(data.byteLength)
          },
          body: JSON.stringify(metadata)
        });
        const sessionUrl = getHeader(initRes.headers, "location");
        if (!sessionUrl) {
          throw new Error(`Resumable upload did not return a Location header for ${name}`);
        }

        let offset = 0;
        while (offset < data.byteLength) {
          const end = Math.min(offset + RESUMABLE_CHUNK_SIZE, data.byteLength);
          const chunk = data.slice(offset, end);
          const chunkRes = await this._request(
            {
              url: sessionUrl,
              method: "PUT",
              headers: {
                "Content-Type": mimeType,
                "Content-Range": `bytes ${offset}-${end - 1}/${data.byteLength}`
              },
              body: chunk
            },
            { allowStatuses: [308] }
          );

          if (chunkRes.status === 308) {
            const rangeHeader = getHeader(chunkRes.headers, "range");
            let nextOffset = end;
            if (rangeHeader) {
              const match = /bytes=\d+-(\d+)/i.exec(rangeHeader);
              if (match) {
                nextOffset = Number(match[1]) + 1;
              }
            }
            if (nextOffset <= offset) {
              throw new Error(`Resumable upload stalled at byte ${offset} for ${name}`);
            }
            offset = nextOffset;
            continue;
          }

          const result = responseJson(chunkRes);
          if (!result || !result.id) {
            throw new Error(`Resumable upload did not return file metadata for ${name}`);
          }
          return normalizeFileMeta(result);
        }

        throw new Error(`Resumable upload completed without final response for ${name}`);
      }

      async trashFile(fileId) {
        const res = await this._request({
          url: `${DRIVE_API}/files/${encodeURIComponent(fileId)}?fields=id,name,trashed`,
          method: "PATCH",
          headers: { "Content-Type": "application/json; charset=UTF-8" },
          body: JSON.stringify({ trashed: true })
        });
        return normalizeFileMeta(responseJson(res));
      }

      async getFileMetadata(fileId) {
        const res = await this._request({
          url: `${DRIVE_API}/files/${encodeURIComponent(fileId)}?fields=id,name,size,modifiedTime,version,trashed`,
          method: "GET"
        });
        return normalizeFileMeta(responseJson(res));
      }
    }

    module.exports = {
      DEVICE_CODE_URL,
      TOKEN_URL,
      DRIVE_SCOPE,
      DRIVE_API,
      DRIVE_UPLOAD_API,
      FOLDER_MIME,
      MULTIPART_THRESHOLD,
      RESUMABLE_CHUNK_SIZE,
      getHeader,
      normalizeHeaders,
      createFetchAdapter,
      createObsidianRequestAdapter,
      requestDeviceCode,
      pollDeviceToken,
      refreshAccessToken,
      escapeDriveQueryValue,
      DriveClient
    };
  },

  "./sync-engine.js": function (module, exports, __require) {
    "use strict";

    const {
      AAD_MANIFEST,
      AAD_BLOB,
      encryptBytes,
      decryptBytes,
      encryptText,
      decryptText,
      sha256Hex,
      createVaultMeta,
      verifyVaultMetaKey,
      unlockVaultMeta,
      randomUuid
    } = __require("./crypto.js");
    const { FOLDER_MIME } = __require("./drive.js");

    const DEFAULT_IGNORES = [
      ".git/**",
      ".obsidian/**",
      ".trash/**",
      ".stfolder/**",
      ".stversions/**",
      ".DS_Store",
      "Thumbs.db",
      "*.part",
      "*.crdownload",
      "~$*",
      ".~lock.*#",
      ".braindump-sync-*"
    ];

    const DEFAULT_ROOT_FOLDER = "BrainDump-Encrypted";
    const VAULT_META_NAME = "vault-meta.json";
    const MANIFEST_NAME = "manifest.enc";
    const BLOBS_FOLDER_NAME = "blobs";
    const MAX_COMMIT_ATTEMPTS = 3;

    const textEncoder = new TextEncoder();
    const textDecoder = new TextDecoder();

    function normalizeRelPath(relPath) {
      return String(relPath || "").replace(/\\/g, "/").replace(/^(?:\.\/)+/, "");
    }

    function validateSafeRelPath(relPath) {
      if (typeof relPath !== "string") {
        throw new Error("Unsafe path: path must be a string");
      }
      if (relPath.length === 0) {
        throw new Error("Unsafe path: path must not be empty");
      }
      if (relPath.includes("\0")) {
        throw new Error(`Unsafe path containing null byte: ${relPath}`);
      }
      const normalized = relPath.replace(/\\/g, "/");
      if (normalized.startsWith("/")) {
        throw new Error(`Unsafe absolute path rejected: ${relPath}`);
      }
      if (/^[A-Za-z]:/.test(normalized)) {
        throw new Error(`Unsafe drive-prefixed path rejected: ${relPath}`);
      }
      const parts = normalized.split("/");
      for (let i = 0; i < parts.length; i++) {
        const part = parts[i];
        if (part === "" || part === "." || part === "..") {
          throw new Error(`Unsafe path traversal segment rejected: ${relPath}`);
        }
      }
      return parts.join("/");
    }

    function escapeRegExpChar(ch) {
      return ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    }

    function globToRegExp(pattern) {
      let out = "^";
      for (let i = 0; i < pattern.length; i++) {
        const ch = pattern[i];
        if (ch === "*") {
          if (pattern[i + 1] === "*") {
            i++;
            if (pattern[i + 1] === "/") {
              i++;
              out += "(?:.*/)?";
            } else {
              out += ".*";
            }
          } else {
            out += "[^/]*";
          }
        } else if (ch === "?") {
          out += "[^/]";
        } else {
          out += escapeRegExpChar(ch);
        }
      }
      out += "$";
      return new RegExp(out);
    }

    function parseExtraIgnores(extraIgnores) {
      if (!extraIgnores) return [];
      if (Array.isArray(extraIgnores)) {
        return extraIgnores
          .map((item) => String(item || "").trim())
          .filter((item) => item.length > 0 && !item.startsWith("#"));
      }
      return String(extraIgnores)
        .split(/[\r\n,]+/)
        .map((item) => item.trim())
        .filter((item) => item.length > 0 && !item.startsWith("#"));
    }

    function shouldIgnore(relPath, patterns = DEFAULT_IGNORES) {
      const normalized = normalizeRelPath(relPath);
      if (!normalized) return true;
      const segments = normalized.split("/");
      const basename = segments[segments.length - 1];
      const list = Array.isArray(patterns) && patterns.length > 0 ? patterns : DEFAULT_IGNORES;

      for (let i = 0; i < list.length; i++) {
        const raw = String(list[i] || "").trim();
        if (!raw || raw.startsWith("#")) continue;
        const pat = raw.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "");
        if (!pat) continue;

        if (pat.endsWith("/**")) {
          const prefix = pat.slice(0, -3).replace(/\/+$/, "");
          if (prefix) {
            if (!prefix.includes("/")) {
              if (segments.includes(prefix)) return true;
            } else if (normalized === prefix || normalized.startsWith(prefix + "/")) {
              return true;
            }
          }
        }

        const regex = globToRegExp(pat);
        if (!pat.includes("/")) {
          if (regex.test(basename) || regex.test(normalized)) return true;
        } else if (regex.test(normalized)) {
          return true;
        }
      }
      return false;
    }

    function sanitizeDeviceId(deviceId) {
      return String(deviceId || "device").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 12) || "device";
    }

    function formatConflictStamp(date) {
      const d = date instanceof Date ? date : new Date(date);
      const yyyy = String(d.getUTCFullYear()).padStart(4, "0");
      const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
      const dd = String(d.getUTCDate()).padStart(2, "0");
      const hh = String(d.getUTCHours()).padStart(2, "0");
      const mi = String(d.getUTCMinutes()).padStart(2, "0");
      const ss = String(d.getUTCSeconds()).padStart(2, "0");
      return `${yyyy}-${mm}-${dd}-${hh}${mi}${ss}`;
    }

    function conflictPath(relPath, deviceId, date = new Date()) {
      const safePath = validateSafeRelPath(relPath);
      const lastSlash = safePath.lastIndexOf("/");
      const dir = lastSlash >= 0 ? safePath.slice(0, lastSlash) : "";
      const filename = lastSlash >= 0 ? safePath.slice(lastSlash + 1) : safePath;
      const lastDot = filename.lastIndexOf(".");
      const hasExt = lastDot > 0;
      const stem = hasExt ? filename.slice(0, lastDot) : filename;
      const ext = hasExt ? filename.slice(lastDot) : "";
      const safeDev = sanitizeDeviceId(deviceId);
      const stamp = formatConflictStamp(date);
      const name = `${stem} (conflict ${stamp} ${safeDev})${ext}`;
      return dir ? `${dir}/${name}` : name;
    }

    function uniqueConflictPath(relPath, deviceId, date, takenPaths) {
      const base = conflictPath(relPath, deviceId, date);
      if (!takenPaths.has(base)) {
        takenPaths.add(base);
        return base;
      }
      const lastSlash = base.lastIndexOf("/");
      const dir = lastSlash >= 0 ? base.slice(0, lastSlash) : "";
      const filename = lastSlash >= 0 ? base.slice(lastSlash + 1) : base;
      const lastDot = filename.lastIndexOf(".");
      const hasExt = lastDot > 0;
      const stem = hasExt ? filename.slice(0, lastDot) : filename;
      const ext = hasExt ? filename.slice(lastDot) : "";
      let n = 2;
      while (true) {
        const candidateName = `${stem}-${n}${ext}`;
        const candidate = dir ? `${dir}/${candidateName}` : candidateName;
        if (!takenPaths.has(candidate)) {
          takenPaths.add(candidate);
          return candidate;
        }
        n++;
      }
    }

    function emptyManifest() {
      return {
        version: 1,
        revision: 0,
        updatedAt: "",
        entries: {}
      };
    }

    function normalizeState(state, vaultName, deviceId) {
      const files = {};
      if (state && state.files && typeof state.files === "object") {
        for (const [k, v] of Object.entries(state.files)) {
          if (v && typeof v === "object") {
            files[k] = { ...v };
          }
        }
      }
      return {
        vaultName: (state && state.vaultName) || vaultName,
        deviceId: (state && state.deviceId) || deviceId,
        lastRevision: state && Number.isInteger(state.lastRevision) ? state.lastRevision : 0,
        lastSyncAt: (state && state.lastSyncAt) || "",
        files
      };
    }

    async function readRemoteManifest(drive, manifestMeta, cryptoKey) {
      if (!manifestMeta) {
        return emptyManifest();
      }
      const raw = await drive.downloadFileBytes(manifestMeta.id);
      const text = await decryptText(raw, cryptoKey, AAD_MANIFEST);
      const parsed = JSON.parse(text);
      if (!parsed || typeof parsed !== "object" || typeof parsed.entries !== "object" || parsed.entries === null) {
        throw new Error("Remote manifest has an invalid structure");
      }
      for (const relPath of Object.keys(parsed.entries)) {
        validateSafeRelPath(relPath);
      }
      return {
        version: Number(parsed.version) || 1,
        revision: Number.isInteger(parsed.revision) ? parsed.revision : 0,
        updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : "",
        entries: { ...parsed.entries }
      };
    }

    async function runSync(options) {
      const {
        vaultAdapter,
        drive,
        passphrase,
        vaultName,
        deviceId,
        state,
        ignorePatterns = DEFAULT_IGNORES,
        dryRun = false,
        rootFolderName = DEFAULT_ROOT_FOLDER,
        logger = () => {}
      } = options || {};

      if (!vaultAdapter || !drive) {
        throw new Error("runSync requires vaultAdapter and drive");
      }
      if (!vaultName || typeof vaultName !== "string") {
        throw new Error("runSync requires a non-empty vaultName");
      }
      const safeDeviceId = sanitizeDeviceId(deviceId || "device");
      const initialState = normalizeState(state, vaultName, safeDeviceId);
      let activeKey = options.cryptoKey || null;
      let vaultMetaCreated = false;

      // Locate or initialize remote vault folders and vault-meta.json.
      let rootFolderId = null;
      let vaultFolderId = null;
      let blobsFolderId = null;

      const existingRoot = await drive.findFile(rootFolderName, undefined, FOLDER_MIME);
      if (existingRoot) {
        rootFolderId = existingRoot.id;
      } else if (!dryRun) {
        rootFolderId = await drive.ensureFolder(rootFolderName);
      }

      if (rootFolderId) {
        const existingVault = await drive.findFile(vaultName, rootFolderId, FOLDER_MIME);
        if (existingVault) {
          vaultFolderId = existingVault.id;
        } else if (!dryRun) {
          vaultFolderId = await drive.ensureFolder(vaultName, rootFolderId);
        }
      }

      if (vaultFolderId) {
        const existingBlobs = await drive.findFile(BLOBS_FOLDER_NAME, vaultFolderId, FOLDER_MIME);
        if (existingBlobs) {
          blobsFolderId = existingBlobs.id;
        } else if (!dryRun) {
          blobsFolderId = await drive.ensureFolder(BLOBS_FOLDER_NAME, vaultFolderId);
        }

        const metaFile = await drive.findFile(VAULT_META_NAME, vaultFolderId);
        if (metaFile) {
          const metaBytes = await drive.downloadFileBytes(metaFile.id);
          let parsedMeta;
          try {
            parsedMeta = JSON.parse(textDecoder.decode(metaBytes));
          } catch (_err) {
            throw new Error("Invalid passphrase or corrupted vault metadata");
          }
          if (passphrase) {
            activeKey = await unlockVaultMeta(passphrase, parsedMeta);
          } else if (activeKey) {
            await verifyVaultMetaKey(activeKey, parsedMeta);
          } else {
            throw new Error("Passphrase or cryptoKey is required to unlock remote vault");
          }
        } else if (!dryRun) {
          if (!passphrase) {
            throw new Error("Passphrase is required to initialize remote vault metadata");
          }
          const created = await createVaultMeta(passphrase);
          activeKey = created.key;
          const metaBytes = textEncoder.encode(JSON.stringify(created.meta, null, 2));
          await drive.uploadFileBytes({
            name: VAULT_META_NAME,
            parentId: vaultFolderId,
            bytes: metaBytes,
            mimeType: "application/json"
          });
          vaultMetaCreated = true;
          logger("Initialized remote vault metadata.");
        }
      } else if (!dryRun) {
        throw new Error("Failed to resolve remote vault folder");
      }

      if (!activeKey && !dryRun) {
        throw new Error("Encryption key could not be established");
      }

      // Scan and hash local files once per sync.
      const listed = await vaultAdapter.listFiles();
      const localFiles = new Map();
      let skipped = 0;

      for (let i = 0; i < listed.length; i++) {
        const entry = listed[i];
        const rel = normalizeRelPath(entry.path);
        if (shouldIgnore(rel, ignorePatterns)) {
          skipped++;
          continue;
        }
        const safeRel = validateSafeRelPath(rel);
        const bytes = await vaultAdapter.readBytes(safeRel);
        const sha256 = await sha256Hex(bytes);
        localFiles.set(safeRel, {
          path: safeRel,
          sha256,
          size: bytes.byteLength,
          mtime: Number(entry.mtime) || Date.now()
        });
      }

      const baselineFiles = initialState.files;

      for (let attempt = 1; attempt <= MAX_COMMIT_ATTEMPTS; attempt++) {
        const now = new Date();
        const nowIso = now.toISOString();

        const manifestFile = vaultFolderId
          ? await drive.findFile(MANIFEST_NAME, vaultFolderId)
          : null;

        if (manifestFile && !activeKey) {
          if (dryRun) {
            throw new Error("Encryption key or passphrase is required to preview existing remote vault");
          }
          throw new Error("Encryption key is unavailable");
        }

        const remoteManifest = manifestFile
          ? await readRemoteManifest(drive, manifestFile, activeKey)
          : emptyManifest();
        const fetchedRevision = remoteManifest.revision;
        const remoteEntries = remoteManifest.entries;

        // Collect every known path across local, baseline, and remote manifest.
        const allPaths = new Set([
          ...localFiles.keys(),
          ...Object.keys(baselineFiles),
          ...Object.keys(remoteEntries)
        ]);
        const takenPaths = new Set([
          ...localFiles.keys(),
          ...Object.keys(remoteEntries)
        ]);

        const sortedPaths = Array.from(allPaths).sort();
        const nextEntries = {};
        for (const [p, entry] of Object.entries(remoteEntries)) {
          nextEntries[p] = { ...entry };
        }
        const nextBaseline = {};

        const uploadOps = [];
        const downloadOps = [];
        const conflictOps = [];
        const localTrashOps = [];
        const remoteDeletePaths = [];
        const blobsToTrash = [];
        const actions = [];
        let remoteDirty = false;

        for (let i = 0; i < sortedPaths.length; i++) {
          const relPath = sortedPaths[i];
          if (shouldIgnore(relPath, ignorePatterns)) {
            skipped++;
            continue;
          }
          validateSafeRelPath(relPath);

          const local = localFiles.get(relPath) || null;
          const base = baselineFiles[relPath] || null;
          const rem = remoteEntries[relPath] || null;
          const baseActive = Boolean(base && !base.deleted);
          const remActive = Boolean(rem && !rem.deleted);

          if (local && !rem) {
            if (!baseActive) {
              // Local added.
              uploadOps.push({ path: relPath, local, replaceBlobId: null, kind: "upload" });
              actions.push({ type: "upload", path: relPath });
              remoteDirty = true;
            } else if (local.sha256 === base.sha256) {
              // Remote removed (pruned entry), local unchanged.
              localTrashOps.push({ path: relPath });
              actions.push({ type: "local-trash", path: relPath });
            } else {
              // Local edited vs remote removed -> preserve local edit.
              uploadOps.push({ path: relPath, local, replaceBlobId: null, kind: "upload" });
              actions.push({ type: "upload-edit-vs-delete", path: relPath });
              remoteDirty = true;
            }
          } else if (local && rem && !remActive) {
            if (baseActive && local.sha256 === base.sha256) {
              // Remote deleted, local unchanged -> move local to .trash/.
              localTrashOps.push({ path: relPath });
              nextBaseline[relPath] = {
                sha256: rem.sha256 || base.sha256,
                size: 0,
                mtime: 0,
                blobId: "",
                deleted: true
              };
              actions.push({ type: "local-trash", path: relPath });
            } else {
              // Local edited or re-added vs remote deleted -> edit wins!
              uploadOps.push({ path: relPath, local, replaceBlobId: null, kind: "upload" });
              actions.push({ type: "upload-edit-vs-delete", path: relPath });
              remoteDirty = true;
            }
          } else if (local && remActive) {
            if (local.sha256 === rem.sha256) {
              // Converged (same content hash).
              nextBaseline[relPath] = {
                sha256: rem.sha256,
                size: local.size,
                mtime: local.mtime,
                blobId: rem.blobId
              };
              actions.push({ type: "noop", path: relPath });
            } else {
              const localChanged = !baseActive || base.sha256 !== local.sha256;
              const remoteChanged = !baseActive || base.sha256 !== rem.sha256;

              if (localChanged && !remoteChanged) {
                // Local modified, remote unchanged.
                uploadOps.push({ path: relPath, local, replaceBlobId: rem.blobId || null, kind: "upload" });
                actions.push({ type: "upload", path: relPath });
                remoteDirty = true;
              } else if (!localChanged && remoteChanged) {
                // Remote modified, local unchanged.
                downloadOps.push({ path: relPath, remote: rem });
                actions.push({ type: "download", path: relPath });
              } else {
                // Two-sided edit or add conflict: preserve both!
                const cPath = uniqueConflictPath(relPath, safeDeviceId, now, takenPaths);
                conflictOps.push({ path: relPath, conflictPath: cPath, local, remote: rem });
                actions.push({ type: "conflict", path: relPath, conflictPath: cPath });
                remoteDirty = true;
              }
            }
          } else if (!local && remActive) {
            if (baseActive && base.sha256 === rem.sha256) {
              // Local deleted, remote unchanged -> mark deleted remotely.
              remoteDeletePaths.push({ path: relPath, remote: rem });
              actions.push({ type: "remote-delete", path: relPath });
              remoteDirty = true;
            } else {
              // Remote added, or remote edited vs local deleted -> edit/remote wins!
              downloadOps.push({ path: relPath, remote: rem });
              actions.push({ type: "download", path: relPath });
            }
          } else if (!local && rem && !remActive) {
            // Deleted on both sides.
            nextBaseline[relPath] = {
              sha256: rem.sha256 || "",
              size: 0,
              mtime: 0,
              blobId: "",
              deleted: true
            };
          }
        }

        const uploadedCount = uploadOps.length + conflictOps.length;
        const downloadedCount = downloadOps.length + conflictOps.length;
        const conflictCount = conflictOps.length;
        const localTrashedCount = localTrashOps.length;
        const plannedRemoteTrashCount =
          remoteDeletePaths.filter((op) => op.remote && op.remote.blobId).length +
          uploadOps.filter((op) => op.replaceBlobId).length;

        if (dryRun) {
          return {
            ok: true,
            dryRun: true,
            revision: fetchedRevision,
            uploaded: uploadedCount,
            downloaded: downloadedCount,
            conflicts: conflictCount,
            localTrashed: localTrashedCount,
            remoteTrashed: plannedRemoteTrashCount,
            skipped,
            actions,
            nextState: initialState,
            vaultMetaCreated: false
          };
        }

        const attemptUploadedBlobIds = [];
        const committedUploads = [];
        const committedConflicts = [];
        let committedRevision = fetchedRevision;

        if (remoteDirty) {
          // 1. Encrypt and upload all new blobs (including conflict copies) before touching manifest.
          for (let i = 0; i < uploadOps.length; i++) {
            const op = uploadOps[i];
            const plain = await vaultAdapter.readBytes(op.path);
            const sha256 = await sha256Hex(plain);
            const envelope = await encryptBytes(plain, activeKey, AAD_BLOB);
            const blobName = `${randomUuid()}.enc`;
            const uploaded = await drive.uploadFileBytes({
              name: blobName,
              parentId: blobsFolderId,
              bytes: envelope,
              mimeType: "application/octet-stream"
            });
            attemptUploadedBlobIds.push(uploaded.id);
            committedUploads.push({ op, blobId: uploaded.id, sha256, size: plain.byteLength });
            nextEntries[op.path] = {
              blobId: uploaded.id,
              sha256,
              mtime: op.local.mtime,
              size: plain.byteLength,
              deviceId: safeDeviceId,
              updatedAt: nowIso
            };
            if (op.replaceBlobId && op.replaceBlobId !== uploaded.id) {
              blobsToTrash.push(op.replaceBlobId);
            }
          }

          for (let i = 0; i < conflictOps.length; i++) {
            const op = conflictOps[i];
            const plain = await vaultAdapter.readBytes(op.path);
            const sha256 = await sha256Hex(plain);
            const envelope = await encryptBytes(plain, activeKey, AAD_BLOB);
            const blobName = `${randomUuid()}.enc`;
            const uploaded = await drive.uploadFileBytes({
              name: blobName,
              parentId: blobsFolderId,
              bytes: envelope,
              mimeType: "application/octet-stream"
            });
            attemptUploadedBlobIds.push(uploaded.id);
            committedConflicts.push({ op, localBytes: plain, localSha256: sha256, conflictBlobId: uploaded.id });
            nextEntries[op.conflictPath] = {
              blobId: uploaded.id,
              sha256,
              mtime: op.local.mtime,
              size: plain.byteLength,
              deviceId: safeDeviceId,
              updatedAt: nowIso
            };
          }

          for (let i = 0; i < remoteDeletePaths.length; i++) {
            const op = remoteDeletePaths[i];
            nextEntries[op.path] = {
              blobId: "",
              sha256: op.remote.sha256 || "",
              mtime: 0,
              size: 0,
              deleted: true,
              deletedAt: nowIso,
              deviceId: safeDeviceId,
              updatedAt: nowIso
            };
            if (op.remote.blobId) {
              blobsToTrash.push(op.remote.blobId);
            }
          }

          // 2. Re-check remote manifest.enc to prevent concurrent lost updates.
          const latestMeta = await drive.findFile(MANIFEST_NAME, vaultFolderId);
          let collision = false;
          if (!manifestFile && latestMeta) {
            collision = true;
          } else if (manifestFile && !latestMeta) {
            collision = true;
          } else if (manifestFile && latestMeta) {
            const metaChanged =
              latestMeta.id !== manifestFile.id ||
              latestMeta.modifiedTime !== manifestFile.modifiedTime ||
              latestMeta.version !== manifestFile.version;
            if (metaChanged) {
              collision = true;
            } else {
              const checkManifest = await readRemoteManifest(drive, latestMeta, activeKey);
              if (checkManifest.revision !== fetchedRevision) {
                collision = true;
              }
            }
          }

          if (collision) {
            logger(`Manifest revision collision on attempt ${attempt}; retrying merge.`);
            for (const orphanId of attemptUploadedBlobIds) {
              try {
                await drive.trashFile(orphanId);
              } catch (_err) {
                // Best-effort cleanup of uncommitted blobs.
              }
            }
            if (attempt === MAX_COMMIT_ATTEMPTS) {
              throw new Error(`Sync aborted after ${MAX_COMMIT_ATTEMPTS} concurrent manifest revision conflicts`);
            }
            continue;
          }

          // 3. Commit updated manifest.enc BEFORE trashing superseded remote blobs or mutating local files.
          committedRevision = fetchedRevision + 1;
          const manifestPayload = {
            version: 1,
            revision: committedRevision,
            updatedAt: nowIso,
            entries: nextEntries
          };
          const manifestEnvelope = await encryptText(
            JSON.stringify(manifestPayload),
            activeKey,
            AAD_MANIFEST
          );
          await drive.uploadFileBytes({
            name: MANIFEST_NAME,
            parentId: vaultFolderId,
            fileId: manifestFile ? manifestFile.id : undefined,
            bytes: manifestEnvelope,
            mimeType: "application/octet-stream"
          });
        }

        // 4. Record committed uploads and remote deletes in baseline.
        for (const u of committedUploads) {
          nextBaseline[u.op.path] = {
            sha256: u.sha256,
            size: u.size,
            mtime: u.op.local.mtime,
            blobId: u.blobId
          };
        }
        for (const d of remoteDeletePaths) {
          nextBaseline[d.path] = {
            sha256: d.remote.sha256 || "",
            size: 0,
            mtime: 0,
            blobId: "",
            deleted: true
          };
        }

        // 5. Apply conflicts locally: write conflict copy FIRST, then download & overwrite original path.
        for (const c of committedConflicts) {
          await vaultAdapter.writeBytes(c.op.conflictPath, c.localBytes, c.op.local.mtime);
          nextBaseline[c.op.conflictPath] = {
            sha256: c.localSha256,
            size: c.localBytes.byteLength,
            mtime: c.op.local.mtime,
            blobId: c.conflictBlobId
          };

          const remoteEnvelope = await drive.downloadFileBytes(c.op.remote.blobId);
          const remotePlain = await decryptBytes(remoteEnvelope, activeKey, AAD_BLOB);
          const remoteHash = await sha256Hex(remotePlain);
          if (c.op.remote.sha256 && remoteHash !== c.op.remote.sha256) {
            throw new Error(`Downloaded blob integrity check failed for ${c.op.path}`);
          }
          await vaultAdapter.writeBytes(c.op.path, remotePlain, c.op.remote.mtime);
          nextBaseline[c.op.path] = {
            sha256: remoteHash,
            size: remotePlain.byteLength,
            mtime: c.op.remote.mtime || Date.now(),
            blobId: c.op.remote.blobId
          };
        }

        // 6. Apply downloads locally.
        for (let i = 0; i < downloadOps.length; i++) {
          const op = downloadOps[i];
          const remoteEnvelope = await drive.downloadFileBytes(op.remote.blobId);
          const remotePlain = await decryptBytes(remoteEnvelope, activeKey, AAD_BLOB);
          const remoteHash = await sha256Hex(remotePlain);
          if (op.remote.sha256 && remoteHash !== op.remote.sha256) {
            throw new Error(`Downloaded blob integrity check failed for ${op.path}`);
          }
          await vaultAdapter.writeBytes(op.path, remotePlain, op.remote.mtime);
          nextBaseline[op.path] = {
            sha256: remoteHash,
            size: remotePlain.byteLength,
            mtime: op.remote.mtime || Date.now(),
            blobId: op.remote.blobId
          };
        }

        // 7. Apply local trashes for remote-deleted unchanged files.
        for (let i = 0; i < localTrashOps.length; i++) {
          const op = localTrashOps[i];
          if (await vaultAdapter.exists(op.path)) {
            await vaultAdapter.trashFile(op.path);
          }
        }

        // 8. Trash superseded/deleted remote blobs ONLY AFTER manifest commit succeeded.
        let remoteTrashed = 0;
        const uniqueTrashIds = Array.from(new Set(blobsToTrash));
        for (let i = 0; i < uniqueTrashIds.length; i++) {
          try {
            await drive.trashFile(uniqueTrashIds[i]);
            remoteTrashed++;
          } catch (_err) {
            logger(`Warning: failed to trash superseded remote blob ${uniqueTrashIds[i]}`);
          }
        }

        const nextState = {
          vaultName,
          deviceId: safeDeviceId,
          lastRevision: committedRevision,
          lastSyncAt: nowIso,
          files: nextBaseline
        };

        return {
          ok: true,
          dryRun: false,
          revision: committedRevision,
          uploaded: uploadedCount,
          downloaded: downloadedCount,
          conflicts: conflictCount,
          localTrashed: localTrashedCount,
          remoteTrashed,
          skipped,
          actions,
          nextState,
          vaultMetaCreated
        };
      }

      throw new Error(`Sync aborted after ${MAX_COMMIT_ATTEMPTS} concurrent manifest revision conflicts`);
    }

    module.exports = {
      DEFAULT_IGNORES,
      DEFAULT_ROOT_FOLDER,
      VAULT_META_NAME,
      MANIFEST_NAME,
      BLOBS_FOLDER_NAME,
      normalizeRelPath,
      validateSafeRelPath,
      parseExtraIgnores,
      shouldIgnore,
      sanitizeDeviceId,
      conflictPath,
      runSync
    };
  },

  "./plugin.js": function (module, exports, __require) {
    "use strict";

    const {
      Plugin,
      PluginSettingTab,
      Setting,
      Notice,
      requestUrl,
      normalizePath
    } = require("obsidian");
    const { unlockVaultMeta, randomUuid } = __require("./crypto.js");
    const {
      DRIVE_SCOPE,
      FOLDER_MIME,
      DriveClient,
      createObsidianRequestAdapter,
      requestDeviceCode,
      pollDeviceToken,
      refreshAccessToken
    } = __require("./drive.js");
    const {
      DEFAULT_IGNORES,
      DEFAULT_ROOT_FOLDER,
      VAULT_META_NAME,
      parseExtraIgnores,
      shouldIgnore,
      validateSafeRelPath,
      runSync
    } = __require("./sync-engine.js");

    const DEFAULT_SETTINGS = {
      syncEnabled: false,
      clientId: "",
      clientSecret: "",
      refreshToken: "",
      accessToken: "",
      accessTokenExpiresAt: 0,
      passphrase: "",
      vaultName: "BrainDump",
      rootFolderName: DEFAULT_ROOT_FOLDER,
      deviceId: "",
      autoSyncIntervalMinutes: 5,
      syncOnStartup: true,
      debounceSeconds: 10,
      extraIgnores: "",
      lastSyncAt: "",
      lastSyncSummary: "",
      lastError: ""
    };

    const SKIP_DIRS_EARLY = new Set([".obsidian", ".git", ".trash", ".stfolder", ".stversions"]);

    function toCleanArrayBuffer(uint8) {
      const view = uint8 instanceof Uint8Array ? uint8 : new Uint8Array(uint8);
      return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength);
    }

    function summarizeSyncResult(result) {
      const prefix = result.dryRun ? "Dry run" : "Synced";
      const parts = [];
      if (result.uploaded) parts.push(`+${result.uploaded} up`);
      if (result.downloaded) parts.push(`+${result.downloaded} down`);
      if (result.conflicts) parts.push(`${result.conflicts} conflict`);
      if (result.localTrashed) parts.push(`${result.localTrashed} local trash`);
      if (result.remoteTrashed) parts.push(`${result.remoteTrashed} remote trash`);
      if (parts.length === 0) return `${prefix}: up to date (rev ${result.revision})`;
      return `${prefix}: ${parts.join(", ")} (rev ${result.revision})`;
    }

    async function ensureParentDirs(adapter, normFilePath) {
      const lastSlash = normFilePath.lastIndexOf("/");
      if (lastSlash <= 0) return;
      const dirPath = normFilePath.slice(0, lastSlash);
      const segments = dirPath.split("/").filter(Boolean);
      let current = "";
      for (let i = 0; i < segments.length; i++) {
        current = current ? `${current}/${segments[i]}` : segments[i];
        const exists = await adapter.exists(current);
        if (!exists) {
          await adapter.mkdir(current);
        }
      }
    }

    function safeNormalizePath(relPath) {
      const validated = validateSafeRelPath(relPath);
      return typeof normalizePath === "function" ? normalizePath(validated) : validated;
    }

    class BrainDumpSyncSettingTab extends PluginSettingTab {
      constructor(app, plugin) {
        super(app, plugin);
        this.plugin = plugin;
        this.showPassphrase = false;
        this.deviceFlow = null;
      }

      display() {
        const { containerEl } = this;
        containerEl.empty();

        containerEl.createEl("h2", { text: "BrainDump Drive Sync" });

        // Status & Actions card
        const statusCard = containerEl.createDiv({ cls: "bds-status-card" });
        const statusHeader = statusCard.createDiv({ cls: "bds-status-header" });
        statusHeader.createDiv({ cls: "bds-status-title", text: "Sync Status" });

        const pill = statusHeader.createSpan({ cls: "bds-status-pill" });
        if (this.plugin.isSyncing) {
          pill.addClass("is-syncing");
          pill.setText("Syncing");
        } else if (this.plugin.settings.lastError) {
          pill.addClass("is-error");
          pill.setText("Error");
        } else if (!this.plugin.settings.syncEnabled) {
          pill.addClass("is-disabled");
          pill.setText("Disabled");
        } else if (this.plugin.settings.lastSyncAt) {
          pill.addClass("is-ok");
          pill.setText("Synced");
        } else {
          pill.setText("Ready");
        }

        if (this.plugin.settings.lastSyncAt) {
          statusCard.createDiv({
            cls: "bds-status-meta",
            text: `Last sync: ${this.plugin.settings.lastSyncAt}`
          });
        }
        if (this.plugin.settings.lastSyncSummary) {
          statusCard.createDiv({
            cls: "bds-status-meta",
            text: this.plugin.settings.lastSyncSummary
          });
        }
        statusCard.createDiv({
          cls: "bds-status-meta",
          text: `Device ID: ${this.plugin.settings.deviceId}`
        });

        if (this.plugin.settings.lastError) {
          statusCard.createDiv({
            cls: "bds-error-banner",
            text: this.plugin.settings.lastError
          });
        }

        const actionRow = statusCard.createDiv({ cls: "bds-action-row" });
        const syncBtn = actionRow.createEl("button", { text: "Sync now", cls: "bds-btn-primary" });
        syncBtn.addEventListener("click", async () => {
          syncBtn.disabled = true;
          try {
            await this.plugin.triggerSync({ source: "settings", notify: true, force: true });
          } finally {
            syncBtn.disabled = false;
            this.display();
          }
        });

        const dryRunBtn = actionRow.createEl("button", { text: "Dry-run preview", cls: "bds-btn-secondary" });
        dryRunBtn.addEventListener("click", async () => {
          dryRunBtn.disabled = true;
          try {
            await this.plugin.triggerSync({ source: "settings", dryRun: true, notify: true, force: true });
          } finally {
            dryRunBtn.disabled = false;
            this.display();
          }
        });

        // Sync Settings
        containerEl.createEl("h3", { text: "Sync Settings" });

        new Setting(containerEl)
          .setName("Enable sync")
          .setDesc("Sync starts disabled until you configure OAuth and your encryption passphrase on this device.")
          .addToggle((toggle) =>
            toggle.setValue(this.plugin.settings.syncEnabled).onChange(async (value) => {
              this.plugin.settings.syncEnabled = value;
              await this.plugin.saveSettings();
              this.plugin.resetTimers();
              this.display();
            })
          );

        new Setting(containerEl)
          .setName("Remote vault name")
          .setDesc("Subfolder name inside your encrypted Drive root folder.")
          .addText((text) =>
            text
              .setPlaceholder("BrainDump")
              .setValue(this.plugin.settings.vaultName)
              .onChange(async (value) => {
                this.plugin.settings.vaultName = value.trim() || "BrainDump";
                await this.plugin.saveSettings();
              })
          );

        new Setting(containerEl)
          .setName("Root Drive folder")
          .setDesc("Top-level folder created in Google Drive.")
          .addText((text) =>
            text
              .setPlaceholder(DEFAULT_ROOT_FOLDER)
              .setValue(this.plugin.settings.rootFolderName)
              .onChange(async (value) => {
                this.plugin.settings.rootFolderName = value.trim() || DEFAULT_ROOT_FOLDER;
                await this.plugin.saveSettings();
              })
          );

        new Setting(containerEl)
          .setName("Auto-sync interval (minutes)")
          .setDesc("Background sync period while Obsidian is open. Set to 0 to disable periodic polling.")
          .addText((text) =>
            text
              .setPlaceholder("5")
              .setValue(String(this.plugin.settings.autoSyncIntervalMinutes))
              .onChange(async (value) => {
                const parsed = Number(value);
                if (Number.isFinite(parsed) && parsed >= 0) {
                  this.plugin.settings.autoSyncIntervalMinutes = Math.floor(parsed);
                  await this.plugin.saveSettings();
                  this.plugin.resetTimers();
                }
              })
          );

        new Setting(containerEl)
          .setName("Sync on startup")
          .setDesc("Run a silent sync shortly after Obsidian finishes loading.")
          .addToggle((toggle) =>
            toggle.setValue(this.plugin.settings.syncOnStartup).onChange(async (value) => {
              this.plugin.settings.syncOnStartup = value;
              await this.plugin.saveSettings();
            })
          );

        new Setting(containerEl)
          .setName("Extra ignore patterns")
          .setDesc("One glob pattern per line (in addition to defaults like .obsidian/**, .git/**, .trash/**, *.part).")
          .addTextArea((area) => {
            area.inputEl.addClass("bds-textarea");
            area
              .setPlaceholder("archive/**\n*.tmp")
              .setValue(this.plugin.settings.extraIgnores)
              .onChange(async (value) => {
                this.plugin.settings.extraIgnores = value;
                await this.plugin.saveSettings();
              });
          });

        // Google Drive OAuth
        containerEl.createEl("h3", { text: "Google Drive OAuth (Device Flow)" });

        const connected = Boolean(this.plugin.settings.refreshToken);
        const oauthState = containerEl.createDiv({ cls: "bds-note-muted" });
        oauthState.setText(
          connected
            ? "Status: Connected (scope: drive.file)"
            : "Status: Not connected"
        );

        new Setting(containerEl)
          .setName("Client ID")
          .setDesc("Google Cloud OAuth 2.0 Client ID (type: TVs and Limited Input devices).")
          .addText((text) =>
            text
              .setPlaceholder("your-client-id.apps.googleusercontent.com")
              .setValue(this.plugin.settings.clientId)
              .onChange(async (value) => {
                this.plugin.settings.clientId = value.trim();
                await this.plugin.saveSettings();
              })
          );

        new Setting(containerEl)
          .setName("Client Secret")
          .setDesc("Optional if your OAuth client requires a secret during token exchange.")
          .addText((text) => {
            text.inputEl.type = "password";
            text
              .setPlaceholder("Optional client secret")
              .setValue(this.plugin.settings.clientSecret)
              .onChange(async (value) => {
                this.plugin.settings.clientSecret = value.trim();
                await this.plugin.saveSettings();
              });
          });

        const authSetting = new Setting(containerEl)
          .setName("Google account authorization")
          .setDesc("Uses OAuth 2.0 Device Flow so it works cleanly on desktop, iOS, and iPadOS.");

        authSetting.addButton((btn) =>
          btn
            .setButtonText(connected ? "Re-authorize Google" : "Sign in with Google")
            .setCta()
            .onClick(async () => {
              await this.startDeviceFlow();
            })
        );

        if (connected) {
          authSetting.addButton((btn) =>
            btn.setButtonText("Disconnect").onClick(async () => {
              this.cancelDeviceFlow();
              this.plugin.settings.refreshToken = "";
              this.plugin.settings.accessToken = "";
              this.plugin.settings.accessTokenExpiresAt = 0;
              await this.plugin.saveSettings();
              new Notice("BrainDump Drive Sync: disconnected Google Drive.");
              this.display();
            })
          );
        }

        if (this.deviceFlow) {
          this.renderDeviceFlowBox(containerEl);
        }

        // Encryption
        containerEl.createEl("h3", { text: "Encryption" });
        containerEl.createDiv({
          cls: "bds-note-muted",
          text: "Your passphrase encrypts all blobs and the manifest with AES-256-GCM before upload. It is stored locally in plugin data so silent background sync can run automatically."
        });

        new Setting(containerEl)
          .setName("Passphrase")
          .setDesc("Must match across all devices syncing the same remote vault.")
          .addText((text) => {
            text.inputEl.type = this.showPassphrase ? "text" : "password";
            text
              .setPlaceholder("Enter vault encryption passphrase")
              .setValue(this.plugin.settings.passphrase)
              .onChange(async (value) => {
                this.plugin.settings.passphrase = value;
                await this.plugin.saveSettings();
              });
          })
          .addButton((btn) =>
            btn.setButtonText(this.showPassphrase ? "Hide" : "Show").onClick(() => {
              this.showPassphrase = !this.showPassphrase;
              this.display();
            })
          );

        new Setting(containerEl)
          .setName("Verify passphrase")
          .setDesc("Downloads remote vault-meta.json and checks whether this passphrase unlocks it.")
          .addButton((btn) =>
            btn.setButtonText("Verify passphrase").onClick(async () => {
              btn.setDisabled(true);
              try {
                const msg = await this.plugin.verifyPassphrase();
                new Notice(`BrainDump Drive Sync: ${msg}`);
              } catch (err) {
                new Notice(`BrainDump Drive Sync: ${err.message}`);
              } finally {
                btn.setDisabled(false);
              }
            })
          );
      }

      renderDeviceFlowBox(containerEl) {
        const flow = this.deviceFlow;
        const box = containerEl.createDiv({ cls: "bds-device-box" });
        box.createDiv({
          cls: "bds-device-label",
          text: "1. Open the verification URL below and enter this code:"
        });

        const codeRow = box.createDiv({ cls: "bds-device-code-row" });
        codeRow.createDiv({ cls: "bds-device-code", text: flow.userCode });
        const copyBtn = codeRow.createEl("button", { text: "Copy code", cls: "bds-btn-secondary" });
        copyBtn.addEventListener("click", async () => {
          try {
            if (globalThis.navigator && globalThis.navigator.clipboard && globalThis.navigator.clipboard.writeText) {
              await globalThis.navigator.clipboard.writeText(flow.userCode);
              new Notice("Copied verification code.");
            }
          } catch (_err) {
            new Notice("Select the code box to copy manually.");
          }
        });

        const link = box.createEl("a", {
          cls: "bds-device-url",
          text: flow.verificationUrl,
          href: flow.verificationUrl
        });
        link.setAttr("target", "_blank");
        link.setAttr("rel", "noopener noreferrer");

        const statusEl = box.createDiv({ cls: "bds-device-status", text: flow.statusText });
        if (flow.statusKind === "error") statusEl.addClass("is-error");
        if (flow.statusKind === "ok") statusEl.addClass("is-ok");

        const controls = box.createDiv({ cls: "bds-action-row" });
        const cancelBtn = controls.createEl("button", { text: "Cancel", cls: "bds-btn-secondary" });
        cancelBtn.addEventListener("click", () => {
          this.cancelDeviceFlow();
          this.display();
        });
      }

      cancelDeviceFlow() {
        if (this.deviceFlow) {
          this.deviceFlow.cancelled = true;
          if (this.deviceFlow.timer) {
            globalThis.clearTimeout(this.deviceFlow.timer);
            this.deviceFlow.timer = null;
          }
          this.deviceFlow = null;
        }
      }

      async startDeviceFlow() {
        if (!this.plugin.settings.clientId) {
          new Notice("Enter your Google OAuth Client ID first.");
          return;
        }
        this.cancelDeviceFlow();

        try {
          const httpRequest = createObsidianRequestAdapter(requestUrl);
          const code = await requestDeviceCode({
            httpRequest,
            clientId: this.plugin.settings.clientId,
            scope: DRIVE_SCOPE
          });

          const flow = {
            userCode: code.user_code,
            verificationUrl: code.verification_url,
            deviceCode: code.device_code,
            intervalSec: Math.max(2, code.interval || 5),
            expiresAt: Date.now() + (code.expires_in || 1800) * 1000,
            statusText: "Waiting for approval in your browser...",
            statusKind: "pending",
            cancelled: false,
            timer: null
          };
          this.deviceFlow = flow;
          this.display();

          const poll = async () => {
            if (!this.deviceFlow || this.deviceFlow !== flow || flow.cancelled) return;
            if (Date.now() >= flow.expiresAt) {
              flow.statusText = "Device code expired. Start sign-in again.";
              flow.statusKind = "error";
              this.display();
              return;
            }

            try {
              const res = await pollDeviceToken({
                httpRequest,
                clientId: this.plugin.settings.clientId,
                clientSecret: this.plugin.settings.clientSecret,
                deviceCode: flow.deviceCode
              });

              if (flow.cancelled) return;

              if (res.status === "ok") {
                this.plugin.settings.accessToken = res.tokens.accessToken;
                this.plugin.settings.accessTokenExpiresAt = res.tokens.expiresAt;
                if (res.tokens.refreshToken) {
                  this.plugin.settings.refreshToken = res.tokens.refreshToken;
                }
                this.plugin.settings.lastError = "";
                await this.plugin.saveSettings();
                flow.statusText = "Authorized Google Drive successfully.";
                flow.statusKind = "ok";
                new Notice("BrainDump Drive Sync: Google Drive connected.");
                this.deviceFlow = null;
                this.display();
                return;
              }
              if (res.status === "slow_down") {
                flow.intervalSec += 5;
              } else if (res.status === "denied") {
                flow.statusText = "Authorization was denied.";
                flow.statusKind = "error";
                this.display();
                return;
              } else if (res.status === "expired") {
                flow.statusText = "Device code expired. Start sign-in again.";
                flow.statusKind = "error";
                this.display();
                return;
              }
            } catch (err) {
              flow.statusText = `Polling error: ${err.message}`;
              flow.statusKind = "error";
              this.display();
              return;
            }

            flow.timer = globalThis.setTimeout(poll, flow.intervalSec * 1000);
          };

          flow.timer = globalThis.setTimeout(poll, flow.intervalSec * 1000);
        } catch (err) {
          new Notice(`BrainDump Drive Sync: ${err.message}`);
        }
      }

      hide() {
        this.cancelDeviceFlow();
      }
    }

    class BrainDumpSyncPlugin extends Plugin {
      constructor(app, manifest) {
        super(app, manifest);
        this.settings = { ...DEFAULT_SETTINGS };
        this.syncState = { files: {}, lastRevision: 0, lastSyncAt: "" };
        this.isSyncing = false;
        this.syncQueued = false;
        this.applyingRemoteChanges = 0;
        this.debounceTimer = null;
        this.startupTimer = null;
        this.intervalId = null;
        this.statusBarEl = null;
        this.settingTab = null;
      }

      async onload() {
        await this.loadSettings();
        await this.loadSyncState();

        if (typeof this.addRibbonIcon === "function") {
          this.addRibbonIcon("refresh-cw", "BrainDump Drive Sync", () => {
            this.triggerSync({ source: "ribbon", notify: true, force: true });
          });
        }

        if (typeof this.addStatusBarItem === "function") {
          try {
            this.statusBarEl = this.addStatusBarItem();
            if (this.statusBarEl) {
              this.statusBarEl.addClass("bds-status-bar-item");
              this.statusBarEl.addEventListener("click", () => {
                this.triggerSync({ source: "statusbar", notify: true, force: true });
              });
              this.updateStatusBar("idle");
            }
          } catch (_err) {
            this.statusBarEl = null;
          }
        }

        this.registerObsidianProtocolHandler("braindump-sync", async () => {
          if (!this.isConfigured()) {
            new Notice("BrainDump Drive Sync: configure Google Drive and passphrase in settings first.");
            return;
          }
          await this.triggerSync({ source: "protocol", notify: true, force: true });
        });

        this.addCommand({
          id: "sync-now",
          name: "Sync now",
          callback: () => this.triggerSync({ source: "command", notify: true, force: true })
        });

        this.addCommand({
          id: "sync-dry-run",
          name: "Preview sync (dry run)",
          callback: () => this.triggerSync({ source: "command", dryRun: true, notify: true, force: true })
        });

        this.addCommand({
          id: "authorize-drive",
          name: "Authorize Google Drive",
          callback: () => {
            if (this.app && this.app.setting && typeof this.app.setting.open === "function") {
              this.app.setting.open();
              if (typeof this.app.setting.openTabById === "function" && this.manifest && this.manifest.id) {
                this.app.setting.openTabById(this.manifest.id);
              }
            }
            new Notice("Open BrainDump Drive Sync settings to start Google Device Flow sign-in.");
          }
        });

        const onVaultChange = (file) => {
          if (!this.settings.syncEnabled || this.applyingRemoteChanges > 0) return;
          const rel = file && file.path ? file.path : "";
          if (rel && shouldIgnore(rel, this.getIgnorePatterns())) return;
          this.scheduleDebouncedSync();
        };

        this.registerEvent(this.app.vault.on("create", onVaultChange));
        this.registerEvent(this.app.vault.on("modify", onVaultChange));
        this.registerEvent(this.app.vault.on("delete", onVaultChange));
        this.registerEvent(this.app.vault.on("rename", onVaultChange));

        this.settingTab = new BrainDumpSyncSettingTab(this.app, this);
        this.addSettingTab(this.settingTab);

        this.resetTimers();

        if (this.settings.syncEnabled && this.settings.syncOnStartup) {
          this.startupTimer = globalThis.setTimeout(() => {
            this.startupTimer = null;
            this.triggerSync({ source: "startup", notify: false });
          }, 3000);
        }
      }

      onunload() {
        if (this.debounceTimer) {
          globalThis.clearTimeout(this.debounceTimer);
          this.debounceTimer = null;
        }
        if (this.startupTimer) {
          globalThis.clearTimeout(this.startupTimer);
          this.startupTimer = null;
        }
        if (this.intervalId) {
          globalThis.clearInterval(this.intervalId);
          this.intervalId = null;
        }
        if (this.settingTab && typeof this.settingTab.cancelDeviceFlow === "function") {
          this.settingTab.cancelDeviceFlow();
        }
      }

      async loadSettings() {
        const saved = await this.loadData();
        this.settings = Object.assign({}, DEFAULT_SETTINGS, saved || {});
        if (!this.settings.deviceId) {
          this.settings.deviceId = randomUuid().replace(/-/g, "").slice(0, 12);
          await this.saveSettings();
        }
      }

      async saveSettings() {
        await this.saveData(this.settings);
      }

      getStatePath() {
        const dir = this.manifest && this.manifest.dir ? this.manifest.dir : ".obsidian/plugins/braindump-drive-sync";
        return typeof normalizePath === "function"
          ? normalizePath(`${dir}/sync-state.json`)
          : `${dir}/sync-state.json`;
      }

      async loadSyncState() {
        const adapter = this.app && this.app.vault && this.app.vault.adapter;
        if (!adapter) return;
        try {
          const statePath = this.getStatePath();
          if (await adapter.exists(statePath)) {
            const raw = await adapter.read(statePath);
            const parsed = JSON.parse(raw);
            if (parsed && typeof parsed === "object") {
              this.syncState = parsed;
            }
          }
        } catch (_err) {
          this.syncState = { files: {}, lastRevision: 0, lastSyncAt: "" };
        }
      }

      async saveSyncState(nextState) {
        this.syncState = nextState;
        const adapter = this.app && this.app.vault && this.app.vault.adapter;
        if (!adapter) return;
        const statePath = this.getStatePath();
        await ensureParentDirs(adapter, statePath);
        await adapter.write(statePath, JSON.stringify(nextState, null, 2));
      }

      getIgnorePatterns() {
        return DEFAULT_IGNORES.concat(parseExtraIgnores(this.settings.extraIgnores));
      }

      isConfigured() {
        return Boolean(
          this.settings.clientId &&
            this.settings.refreshToken &&
            this.settings.passphrase &&
            this.settings.vaultName
        );
      }

      resetTimers() {
        if (this.intervalId) {
          globalThis.clearInterval(this.intervalId);
          this.intervalId = null;
        }
        const mins = Number(this.settings.autoSyncIntervalMinutes) || 0;
        if (this.settings.syncEnabled && mins > 0) {
          this.intervalId = globalThis.setInterval(() => {
            this.triggerSync({ source: "interval", notify: false });
          }, mins * 60 * 1000);
          if (typeof this.registerInterval === "function") {
            this.registerInterval(this.intervalId);
          }
        }
      }

      scheduleDebouncedSync() {
        if (this.debounceTimer) {
          globalThis.clearTimeout(this.debounceTimer);
        }
        const delayMs = Math.max(2, Number(this.settings.debounceSeconds) || 10) * 1000;
        this.debounceTimer = globalThis.setTimeout(() => {
          this.debounceTimer = null;
          this.triggerSync({ source: "debounce", notify: false });
        }, delayMs);
      }

      updateStatusBar(state, detail) {
        if (!this.statusBarEl) return;
        if (state === "syncing") {
          this.statusBarEl.setText("BDS: syncing...");
        } else if (state === "error") {
          this.statusBarEl.setText("BDS: error");
        } else if (!this.settings.syncEnabled) {
          this.statusBarEl.setText("BDS: off");
        } else {
          this.statusBarEl.setText(detail ? `BDS: ${detail}` : "BDS: idle");
        }
      }

      createDriveClient() {
        const httpRequest = createObsidianRequestAdapter(requestUrl);
        const refresh = async () => {
          const refreshed = await refreshAccessToken({
            httpRequest,
            clientId: this.settings.clientId,
            clientSecret: this.settings.clientSecret,
            refreshToken: this.settings.refreshToken
          });
          this.settings.accessToken = refreshed.accessToken;
          this.settings.accessTokenExpiresAt = refreshed.expiresAt;
          await this.saveSettings();
          return refreshed.accessToken;
        };
        const getAccessToken = async () => {
          if (
            this.settings.accessToken &&
            Number(this.settings.accessTokenExpiresAt) > Date.now() + 60000
          ) {
            return this.settings.accessToken;
          }
          return refresh();
        };
        return new DriveClient({
          httpRequest,
          getAccessToken,
          onAuthRefresh: refresh
        });
      }

      createVaultAdapter() {
        const vault = this.app.vault;
        const adapter = vault.adapter;
        const plugin = this;
        const ignores = this.getIgnorePatterns();

        const listRecursive = async (dir, results) => {
          const listing = await adapter.list(dir);
          const files = Array.isArray(listing.files) ? listing.files : [];
          const folders = Array.isArray(listing.folders) ? listing.folders : [];

          for (let i = 0; i < files.length; i++) {
            const rawPath = String(files[i]).replace(/\\/g, "/").replace(/^\/+/, "");
            if (shouldIgnore(rawPath, ignores)) continue;
            const stat = await adapter.stat(rawPath);
            results.push({
              path: rawPath,
              mtime: stat && stat.mtime ? stat.mtime : Date.now(),
              size: stat && typeof stat.size === "number" ? stat.size : 0
            });
          }

          for (let i = 0; i < folders.length; i++) {
            const rawFolder = String(folders[i]).replace(/\\/g, "/").replace(/^\/+/, "");
            const segments = rawFolder.split("/");
            const base = segments[segments.length - 1];
            if (SKIP_DIRS_EARLY.has(base) || shouldIgnore(`${rawFolder}/__probe__`, ignores)) {
              continue;
            }
            await listRecursive(rawFolder, results);
          }
        };

        return {
          async listFiles() {
            if (typeof adapter.list === "function") {
              const out = [];
              await listRecursive("", out);
              return out;
            }
            const files = vault.getFiles();
            return files.map((f) => ({
              path: String(f.path).replace(/\\/g, "/"),
              mtime: f.stat && f.stat.mtime ? f.stat.mtime : Date.now(),
              size: f.stat && typeof f.stat.size === "number" ? f.stat.size : 0
            }));
          },

          async readBytes(relPath) {
            const norm = safeNormalizePath(relPath);
            const buf = await adapter.readBinary(norm);
            return new Uint8Array(buf);
          },

          async writeBytes(relPath, uint8) {
            const norm = safeNormalizePath(relPath);
            plugin.applyingRemoteChanges++;
            try {
              await ensureParentDirs(adapter, norm);
              await adapter.writeBinary(norm, toCleanArrayBuffer(uint8));
            } finally {
              plugin.applyingRemoteChanges--;
            }
          },

          async trashFile(relPath) {
            const norm = safeNormalizePath(relPath);
            plugin.applyingRemoteChanges++;
            try {
              const existing =
                typeof vault.getAbstractFileByPath === "function"
                  ? vault.getAbstractFileByPath(norm)
                  : null;
              if (existing && typeof vault.trash === "function") {
                await vault.trash(existing, false);
                return;
              }
              if (typeof adapter.trashLocal === "function") {
                await adapter.trashLocal(norm);
                return;
              }
              const bytes = await adapter.readBinary(norm);
              const trashTarget = safeNormalizePath(`.trash/${norm}`);
              await ensureParentDirs(adapter, trashTarget);
              let finalTarget = trashTarget;
              if (await adapter.exists(finalTarget)) {
                const dot = trashTarget.lastIndexOf(".");
                const stem = dot > trashTarget.lastIndexOf("/") ? trashTarget.slice(0, dot) : trashTarget;
                const ext = dot > trashTarget.lastIndexOf("/") ? trashTarget.slice(dot) : "";
                finalTarget = `${stem}-${Date.now()}${ext}`;
              }
              await adapter.writeBinary(finalTarget, bytes);
              await adapter.remove(norm);
            } finally {
              plugin.applyingRemoteChanges--;
            }
          },

          async exists(relPath) {
            const norm = safeNormalizePath(relPath);
            return adapter.exists(norm);
          }
        };
      }

      async verifyPassphrase() {
        if (!this.settings.clientId || !this.settings.refreshToken) {
          throw new Error("Connect Google Drive first.");
        }
        if (!this.settings.passphrase) {
          throw new Error("Enter a passphrase first.");
        }
        const drive = this.createDriveClient();
        const rootFolder = await drive.findFile(
          this.settings.rootFolderName || DEFAULT_ROOT_FOLDER,
          undefined,
          FOLDER_MIME
        );
        if (!rootFolder) {
          return "No remote vault exists yet; this passphrase will initialize it on first sync.";
        }
        const vaultFolder = await drive.findFile(this.settings.vaultName, rootFolder.id, FOLDER_MIME);
        if (!vaultFolder) {
          return "No remote vault exists yet; this passphrase will initialize it on first sync.";
        }
        const metaFile = await drive.findFile(VAULT_META_NAME, vaultFolder.id);
        if (!metaFile) {
          return "Remote vault metadata does not exist yet; it will be created on first sync.";
        }
        const bytes = await drive.downloadFileBytes(metaFile.id);
        const meta = JSON.parse(new TextDecoder().decode(bytes));
        await unlockVaultMeta(this.settings.passphrase, meta);
        return "Passphrase verified against remote vault metadata.";
      }

      async triggerSync({ source = "manual", dryRun = false, notify = false, force = false } = {}) {
        if (!force && !this.settings.syncEnabled) {
          return null;
        }
        if (!this.isConfigured()) {
          const msg = "Configure Google Drive OAuth and passphrase before syncing.";
          this.settings.lastError = msg;
          await this.saveSettings();
          this.updateStatusBar("error");
          if (notify) new Notice(`BrainDump Drive Sync: ${msg}`);
          return null;
        }
        if (this.isSyncing) {
          if (!dryRun) {
            this.syncQueued = true;
          } else if (notify) {
            new Notice("BrainDump Drive Sync: a sync is already in progress.");
          }
          return null;
        }

        this.isSyncing = true;
        this.updateStatusBar("syncing");
        let result = null;

        try {
          const drive = this.createDriveClient();
          const vaultAdapter = this.createVaultAdapter();
          result = await runSync({
            vaultAdapter,
            drive,
            passphrase: this.settings.passphrase,
            vaultName: this.settings.vaultName,
            rootFolderName: this.settings.rootFolderName || DEFAULT_ROOT_FOLDER,
            deviceId: this.settings.deviceId,
            state: this.syncState,
            ignorePatterns: this.getIgnorePatterns(),
            dryRun,
            logger: () => {}
          });

          const summary = summarizeSyncResult(result);
          this.settings.lastSyncSummary = summary;
          this.settings.lastError = "";
          if (!dryRun) {
            this.settings.lastSyncAt = result.nextState.lastSyncAt || new Date().toISOString();
            await this.saveSyncState(result.nextState);
          }
          await this.saveSettings();
          this.updateStatusBar("idle", dryRun ? "preview ok" : "ok");
          if (notify || source === "protocol") {
            new Notice(`BrainDump Drive Sync — ${summary}`);
          }
        } catch (err) {
          const message = err && err.message ? err.message : String(err);
          this.settings.lastError = message;
          await this.saveSettings();
          this.updateStatusBar("error");
          if (notify || source === "protocol") {
            new Notice(`BrainDump Drive Sync error: ${message}`);
          }
        } finally {
          this.isSyncing = false;
          if (this.syncQueued && !dryRun) {
            this.syncQueued = false;
            globalThis.setTimeout(() => {
              this.triggerSync({ source: "queued", notify: false });
            }, 500);
          }
        }

        return result;
      }
    }

    module.exports = BrainDumpSyncPlugin;
  }
};

const __cache = {};
function __require(id) {
  if (Object.prototype.hasOwnProperty.call(__cache, id)) {
    return __cache[id].exports;
  }
  const factory = __modules[id];
  if (!factory) {
    throw new Error("Unknown bundled module: " + id);
  }
  const mod = { exports: {} };
  __cache[id] = mod;
  factory(mod, mod.exports, __require);
  return mod.exports;
}

module.exports = __require("./plugin.js");
