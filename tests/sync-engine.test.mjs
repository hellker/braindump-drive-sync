import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "..", "src", "cli.js");
const cryptoMod = require("../src/crypto.js");
const driveMod = require("../src/drive.js");
const syncMod = require("../src/sync-engine.js");
const cliMod = require("../src/cli.js");

const {
  DEVICE_CODE_URL,
  TOKEN_URL,
  DRIVE_API,
  DRIVE_UPLOAD_API,
  FOLDER_MIME,
  DriveClient,
  requestDeviceCode,
  pollDeviceToken,
  refreshAccessToken
} = driveMod;

const {
  DEFAULT_IGNORES,
  MANIFEST_NAME,
  BLOBS_FOLDER_NAME,
  VAULT_META_NAME,
  shouldIgnore,
  validateSafeRelPath,
  conflictPath,
  runSync
} = syncMod;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function toUint8(body) {
  if (!body) return new Uint8Array(0);
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (typeof body === "string") return textEncoder.encode(body);
  throw new TypeError("Unsupported body type");
}

function makeResponse({ status = 200, headers = {}, bodyBytes = new Uint8Array(0), json = undefined }) {
  const bytes =
    json !== undefined ? textEncoder.encode(JSON.stringify(json)) : toUint8(bodyBytes);
  const normHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    normHeaders[k.toLowerCase()] = String(v);
  }
  if (json !== undefined && !normHeaders["content-type"]) {
    normHeaders["content-type"] = "application/json";
  }
  const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
  return {
    status,
    headers: normHeaders,
    arrayBuffer: ab,
    get text() {
      return textDecoder.decode(bytes);
    },
    get json() {
      try {
        return JSON.parse(textDecoder.decode(bytes));
      } catch (_err) {
        return null;
      }
    }
  };
}

function findSequence(haystack, needle, start = 0) {
  outer: for (let i = start; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function parseMultipart(bodyBytes, contentType) {
  const match = /boundary=([^\s;]+)/i.exec(contentType || "");
  assert.ok(match, "multipart boundary must be present");
  const boundary = match[1];
  const raw = toUint8(bodyBytes);
  const sep = textEncoder.encode(`--${boundary}`);
  const headerEndMarker = textEncoder.encode("\r\n\r\n");

  const first = findSequence(raw, sep, 0);
  const second = findSequence(raw, sep, first + sep.length);
  const third = findSequence(raw, sep, second + sep.length);
  assert.ok(first >= 0 && second > first && third > second, "multipart sections must exist");

  const metaStart = findSequence(raw, headerEndMarker, first) + headerEndMarker.length;
  const metaJson = JSON.parse(textDecoder.decode(raw.slice(metaStart, second - 2)));

  const fileStart = findSequence(raw, headerEndMarker, second) + headerEndMarker.length;
  const fileBytes = raw.slice(fileStart, third - 2);
  return { metadata: metaJson, fileBytes };
}

function unescapeDriveValue(v) {
  return v.replace(/\\'/g, "'").replace(/\\\\/g, "\\");
}

function createMockDriveServer() {
  const files = new Map();
  const sessions = new Map();
  const mutations = [];
  let idCounter = 1;
  let versionCounter = 1;
  let devicePollQueue = [];
  let fail401Count = 0;
  let fail503Count = 0;
  let validToken = "token-1";
  let onBeforeManifestCommit = null;
  let pageSizeOverride = null;

  function makeMeta(rec, extra = {}) {
    return {
      id: rec.id,
      name: rec.name,
      mimeType: rec.mimeType,
      size: String(rec.bytes.byteLength),
      modifiedTime: rec.modifiedTime,
      version: String(rec.version),
      trashed: rec.trashed,
      ...extra
    };
  }

  function createOrUpdate(fileId, meta, bytes, method) {
    let rec;
    if (fileId) {
      rec = files.get(fileId);
      if (!rec) return null;
      if (meta.name) rec.name = meta.name;
      rec.bytes = bytes.slice();
      rec.version = ++versionCounter;
      rec.modifiedTime = new Date(Date.UTC(2027, 0, 1, 0, 0, rec.version)).toISOString();
    } else {
      const id = `file-${idCounter++}`;
      rec = {
        id,
        name: meta.name,
        mimeType: meta.mimeType || "application/octet-stream",
        parents: Array.isArray(meta.parents) ? meta.parents.slice() : [],
        trashed: false,
        bytes: bytes.slice(),
        version: ++versionCounter,
        modifiedTime: new Date(Date.UTC(2027, 0, 1, 0, 0, versionCounter)).toISOString()
      };
      files.set(id, rec);
    }
    mutations.push({ method, kind: rec.mimeType === FOLDER_MIME ? "folder" : "file", id: rec.id, name: rec.name });
    return rec;
  }

  function matchQuery(rec, q) {
    if (!q) return true;
    if (q.includes("trashed = false") && rec.trashed) return false;
    const nameMatch = /name = '((?:\\.|[^'\\])*)'/.exec(q);
    if (nameMatch && rec.name !== unescapeDriveValue(nameMatch[1])) return false;
    const parentMatch = /'((?:\\.|[^'\\])*)' in parents/.exec(q);
    if (parentMatch && !rec.parents.includes(unescapeDriveValue(parentMatch[1]))) return false;
    const mimeMatch = /mimeType = '((?:\\.|[^'\\])*)'/.exec(q);
    if (mimeMatch && rec.mimeType !== unescapeDriveValue(mimeMatch[1])) return false;
    return true;
  }

  async function httpRequest({ url, method = "GET", headers = {}, body }) {
    const parsedUrl = new URL(url);

    // OAuth Device Code endpoint
    if (url === DEVICE_CODE_URL && method === "POST") {
      return makeResponse({
        json: {
          device_code: "dev-code-123",
          user_code: "ABCD-EFGH",
          verification_url: "https://www.google.com/device",
          expires_in: 1800,
          interval: 5
        }
      });
    }

    // OAuth Token endpoint
    if (url === TOKEN_URL && method === "POST") {
      const sp = new URLSearchParams(String(body || ""));
      const grant = sp.get("grant_type");
      if (grant === "urn:ietf:params:oauth:grant-type:device_code") {
        const next = devicePollQueue.shift() || { status: 200, json: { access_token: "tok-dev", refresh_token: "ref-dev", expires_in: 3600 } };
        return makeResponse(next);
      }
      if (grant === "refresh_token") {
        if (sp.get("refresh_token") === "valid-refresh") {
          validToken = `token-${idCounter++}`;
          return makeResponse({
            json: {
              access_token: validToken,
              expires_in: 3600,
              scope: "https://www.googleapis.com/auth/drive.file",
              token_type: "Bearer"
            }
          });
        }
        return makeResponse({ status: 400, json: { error: "invalid_grant", error_description: "Token revoked" } });
      }
    }

    // Fault injection on Drive API requests
    if (url.startsWith(DRIVE_API) || url.startsWith(DRIVE_UPLOAD_API) || url.startsWith("https://mock-upload.local/")) {
      if (fail401Count > 0) {
        fail401Count--;
        return makeResponse({ status: 401, json: { error: { message: "Invalid Credentials" } } });
      }
      if (fail503Count > 0) {
        fail503Count--;
        return makeResponse({ status: 503, json: { error: { message: "Backend Error" } } });
      }
    }

    // Resumable chunk PUT
    if (url.startsWith("https://mock-upload.local/session/")) {
      const sessionId = url.split("/").pop();
      const session = sessions.get(sessionId);
      assert.ok(session, "resumable session must exist");
      const chunk = toUint8(body);
      const rangeHeader = headers["Content-Range"] || headers["content-range"] || "";
      const match = /bytes (\d+)-(\d+)\/(\d+)/i.exec(rangeHeader);
      assert.ok(match, "Content-Range header required");
      const start = Number(match[1]);
      const end = Number(match[2]);
      const total = Number(match[3]);
      if (!session.buffer) {
        session.buffer = new Uint8Array(total);
      }
      session.buffer.set(chunk, start);
      if (end + 1 < total) {
        return makeResponse({
          status: 308,
          headers: { Range: `bytes=0-${end}` }
        });
      }
      const rec = createOrUpdate(session.fileId, session.metadata, session.buffer, session.fileId ? "PATCH" : "POST");
      sessions.delete(sessionId);
      return makeResponse({ json: makeMeta(rec) });
    }

    // Upload endpoint (multipart or resumable init)
    if (url.startsWith(`${DRIVE_UPLOAD_API}/files`)) {
      const uploadType = parsedUrl.searchParams.get("uploadType");
      const idPart = parsedUrl.pathname.replace(/^\/upload\/drive\/v3\/files\/?/, "");
      const fileId = idPart || null;

      if (uploadType === "multipart") {
        const contentType = headers["Content-Type"] || headers["content-type"];
        const { metadata, fileBytes } = parseMultipart(body, contentType);
        const rec = createOrUpdate(fileId, metadata, fileBytes, method);
        if (!rec) return makeResponse({ status: 404, json: { error: { message: "Not found" } } });
        return makeResponse({ json: makeMeta(rec) });
      }

      if (uploadType === "resumable") {
        const metadata = JSON.parse(String(body || "{}"));
        const sessionId = `sess-${idCounter++}`;
        sessions.set(sessionId, { fileId, metadata, buffer: null });
        return makeResponse({
          status: 200,
          headers: { Location: `https://mock-upload.local/session/${sessionId}` }
        });
      }
    }

    // Drive v3 API files list / create
    if (parsedUrl.pathname === "/drive/v3/files" && method === "GET") {
      const q = parsedUrl.searchParams.get("q") || "";
      if (onBeforeManifestCommit && q.includes(`name = '${MANIFEST_NAME}'`)) {
        const hook = onBeforeManifestCommit;
        onBeforeManifestCommit = null;
        await hook();
      }
      const allMatched = Array.from(files.values()).filter((rec) => matchQuery(rec, q));
      const limit = pageSizeOverride || Number(parsedUrl.searchParams.get("pageSize")) || 100;
      const offset = Number(parsedUrl.searchParams.get("pageToken")) || 0;
      const slice = allMatched.slice(offset, offset + limit);
      const nextOffset = offset + slice.length;
      const payload = { files: slice.map((r) => makeMeta(r)) };
      if (nextOffset < allMatched.length) {
        payload.nextPageToken = String(nextOffset);
      }
      return makeResponse({ json: payload });
    }

    if (parsedUrl.pathname === "/drive/v3/files" && method === "POST") {
      const meta = JSON.parse(String(body || "{}"));
      const rec = createOrUpdate(null, meta, new Uint8Array(0), "POST");
      return makeResponse({ json: makeMeta(rec) });
    }

    // Drive v3 file metadata / download / trash
    if (parsedUrl.pathname.startsWith("/drive/v3/files/")) {
      const fileId = decodeURIComponent(parsedUrl.pathname.slice("/drive/v3/files/".length));
      const rec = files.get(fileId);
      if (!rec) {
        return makeResponse({ status: 404, json: { error: { message: "File not found" } } });
      }
      if (method === "GET" && parsedUrl.searchParams.get("alt") === "media") {
        return makeResponse({ bodyBytes: rec.bytes });
      }
      if (method === "GET") {
        return makeResponse({ json: makeMeta(rec) });
      }
      if (method === "PATCH") {
        const patch = JSON.parse(String(body || "{}"));
        if (patch.trashed !== undefined) {
          rec.trashed = Boolean(patch.trashed);
          rec.version = ++versionCounter;
          rec.modifiedTime = new Date(Date.UTC(2027, 0, 1, 0, 0, rec.version)).toISOString();
          mutations.push({ method: "PATCH", kind: "trash", id: rec.id, name: rec.name });
        }
        return makeResponse({ json: makeMeta(rec) });
      }
    }

    throw new Error(`Unhandled mock Drive request: ${method} ${url}`);
  }

  return {
    httpRequest,
    files,
    mutations,
    setDevicePollQueue(q) {
      devicePollQueue = q.slice();
    },
    inject401(n) {
      fail401Count = n;
    },
    inject503(n) {
      fail503Count = n;
    },
    setOnBeforeManifestCommit(fn) {
      onBeforeManifestCommit = fn;
    },
    setPageSizeOverride(n) {
      pageSizeOverride = n;
    },
    getValidToken() {
      return validToken;
    },
    listNames() {
      return Array.from(files.values()).filter((f) => !f.trashed).map((f) => f.name);
    }
  };
}

function createMemoryVault(initial = {}) {
  const files = new Map();
  const trashed = new Map();
  let clock = Date.UTC(2027, 0, 1, 12, 0, 0);

  for (const [p, content] of Object.entries(initial)) {
    const bytes = content instanceof Uint8Array ? content.slice() : textEncoder.encode(String(content));
    files.set(p, { bytes, mtime: clock++ });
  }

  return {
    files,
    trashed,
    setText(p, text) {
      files.set(p, { bytes: textEncoder.encode(text), mtime: clock++ });
    },
    getText(p) {
      const rec = files.get(p);
      return rec ? textDecoder.decode(rec.bytes) : null;
    },
    adapter: {
      async listFiles() {
        return Array.from(files.entries()).map(([p, rec]) => ({
          path: p,
          mtime: rec.mtime,
          size: rec.bytes.byteLength
        }));
      },
      async readBytes(p) {
        const rec = files.get(p);
        if (!rec) throw new Error(`Missing local file: ${p}`);
        return rec.bytes.slice();
      },
      async writeBytes(p, bytes, mtime) {
        files.set(p, { bytes: bytes.slice(), mtime: mtime || clock++ });
      },
      async trashFile(p) {
        const rec = files.get(p);
        if (rec) {
          trashed.set(p, rec.bytes.slice());
          files.delete(p);
        }
      },
      async exists(p) {
        return files.has(p);
      }
    }
  };
}

test("OAuth Device Flow, token refresh, 401/503 retries, pagination, and query escaping", async () => {
  const server = createMockDriveServer();

  const dev = await requestDeviceCode({
    httpRequest: server.httpRequest,
    clientId: "mock-client-id"
  });
  assert.equal(dev.user_code, "ABCD-EFGH");

  server.setDevicePollQueue([
    { status: 400, json: { error: "authorization_pending" } },
    { status: 400, json: { error: "slow_down" } },
    { status: 200, json: { access_token: "acc-1", refresh_token: "ref-1", expires_in: 3600 } }
  ]);

  assert.deepEqual(
    await pollDeviceToken({ httpRequest: server.httpRequest, clientId: "mock-client-id", deviceCode: dev.device_code }),
    { status: "pending" }
  );
  assert.deepEqual(
    await pollDeviceToken({ httpRequest: server.httpRequest, clientId: "mock-client-id", deviceCode: dev.device_code }),
    { status: "slow_down" }
  );
  const ok = await pollDeviceToken({ httpRequest: server.httpRequest, clientId: "mock-client-id", deviceCode: dev.device_code });
  assert.equal(ok.status, "ok");
  assert.equal(ok.tokens.refreshToken, "ref-1");

  server.setDevicePollQueue([{ status: 400, json: { error: "expired_token" } }]);
  assert.deepEqual(
    await pollDeviceToken({ httpRequest: server.httpRequest, clientId: "mock-client-id", deviceCode: dev.device_code }),
    { status: "expired" }
  );

  server.setDevicePollQueue([{ status: 400, json: { error: "access_denied" } }]);
  assert.deepEqual(
    await pollDeviceToken({ httpRequest: server.httpRequest, clientId: "mock-client-id", deviceCode: dev.device_code }),
    { status: "denied" }
  );

  let refreshedCount = 0;
  let currentToken = "stale-token";
  const drive = new DriveClient({
    httpRequest: server.httpRequest,
    getAccessToken: async () => currentToken,
    refreshAccessToken: async () => {
      refreshedCount++;
      const res = await refreshAccessToken({
        httpRequest: server.httpRequest,
        clientId: "mock-client-id",
        refreshToken: "valid-refresh"
      });
      currentToken = res.accessToken;
      return res.accessToken;
    },
    retryDelaysMs: [1, 1]
  });

  server.inject401(1);
  server.inject503(1);
  const folderId = await drive.ensureFolder("O'Brien \\ Vault");
  assert.equal(refreshedCount, 1);

  // Verify escaping on lookup with single quote and backslash
  const found = await drive.findFile("O'Brien \\ Vault", undefined, FOLDER_MIME);
  assert.ok(found);
  assert.equal(found.id, folderId);

  // Verify pagination in listChildren
  for (let i = 0; i < 5; i++) {
    await drive.uploadFileBytes({
      name: `blob-${i}.enc`,
      parentId: folderId,
      bytes: textEncoder.encode(`data-${i}`)
    });
  }
  server.setPageSizeOverride(2);
  const children = await drive.listChildren(folderId);
  assert.equal(children.length, 5);
});

test("Bootstrap upload from Device A to opaque Drive blobs, pull onto empty Device B", async () => {
  const server = createMockDriveServer();
  const drive = new DriveClient({
    httpRequest: server.httpRequest,
    getAccessToken: async () => "token-ok",
    retryDelaysMs: [1, 1]
  });

  const devA = createMemoryVault({
    "00 Inbox/secret-idea.md": "My private idea",
    "notes/hello.md": "Hello from A",
    ".git/HEAD": "ref: refs/heads/main",
    ".obsidian/app.json": "{}",
    ".stversions/old.md": "stale",
    "00 Inbox/voice.m4a.part": "partial"
  });
  const devB = createMemoryVault();

  const resA = await runSync({
    vaultAdapter: devA.adapter,
    drive,
    passphrase: "strong-test-passphrase",
    vaultName: "TestVault",
    deviceId: "devA",
    state: {}
  });

  assert.equal(resA.ok, true);
  assert.equal(resA.vaultMetaCreated, true);
  assert.equal(resA.uploaded, 2);
  assert.equal(resA.downloaded, 0);
  assert.equal(resA.revision, 1);

  // Ensure Drive contains zero plaintext note titles or folder names
  const remoteNames = server.listNames();
  assert.ok(remoteNames.includes(VAULT_META_NAME));
  assert.ok(remoteNames.includes(MANIFEST_NAME));
  assert.ok(remoteNames.includes(BLOBS_FOLDER_NAME));
  for (const name of remoteNames) {
    assert.ok(!name.includes("secret-idea"), `leaked note name: ${name}`);
    assert.ok(!name.includes("hello"), `leaked note name: ${name}`);
  }

  const resB = await runSync({
    vaultAdapter: devB.adapter,
    drive,
    passphrase: "strong-test-passphrase",
    vaultName: "TestVault",
    deviceId: "devB",
    state: {}
  });

  assert.equal(resB.ok, true);
  assert.equal(resB.downloaded, 2);
  assert.equal(devB.getText("00 Inbox/secret-idea.md"), "My private idea");
  assert.equal(devB.getText("notes/hello.md"), "Hello from A");
  assert.equal(devB.getText(".git/HEAD"), null);
  assert.equal(devB.getText(".obsidian/app.json"), null);
  assert.equal(devB.getText("00 Inbox/voice.m4a.part"), null);
});

test("Three-way sync: convergence, conflict preservation, edit-vs-delete, remote-delete trash, and trash ordering", async () => {
  const server = createMockDriveServer();
  const drive = new DriveClient({
    httpRequest: server.httpRequest,
    getAccessToken: async () => "token-ok",
    retryDelaysMs: [1, 1]
  });

  const devA = createMemoryVault({
    "shared.md": "v1",
    "edit-vs-del.md": "base",
    "del-vs-edit.md": "base",
    "to-trash.md": "base",
    "replace-me.md": "old"
  });
  let stateA = (await runSync({ vaultAdapter: devA.adapter, drive, passphrase: "pw", vaultName: "V", deviceId: "devA", state: {} })).nextState;

  const devB = createMemoryVault();
  let stateB = (await runSync({ vaultAdapter: devB.adapter, drive, passphrase: "pw", vaultName: "V", deviceId: "devB", state: {} })).nextState;

  // Device A edits, deletes, and both add identical file
  devA.setText("shared.md", "from-A");
  devA.files.delete("edit-vs-del.md");
  devA.setText("del-vs-edit.md", "edited-by-A");
  devA.files.delete("to-trash.md");
  devA.setText("replace-me.md", "new-from-A");
  devA.setText("same-both.md", "identical");

  server.mutations.length = 0;
  const resA2 = await runSync({ vaultAdapter: devA.adapter, drive, passphrase: "pw", vaultName: "V", deviceId: "devA", state: stateA });
  stateA = resA2.nextState;

  // Verify old remote blobs are trashed ONLY AFTER manifest.enc commit!
  const manifestCommitIdx = server.mutations.findIndex((m) => m.name === MANIFEST_NAME);
  const firstTrashIdx = server.mutations.findIndex((m) => m.kind === "trash");
  assert.ok(manifestCommitIdx >= 0, "manifest commit mutation must exist");
  assert.ok(firstTrashIdx > manifestCommitIdx, "remote blob trash must happen AFTER manifest commit");

  // Device B makes conflicting/overlapping offline edits
  devB.setText("shared.md", "from-B");
  devB.setText("edit-vs-del.md", "edited-by-B");
  devB.files.delete("del-vs-edit.md");
  devB.setText("same-both.md", "identical");

  const resB2 = await runSync({ vaultAdapter: devB.adapter, drive, passphrase: "pw", vaultName: "V", deviceId: "devB", state: stateB });
  stateB = resB2.nextState;

  assert.equal(resB2.conflicts, 1);
  // shared.md on B has remote version ("from-A"), and conflict copy has B's edit ("from-B")
  assert.equal(devB.getText("shared.md"), "from-A");
  const conflictAction = resB2.actions.find((a) => a.type === "conflict" && a.path === "shared.md");
  assert.ok(conflictAction);
  assert.match(conflictAction.conflictPath, /^shared \(conflict \d{4}-\d{2}-\d{2}-\d{6} devB\)\.md$/);
  assert.equal(devB.getText(conflictAction.conflictPath), "from-B");

  // Edit wins over delete both ways
  assert.equal(devB.getText("edit-vs-del.md"), "edited-by-B");
  assert.equal(devB.getText("del-vs-edit.md"), "edited-by-A");

  // Remote delete moves unchanged local file to .trash/
  assert.equal(devB.getText("to-trash.md"), null);
  assert.ok(devB.trashed.has("to-trash.md"));

  // Identical concurrent add converges with zero conflicts
  assert.equal(devB.getText("same-both.md"), "identical");
  assert.equal(devB.getText("replace-me.md"), "new-from-A");

  // Device A pulls again and gets B's conflict copy + B's edit-vs-del winner
  const resA3 = await runSync({ vaultAdapter: devA.adapter, drive, passphrase: "pw", vaultName: "V", deviceId: "devA", state: stateA });
  assert.equal(devA.getText(conflictAction.conflictPath), "from-B");
  assert.equal(devA.getText("edit-vs-del.md"), "edited-by-B");
  assert.equal(resA3.conflicts, 0);
});

test("Ignore globs, conflictPath sanitization, and path traversal rejection", async () => {
  const ignoredSamples = [
    ".git/HEAD",
    ".obsidian/plugins/x/main.js",
    ".trash/old.md",
    ".stfolder/marker",
    ".stversions/a~20270101.md",
    ".DS_Store",
    "sub/Thumbs.db",
    "audio/clip.m4a.part",
    "dl/file.crdownload",
    "docs/~$report.docx",
    "docs/.~lock.note.odt#",
    "notes/.braindump-sync-tmp-123"
  ];
  for (const sample of ignoredSamples) {
    assert.equal(shouldIgnore(sample, DEFAULT_IGNORES), true, `expected ignored: ${sample}`);
  }
  assert.equal(shouldIgnore("00 Inbox/note.md", DEFAULT_IGNORES), false);

  assert.equal(
    conflictPath("00 Inbox/note.md", "dev/1 @#$%^!abcdefgh", new Date("2027-01-01T02:30:00Z")),
    "00 Inbox/note (conflict 2027-01-01-023000 dev1abcdefgh).md"
  );

  assert.throws(() => validateSafeRelPath("../evil.md"), /Unsafe/);
  assert.throws(() => validateSafeRelPath("/abs/evil.md"), /Unsafe/);
  assert.throws(() => validateSafeRelPath("dir/../../evil.md"), /Unsafe/);
  assert.throws(() => validateSafeRelPath("a\\..\\evil.md"), /Unsafe/);

  // Inject malicious traversal path into remote manifest and confirm runSync rejects it!
  const server = createMockDriveServer();
  const drive = new DriveClient({
    httpRequest: server.httpRequest,
    getAccessToken: async () => "token-ok"
  });
  const rootId = await drive.ensureFolder("BrainDump-Encrypted");
  const vaultId = await drive.ensureFolder("SecVault", rootId);
  await drive.ensureFolder(BLOBS_FOLDER_NAME, vaultId);
  const { meta, key } = await cryptoMod.createVaultMeta("sec-pw", 1000);
  await drive.uploadFileBytes({
    name: VAULT_META_NAME,
    parentId: vaultId,
    bytes: textEncoder.encode(JSON.stringify(meta)),
    mimeType: "application/json"
  });
  const evilManifest = await cryptoMod.encryptText(
    JSON.stringify({
      version: 1,
      revision: 1,
      updatedAt: new Date().toISOString(),
      entries: {
        "../evil.md": { blobId: "fake", sha256: "abc", mtime: 1, size: 1 }
      }
    }),
    key,
    cryptoMod.AAD_MANIFEST
  );
  await drive.uploadFileBytes({
    name: MANIFEST_NAME,
    parentId: vaultId,
    bytes: evilManifest
  });

  const vault = createMemoryVault();
  await assert.rejects(
    () => runSync({ vaultAdapter: vault.adapter, drive, passphrase: "sec-pw", vaultName: "SecVault", deviceId: "d1", state: {} }),
    /Unsafe path traversal/
  );
  assert.equal(vault.files.size, 0);
});

test("Resumable >4 MB upload round-trip with HTTP 308 chunk handling", async () => {
  const server = createMockDriveServer();
  const drive = new DriveClient({
    httpRequest: server.httpRequest,
    getAccessToken: async () => "token-ok"
  });

  const bigSize = Math.floor(5.2 * 1024 * 1024);
  const bigBytes = new Uint8Array(bigSize);
  for (let i = 0; i < bigSize; i++) bigBytes[i] = (i * 13 + 7) & 0xff;

  const devA = createMemoryVault({ "audio/memo.m4a": bigBytes });
  const devB = createMemoryVault();

  const resA = await runSync({ vaultAdapter: devA.adapter, drive, passphrase: "big-pw", vaultName: "BigVault", deviceId: "A", state: {} });
  assert.equal(resA.uploaded, 1);

  const resB = await runSync({ vaultAdapter: devB.adapter, drive, passphrase: "big-pw", vaultName: "BigVault", deviceId: "B", state: {} });
  assert.equal(resB.downloaded, 1);
  assert.deepEqual(devB.files.get("audio/memo.m4a").bytes, bigBytes);
});

test("Concurrent manifest.enc revision collision triggers retry and preserves both edits", async () => {
  const server = createMockDriveServer();
  const drive = new DriveClient({
    httpRequest: server.httpRequest,
    getAccessToken: async () => "token-ok"
  });

  const devA = createMemoryVault({ "note.md": "v1" });
  const resInit = await runSync({ vaultAdapter: devA.adapter, drive, passphrase: "pw", vaultName: "RaceVault", deviceId: "A", state: {} });
  const devB = createMemoryVault();
  const stateB = (await runSync({ vaultAdapter: devB.adapter, drive, passphrase: "pw", vaultName: "RaceVault", deviceId: "B", state: {} })).nextState;

  devA.setText("note.md", "A-edit");
  devB.setText("note.md", "B-edit");

  // Trigger B's full sync right before A's commit check (second manifest.enc lookup).
  let checksSeen = 0;
  let raced = false;
  server.setOnBeforeManifestCommit(async () => {
    checksSeen++;
    if (checksSeen === 1) {
      server.setOnBeforeManifestCommit(async () => {
        raced = true;
        await runSync({ vaultAdapter: devB.adapter, drive, passphrase: "pw", vaultName: "RaceVault", deviceId: "B", state: stateB });
      });
    }
  });

  const resA = await runSync({ vaultAdapter: devA.adapter, drive, passphrase: "pw", vaultName: "RaceVault", deviceId: "A", state: resInit.nextState });
  assert.equal(raced, true, "concurrent manifest write must have been injected");
  assert.equal(resA.ok, true);
  assert.equal(resA.revision, 3);
  assert.equal(resA.conflicts, 1);
  assert.equal(devA.getText("note.md"), "B-edit");
  const conflictAct = resA.actions.find((a) => a.type === "conflict");
  assert.ok(conflictAct);
  assert.equal(devA.getText(conflictAct.conflictPath), "A-edit");
});

test("dryRun makes zero remote or local mutations", async () => {
  const server = createMockDriveServer();
  const drive = new DriveClient({
    httpRequest: server.httpRequest,
    getAccessToken: async () => "token-ok"
  });
  const vault = createMemoryVault({ "a.md": "hello", "b.md": "world" });

  const dry = await runSync({
    vaultAdapter: vault.adapter,
    drive,
    passphrase: "pw",
    vaultName: "DryVault",
    deviceId: "dry",
    state: {},
    dryRun: true
  });

  assert.equal(dry.ok, true);
  assert.equal(dry.dryRun, true);
  assert.equal(dry.uploaded, 2);
  assert.equal(dry.vaultMetaCreated, false);
  assert.equal(server.mutations.length, 0);
  assert.equal(server.files.size, 0);
});

test("CLI status, sync --quiet-unconfigured, and stale PID lock recovery", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bds-cli-test-"));
  const cfgPath = path.join(tmpDir, "config.json");
  const statePath = path.join(tmpDir, "state.json");
  const lockPath = path.join(tmpDir, "sync.lock");
  const vaultPath = path.join(tmpDir, "vault");
  fs.mkdirSync(vaultPath, { recursive: true });

  const runCliSubprocess = (args) =>
    execFileSync(process.execPath, [CLI_PATH, ...args], {
      encoding: "utf8",
      env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" }
    });

  try {
    // status when unconfigured
    const st1Out = runCliSubprocess(["status", "--config", cfgPath, "--state", statePath, "--json"]);
    const parsed1 = JSON.parse(st1Out);
    assert.equal(parsed1.configured, false);

    // sync --quiet-unconfigured exits 0 silently
    const sy1Out = runCliSubprocess([
      "sync",
      "--config",
      cfgPath,
      "--state",
      statePath,
      "--lock",
      lockPath,
      "--vault",
      vaultPath,
      "--quiet-unconfigured"
    ]);
    assert.equal(sy1Out, "");

    // status --quiet-unconfigured with --json reports skipped
    const sy1Json = JSON.parse(
      runCliSubprocess([
        "sync",
        "--config",
        cfgPath,
        "--state",
        statePath,
        "--lock",
        lockPath,
        "--vault",
        vaultPath,
        "--quiet-unconfigured",
        "--json"
      ])
    );
    assert.deepEqual(sy1Json, { ok: true, skipped: true, reason: "unconfigured" });

    // status never leaks secrets even when config has tokens
    cliMod.writeFileAtomic0600(
      cfgPath,
      JSON.stringify({
        clientId: "cid",
        clientSecret: "TOP_SECRET_CLIENT",
        refreshToken: "TOP_SECRET_REFRESH",
        passphrase: "TOP_SECRET_PASSPHRASE",
        vaultPath,
        vaultName: "CliTestVault"
      })
    );
    const st2Out = runCliSubprocess(["status", "--config", cfgPath, "--state", statePath, "--json"]);
    assert.equal(JSON.parse(st2Out).configured, true);
    assert.ok(!st2Out.includes("TOP_SECRET_CLIENT"));
    assert.ok(!st2Out.includes("TOP_SECRET_REFRESH"));
    assert.ok(!st2Out.includes("TOP_SECRET_PASSPHRASE"));
    assert.equal(fs.statSync(cfgPath).mode & 0o777, 0o600);

    // Lock rejects live PID (self) and recovers stale dead PID
    cliMod.acquireLock(lockPath);
    assert.throws(() => cliMod.acquireLock(lockPath), /already running/);
    cliMod.releaseLock(lockPath);

    fs.writeFileSync(lockPath, JSON.stringify({ pid: 999999, startedAt: "2020-01-01T00:00:00Z" }));
    assert.equal(cliMod.acquireLock(lockPath), true);
    cliMod.releaseLock(lockPath);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
