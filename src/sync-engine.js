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
} = require("./crypto.js");
const { FOLDER_MIME } = require("./drive.js");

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
