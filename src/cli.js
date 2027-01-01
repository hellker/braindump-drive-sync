#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const readline = require("node:readline");

const { createVaultMeta, unlockVaultMeta, randomUuid } = require("./crypto.js");
const {
  DRIVE_SCOPE,
  FOLDER_MIME,
  DriveClient,
  createFetchAdapter,
  requestDeviceCode,
  pollDeviceToken,
  refreshAccessToken
} = require("./drive.js");
const {
  DEFAULT_IGNORES,
  DEFAULT_ROOT_FOLDER,
  VAULT_META_NAME,
  parseExtraIgnores,
  shouldIgnore,
  validateSafeRelPath,
  runSync
} = require("./sync-engine.js");

function defaultConfigPath() {
  return path.join(os.homedir(), ".config", "braindump-drive-sync", "config.json");
}

function defaultStatePath() {
  return path.join(os.homedir(), ".local", "state", "braindump-sync", "state.json");
}

function defaultLockPath() {
  return path.join(os.homedir(), ".local", "state", "braindump-sync", "sync.lock");
}

function defaultVaultPath() {
  return path.join(os.homedir(), "Documents", "BrainDump");
}

function writeFileAtomic0600(filePath, content) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  fs.writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600 });
  fs.chmodSync(tmpPath, 0o600);
  fs.renameSync(tmpPath, filePath);
}

function readJsonIfExists(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const raw = fs.readFileSync(filePath, "utf8");
  return JSON.parse(raw);
}

function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err && err.code === "EPERM";
  }
}

function acquireLock(lockPath) {
  fs.mkdirSync(path.dirname(lockPath), { recursive: true, mode: 0o700 });
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const fd = fs.openSync(lockPath, "wx", 0o600);
      try {
        fs.writeFileSync(
          fd,
          JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }),
          "utf8"
        );
      } finally {
        fs.closeSync(fd);
      }
      return true;
    } catch (err) {
      if (!err || err.code !== "EEXIST") throw err;
      let existingPid = 0;
      try {
        const info = JSON.parse(fs.readFileSync(lockPath, "utf8"));
        existingPid = Number(info && info.pid);
      } catch (_readErr) {
        existingPid = 0;
      }
      if (existingPid > 0 && isProcessAlive(existingPid)) {
        const busy = new Error(`Another sync is already running (pid ${existingPid})`);
        busy.code = "LOCKED";
        throw busy;
      }
      try {
        fs.unlinkSync(lockPath);
      } catch (_unlinkErr) {
        // Retry openSync below.
      }
    }
  }
  const err = new Error("Unable to acquire sync lock");
  err.code = "LOCKED";
  throw err;
}

function releaseLock(lockPath) {
  try {
    if (!fs.existsSync(lockPath)) return;
    const info = JSON.parse(fs.readFileSync(lockPath, "utf8"));
    if (!info || info.pid === process.pid) {
      fs.unlinkSync(lockPath);
    }
  } catch (_err) {
    try {
      fs.unlinkSync(lockPath);
    } catch (_ignored) {
      // Best-effort release.
    }
  }
}

function createFsVaultAdapter(vaultRoot, ignorePatterns = DEFAULT_IGNORES) {
  const resolvedRoot = path.resolve(vaultRoot);

  function resolveSafe(relPath) {
    const validated = validateSafeRelPath(relPath);
    const full = path.resolve(resolvedRoot, validated);
    if (full !== resolvedRoot && !full.startsWith(resolvedRoot + path.sep)) {
      throw new Error(`Unsafe path escapes vault root: ${relPath}`);
    }
    return full;
  }

  function walkDir(currentDir, relPrefix, out) {
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch (err) {
      if (err && err.code === "ENOENT") return;
      throw err;
    }

    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      if (entry.isSymbolicLink()) continue;
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (shouldIgnore(`${rel}/__probe__`, ignorePatterns)) continue;
        walkDir(path.join(currentDir, entry.name), rel, out);
      } else if (entry.isFile()) {
        if (shouldIgnore(rel, ignorePatterns)) continue;
        const fullPath = path.join(currentDir, entry.name);
        const stat = fs.statSync(fullPath);
        out.push({
          path: rel,
          mtime: stat.mtimeMs,
          size: stat.size
        });
      }
    }
  }

  return {
    async listFiles() {
      const out = [];
      walkDir(resolvedRoot, "", out);
      return out;
    },

    async readBytes(relPath) {
      const full = resolveSafe(relPath);
      const buf = fs.readFileSync(full);
      return new Uint8Array(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
    },

    async writeBytes(relPath, uint8, mtime) {
      const full = resolveSafe(relPath);
      const dir = path.dirname(full);
      fs.mkdirSync(dir, { recursive: true });
      const tmp = path.join(
        dir,
        `.braindump-sync-tmp-${process.pid}-${Math.random().toString(36).slice(2, 10)}`
      );
      const view = uint8 instanceof Uint8Array ? uint8 : new Uint8Array(uint8);
      fs.writeFileSync(tmp, view);
      fs.renameSync(tmp, full);
      if (typeof mtime === "number" && Number.isFinite(mtime) && mtime > 0) {
        try {
          const sec = mtime / 1000;
          fs.utimesSync(full, sec, sec);
        } catch (_err) {
          // Ignore filesystem timestamp errors.
        }
      }
    },

    async trashFile(relPath) {
      const full = resolveSafe(relPath);
      if (!fs.existsSync(full)) return;
      let target = path.join(resolvedRoot, ".trash", validateSafeRelPath(relPath));
      if (fs.existsSync(target)) {
        const ext = path.extname(target);
        const base = target.slice(0, target.length - ext.length);
        let suffix = Date.now();
        while (fs.existsSync(`${base}-${suffix}${ext}`)) {
          suffix++;
        }
        target = `${base}-${suffix}${ext}`;
      }
      fs.mkdirSync(path.dirname(target), { recursive: true });
      try {
        fs.renameSync(full, target);
      } catch (err) {
        if (err && err.code === "EXDEV") {
          fs.copyFileSync(full, target);
          fs.unlinkSync(full);
        } else {
          throw err;
        }
      }
    },

    async exists(relPath) {
      const full = resolveSafe(relPath);
      return fs.existsSync(full);
    }
  };
}

function parseArgs(argv) {
  const args = {
    command: "",
    flags: {}
  };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith("--")) {
      const eq = token.indexOf("=");
      if (eq > 0) {
        args.flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith("--")) {
          args.flags[key] = next;
          i++;
        } else {
          args.flags[key] = true;
        }
      }
    } else {
      rest.push(token);
    }
  }
  args.command = rest[0] || "";
  return args;
}

function promptText(question, defaultValue) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    const suffix = defaultValue ? ` [${defaultValue}]` : "";
    rl.question(`${question}${suffix}: `, (answer) => {
      rl.close();
      const trimmed = answer.trim();
      resolve(trimmed || defaultValue || "");
    });
  });
}

function promptHidden(question) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
    return promptText(question, "");
  }
  return new Promise((resolve) => {
    process.stdout.write(`${question}: `);
    let value = "";
    const onData = (chunk) => {
      const str = chunk.toString("utf8");
      for (let i = 0; i < str.length; i++) {
        const ch = str[i];
        if (ch === "\r" || ch === "\n") {
          process.stdin.removeListener("data", onData);
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdout.write("\n");
          resolve(value);
          return;
        }
        if (ch === "\u0003") {
          process.stdin.removeListener("data", onData);
          process.stdin.setRawMode(false);
          process.stdout.write("\n");
          process.exit(130);
        }
        if (ch === "\u007f" || ch === "\b") {
          if (value.length > 0) value = value.slice(0, -1);
        } else {
          value += ch;
        }
      }
    };
    process.stdin.resume();
    process.stdin.setRawMode(true);
    process.stdin.on("data", onData);
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isConfigComplete(config) {
  return Boolean(
    config &&
      config.clientId &&
      config.refreshToken &&
      config.passphrase &&
      config.vaultName
  );
}

async function cmdStatus(flags) {
  const configPath = typeof flags.config === "string" ? flags.config : defaultConfigPath();
  const statePath = typeof flags.state === "string" ? flags.state : defaultStatePath();
  const config = readJsonIfExists(configPath);
  const state = readJsonIfExists(statePath);
  const trackedFiles = state && state.files ? Object.keys(state.files).length : 0;

  const status = {
    configured: isConfigComplete(config),
    vaultPath: (config && config.vaultPath) || defaultVaultPath(),
    vaultName: (config && config.vaultName) || "BrainDump",
    rootFolderName: (config && config.rootFolderName) || DEFAULT_ROOT_FOLDER,
    deviceId: (config && config.deviceId) || "",
    lastSyncAt: (state && state.lastSyncAt) || "",
    lastRevision: state && Number.isInteger(state.lastRevision) ? state.lastRevision : 0,
    trackedFiles
  };

  if (flags.json) {
    process.stdout.write(JSON.stringify(status, null, 2) + "\n");
  } else {
    process.stdout.write(
      `configured: ${status.configured}\n` +
        `vaultPath: ${status.vaultPath}\n` +
        `vaultName: ${status.vaultName}\n` +
        `rootFolderName: ${status.rootFolderName}\n` +
        `deviceId: ${status.deviceId || "(none)"}\n` +
        `lastSyncAt: ${status.lastSyncAt || "(never)"}\n` +
        `lastRevision: ${status.lastRevision}\n` +
        `trackedFiles: ${status.trackedFiles}\n`
    );
  }
  return 0;
}

async function cmdAuth(flags, httpRequest) {
  const configPath = typeof flags.config === "string" ? flags.config : defaultConfigPath();
  const existing = readJsonIfExists(configPath) || {};

  const clientId =
    typeof flags["client-id"] === "string"
      ? flags["client-id"].trim()
      : await promptText("Google OAuth Client ID", existing.clientId || "");
  if (!clientId) {
    throw new Error("Client ID is required");
  }

  const clientSecret =
    typeof flags["client-secret"] === "string"
      ? flags["client-secret"].trim()
      : await promptHidden("Google OAuth Client Secret (optional, leave blank if none)");

  const vaultPath =
    typeof flags.vault === "string"
      ? path.resolve(flags.vault)
      : path.resolve(await promptText("Local vault path", existing.vaultPath || defaultVaultPath()));

  const vaultName =
    typeof flags["vault-name"] === "string"
      ? flags["vault-name"].trim()
      : await promptText("Remote vault name", existing.vaultName || "BrainDump");

  const rootFolderName =
    typeof flags["root-folder"] === "string"
      ? flags["root-folder"].trim()
      : await promptText("Remote root Drive folder", existing.rootFolderName || DEFAULT_ROOT_FOLDER);

  const passphrase = await promptHidden("Encryption passphrase");
  if (!passphrase) {
    throw new Error("Encryption passphrase is required");
  }

  const device = await requestDeviceCode({
    httpRequest,
    clientId,
    scope: DRIVE_SCOPE
  });

  process.stdout.write(
    `\nOpen this URL in a browser:\n  ${device.verification_url}\n\n` +
      `Enter code:\n  ${device.user_code}\n\n` +
      `Waiting for authorization...\n`
  );

  let intervalSec = Math.max(2, device.interval || 5);
  const expiresAt = Date.now() + (device.expires_in || 1800) * 1000;
  let tokens = null;

  while (Date.now() < expiresAt) {
    await sleep(intervalSec * 1000);
    const poll = await pollDeviceToken({
      httpRequest,
      clientId,
      clientSecret,
      deviceCode: device.device_code
    });
    if (poll.status === "ok") {
      tokens = poll.tokens;
      break;
    }
    if (poll.status === "slow_down") {
      intervalSec += 5;
      continue;
    }
    if (poll.status === "expired") {
      throw new Error("Device code expired before authorization completed");
    }
    if (poll.status === "denied") {
      throw new Error("Authorization was denied");
    }
  }

  if (!tokens) {
    throw new Error("Authorization timed out");
  }

  const drive = new DriveClient({
    httpRequest,
    getAccessToken: async () => tokens.accessToken
  });
  const rootId = await drive.ensureFolder(rootFolderName);
  const vaultId = await drive.ensureFolder(vaultName, rootId);
  const metaFile = await drive.findFile(VAULT_META_NAME, vaultId);

  if (metaFile) {
    const metaBytes = await drive.downloadFileBytes(metaFile.id);
    const meta = JSON.parse(new TextDecoder().decode(metaBytes));
    await unlockVaultMeta(passphrase, meta);
    process.stdout.write("Verified passphrase against existing remote vault metadata.\n");
  } else {
    const created = await createVaultMeta(passphrase);
    await drive.uploadFileBytes({
      name: VAULT_META_NAME,
      parentId: vaultId,
      bytes: new TextEncoder().encode(JSON.stringify(created.meta, null, 2)),
      mimeType: "application/json"
    });
    process.stdout.write("Created remote vault metadata.\n");
  }

  const nextConfig = {
    clientId,
    clientSecret: clientSecret || "",
    refreshToken: tokens.refreshToken || existing.refreshToken || "",
    accessToken: tokens.accessToken,
    accessTokenExpiresAt: tokens.expiresAt,
    passphrase,
    vaultPath,
    vaultName,
    rootFolderName,
    deviceId: existing.deviceId || randomUuid().replace(/-/g, "").slice(0, 12),
    extraIgnores: existing.extraIgnores || ""
  };

  if (!nextConfig.refreshToken) {
    throw new Error("Google did not return a refresh token; retry authorization");
  }

  writeFileAtomic0600(configPath, JSON.stringify(nextConfig, null, 2));
  process.stdout.write(`Saved configuration (mode 0600) to ${configPath}\n`);
  return 0;
}

async function cmdSync(flags, httpRequest) {
  const configPath = typeof flags.config === "string" ? flags.config : defaultConfigPath();
  const statePath = typeof flags.state === "string" ? flags.state : defaultStatePath();
  const lockPath = typeof flags.lock === "string" ? flags.lock : defaultLockPath();
  const dryRun = Boolean(flags["dry-run"]);
  const quietUnconfigured = Boolean(flags["quiet-unconfigured"]);
  const jsonOutput = Boolean(flags.json);

  const config = readJsonIfExists(configPath);
  if (!isConfigComplete(config)) {
    if (quietUnconfigured) {
      if (jsonOutput) {
        process.stdout.write(JSON.stringify({ ok: true, skipped: true, reason: "unconfigured" }) + "\n");
      }
      return 0;
    }
    throw new Error(`Sync is not configured (${configPath}). Run 'auth' first.`);
  }

  const vaultPath = typeof flags.vault === "string" ? path.resolve(flags.vault) : config.vaultPath || defaultVaultPath();
  acquireLock(lockPath);
  try {
    const state = readJsonIfExists(statePath) || {};
    const refresh = async () => {
      const refreshed = await refreshAccessToken({
        httpRequest,
        clientId: config.clientId,
        clientSecret: config.clientSecret,
        refreshToken: config.refreshToken
      });
      config.accessToken = refreshed.accessToken;
      config.accessTokenExpiresAt = refreshed.expiresAt;
      writeFileAtomic0600(configPath, JSON.stringify(config, null, 2));
      return refreshed.accessToken;
    };

    const getAccessToken = async () => {
      if (config.accessToken && Number(config.accessTokenExpiresAt) > Date.now() + 60000) {
        return config.accessToken;
      }
      return refresh();
    };

    const drive = new DriveClient({
      httpRequest,
      getAccessToken,
      onAuthRefresh: refresh
    });
    const ignorePatterns = DEFAULT_IGNORES.concat(parseExtraIgnores(config.extraIgnores));
    const vaultAdapter = createFsVaultAdapter(vaultPath, ignorePatterns);

    const result = await runSync({
      vaultAdapter,
      drive,
      passphrase: config.passphrase,
      vaultName: config.vaultName,
      rootFolderName: config.rootFolderName || DEFAULT_ROOT_FOLDER,
      deviceId: config.deviceId || "cli",
      state,
      ignorePatterns,
      dryRun
    });

    if (!dryRun) {
      writeFileAtomic0600(statePath, JSON.stringify(result.nextState, null, 2));
    }

    const summary = {
      ok: result.ok,
      dryRun: result.dryRun,
      revision: result.revision,
      uploaded: result.uploaded,
      downloaded: result.downloaded,
      conflicts: result.conflicts,
      localTrashed: result.localTrashed,
      remoteTrashed: result.remoteTrashed,
      skipped: result.skipped,
      vaultMetaCreated: result.vaultMetaCreated
    };

    if (jsonOutput) {
      process.stdout.write(JSON.stringify(summary) + "\n");
    } else {
      const label = dryRun ? "dry-run" : "sync";
      process.stdout.write(
        `${label} ok: rev=${summary.revision} up=${summary.uploaded} down=${summary.downloaded} ` +
          `conflicts=${summary.conflicts} localTrash=${summary.localTrashed} remoteTrash=${summary.remoteTrashed}\n`
      );
    }
    return 0;
  } finally {
    releaseLock(lockPath);
  }
}

function usageText() {
  return (
    "Usage:\n" +
    "  braindump-drive-sync auth [--config PATH] [--vault PATH] [--vault-name NAME] [--root-folder NAME]\n" +
    "  braindump-drive-sync sync [--vault PATH] [--config PATH] [--state PATH] [--lock PATH] [--dry-run] [--quiet-unconfigured] [--json]\n" +
    "  braindump-drive-sync status [--config PATH] [--state PATH] [--json]\n"
  );
}

async function runCli(argv, deps = {}) {
  const httpRequest = deps.httpRequest || createFetchAdapter();
  const parsed = parseArgs(argv);

  if (!parsed.command || parsed.flags.help || parsed.flags.h) {
    process.stdout.write(usageText());
    return parsed.command ? 0 : 1;
  }

  if (parsed.command === "status") {
    return cmdStatus(parsed.flags);
  }
  if (parsed.command === "auth") {
    return cmdAuth(parsed.flags, httpRequest);
  }
  if (parsed.command === "sync") {
    return cmdSync(parsed.flags, httpRequest);
  }

  process.stderr.write(`Unknown command: ${parsed.command}\n${usageText()}`);
  return 1;
}

if (require.main === module) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`Error: ${err && err.message ? err.message : String(err)}\n`);
      process.exitCode = 1;
    }
  );
}

module.exports = {
  runCli,
  createFsVaultAdapter,
  writeFileAtomic0600,
  acquireLock,
  releaseLock,
  defaultConfigPath,
  defaultStatePath,
  defaultLockPath,
  defaultVaultPath
};
