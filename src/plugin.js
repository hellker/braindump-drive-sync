"use strict";

const {
  Plugin,
  PluginSettingTab,
  Setting,
  Notice,
  requestUrl,
  normalizePath
} = require("obsidian");
const { unlockVaultMeta, randomUuid } = require("./crypto.js");
const {
  DRIVE_SCOPE,
  FOLDER_MIME,
  DriveClient,
  createObsidianRequestAdapter,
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
