import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import Module from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const MAIN_JS = path.join(ROOT, "main.js");

test("manifest.json matches versions.json and declares mobile compatibility", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "manifest.json"), "utf8"));
  const versions = JSON.parse(fs.readFileSync(path.join(ROOT, "versions.json"), "utf8"));
  assert.equal(manifest.id, "braindump-drive-sync");
  assert.equal(manifest.isDesktopOnly, false);
  assert.equal(versions[manifest.version], manifest.minAppVersion);
});

test("main.js exists and passes strict forbidden-import scan", () => {
  assert.ok(fs.existsSync(MAIN_JS), "main.js must exist (run scripts/build.mjs)");
  const content = fs.readFileSync(MAIN_JS, "utf8");

  const allRequires = content.match(/\brequire\s*\(/g) || [];
  const obsidianRequires = content.match(/\brequire\s*\(\s*"obsidian"\s*\)/g) || [];
  assert.ok(obsidianRequires.length >= 1, 'main.js must contain require("obsidian")');
  assert.equal(allRequires.length, obsidianRequires.length, 'main.js must ONLY call require("obsidian")');

  assert.ok(!/\bnode:/.test(content), "main.js must not reference node:");
  assert.ok(!/\bBuffer\./.test(content), "main.js must not use Buffer");
  assert.ok(!/\bprocess\.(?:env|cwd|argv|exit|platform|versions|stdout|stderr|stdin|nextTick)\b/.test(content), "main.js must not reference Node process globals");
  assert.ok(!/\bchild_process\b/.test(content), "main.js must not reference child_process");
});

test("main.js loads cleanly with mock obsidian module and registers defaults/handlers/commands", async () => {
  const protocolHandlers = new Map();
  const commands = new Map();
  const vaultEvents = new Map();
  const ribbons = [];
  const settingTabs = [];
  let savedData = null;

  class MockElement {
    constructor(tag = "div") {
      this.tag = tag;
      this.children = [];
      this.classes = new Set();
      this.attrs = {};
    }
    empty() { this.children = []; }
    createEl(tag, _opts) { const el = new MockElement(tag); this.children.push(el); return el; }
    createDiv(_opts) { return this.createEl("div"); }
    createSpan(_opts) { return this.createEl("span"); }
    addClass(cls) { this.classes.add(cls); }
    setText(text) { this.text = text; }
    setAttr(k, v) { this.attrs[k] = v; }
    addEventListener() {}
  }

  class MockPlugin {
    constructor(app, manifest) {
      this.app = app;
      this.manifest = manifest;
    }
    async loadData() { return savedData; }
    async saveData(d) { savedData = d; }
    addRibbonIcon(icon, title, cb) { ribbons.push({ icon, title, cb }); }
    addStatusBarItem() { return new MockElement("div"); }
    registerObsidianProtocolHandler(action, cb) { protocolHandlers.set(action, cb); }
    addCommand(cmd) { commands.set(cmd.id, cmd); }
    registerEvent(ev) { return ev; }
    registerInterval(id) { return id; }
    addSettingTab(tab) { settingTabs.push(tab); }
  }

  class MockPluginSettingTab {
    constructor(app, plugin) {
      this.app = app;
      this.plugin = plugin;
      this.containerEl = new MockElement("div");
    }
  }

  class MockSetting {
    setName() { return this; }
    setDesc() { return this; }
    addToggle() { return this; }
    addText() { return this; }
    addTextArea() { return this; }
    addButton() { return this; }
  }

  const mockObsidian = {
    Plugin: MockPlugin,
    PluginSettingTab: MockPluginSettingTab,
    Setting: MockSetting,
    Notice: class Notice { constructor(msg) { this.msg = msg; } },
    requestUrl: async () => ({ status: 500, headers: {}, arrayBuffer: new ArrayBuffer(0), text: "" }),
    normalizePath: (p) => String(p).replace(/\\/g, "/").replace(/^\/+/, "")
  };

  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "obsidian") return mockObsidian;
    return origLoad.call(this, request, parent, isMain);
  };

  let PluginClass;
  try {
    const resolved = Module._resolveFilename(MAIN_JS, null, false);
    delete Module._cache[resolved];
    PluginClass = origLoad(MAIN_JS, null, false);
  } finally {
    Module._load = origLoad;
  }

  const mockApp = {
    vault: {
      adapter: {
        exists: async () => false,
        read: async () => "{}",
        write: async () => {},
        mkdir: async () => {}
      },
      on(evt, cb) {
        vaultEvents.set(evt, cb);
        return { evt, cb };
      }
    }
  };
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "manifest.json"), "utf8"));
  manifest.dir = ".obsidian/plugins/braindump-drive-sync";

  const instance = new PluginClass(mockApp, manifest);
  await instance.onload();

  assert.equal(instance.settings.syncEnabled, false);
  assert.ok(instance.settings.deviceId.length >= 8);
  assert.ok(protocolHandlers.has("braindump-sync"));
  assert.ok(commands.has("sync-now"));
  assert.ok(commands.has("sync-dry-run"));
  assert.ok(commands.has("authorize-drive"));
  assert.equal(ribbons.length, 1);
  assert.equal(settingTabs.length, 1);
  for (const evt of ["create", "modify", "delete", "rename"]) {
    assert.ok(vaultEvents.has(evt), `missing vault event listener: ${evt}`);
  }

  instance.onunload();
});
