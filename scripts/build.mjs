import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");
const SRC_DIR = path.join(ROOT, "src");
const OUT_FILE = path.join(ROOT, "main.js");

const MODULE_ORDER = [
  "./crypto.js",
  "./drive.js",
  "./sync-engine.js",
  "./plugin.js"
];

const LOCAL_SET = new Set(MODULE_ORDER);

function transformLocalRequires(source, moduleId) {
  return source.replace(/\brequire\s*\(\s*(['"])([^'"]+)\1\s*\)/g, (full, _quote, spec) => {
    if (LOCAL_SET.has(spec)) {
      return `__require("${spec}")`;
    }
    if (spec === "obsidian") {
      return `require("obsidian")`;
    }
    throw new Error(`Forbidden import "${spec}" in ${moduleId}; plugin bundle allows only "obsidian" and local src modules`);
  });
}

function indentBlock(text, spaces = 2) {
  const pad = " ".repeat(spaces);
  return text
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => (line.length > 0 ? pad + line : line))
    .join("\n");
}

function buildBundle() {
  const entries = [];
  for (const id of MODULE_ORDER) {
    const filePath = path.join(SRC_DIR, id.slice(2));
    if (!fs.existsSync(filePath)) {
      throw new Error(`Missing source module: ${filePath}`);
    }
    const raw = fs.readFileSync(filePath, "utf8");
    const transformed = transformLocalRequires(raw, id);
    entries.push(
      `  "${id}": function (module, exports, __require) {\n` +
        `${indentBlock(transformed.trimEnd(), 4)}\n` +
        `  }`
    );
  }

  const bundle =
    `/*\n` +
    ` * BrainDump Drive Sync - Obsidian Plugin Bundle\n` +
    ` * Generated deterministically by scripts/build.mjs (zero external dependencies).\n` +
    ` */\n` +
    `"use strict";\n\n` +
    `const __modules = {\n` +
    `${entries.join(",\n\n")}\n` +
    `};\n\n` +
    `const __cache = {};\n` +
    `function __require(id) {\n` +
    `  if (Object.prototype.hasOwnProperty.call(__cache, id)) {\n` +
    `    return __cache[id].exports;\n` +
    `  }\n` +
    `  const factory = __modules[id];\n` +
    `  if (!factory) {\n` +
    `    throw new Error("Unknown bundled module: " + id);\n` +
    `  }\n` +
    `  const mod = { exports: {} };\n` +
    `  __cache[id] = mod;\n` +
    `  factory(mod, mod.exports, __require);\n` +
    `  return mod.exports;\n` +
    `}\n\n` +
    `module.exports = __require("./plugin.js");\n`;

  validateBundle(bundle);
  fs.writeFileSync(OUT_FILE, bundle, "utf8");
  const digest = crypto.createHash("sha256").update(bundle).digest("hex").slice(0, 16);
  const lines = bundle.split("\n").length - 1;
  process.stdout.write(`Built ${OUT_FILE} (${Buffer.byteLength(bundle, "utf8")} bytes, ${lines} lines, sha256:${digest}...)\n`);
  process.stdout.write("Static security/compatibility check: PASS (only require(\"obsidian\") found)\n");
}

function validateBundle(bundle) {
  const failures = [];

  // Allow strictly require("obsidian") and no other require(...) calls.
  const allRequires = bundle.match(/\brequire\s*\(/g) || [];
  const allowedRequires = bundle.match(/\brequire\s*\(\s*"obsidian"\s*\)/g) || [];
  if (allRequires.length !== allowedRequires.length) {
    failures.push(
      `Found ${allRequires.length} require() call(s), expected only ${allowedRequires.length} require("obsidian") call(s)`
    );
  }
  if (allowedRequires.length === 0) {
    failures.push('Expected at least one require("obsidian") call in main.js');
  }

  const forbiddenPatterns = [
    { name: "node: specifier", regex: /\bnode:/ },
    { name: "Buffer.from", regex: /\bBuffer\.from\b/ },
    { name: "Buffer usage", regex: /\bBuffer\./ },
    { name: "process.env", regex: /\bprocess\.env\b/ },
    { name: "process runtime global", regex: /\bprocess\.(?:cwd|argv|exit|platform|versions|stdout|stderr|stdin|nextTick)\b/ },
    { name: "child_process", regex: /\bchild_process\b/ },
    { name: "Node builtin import/require", regex: /\b(?:require|import)\s*\(\s*['"](?:fs|path|os|crypto|http|https|stream|zlib|readline|url|util|net|tls|dns|events|worker_threads|vm|module)['"]\s*\)/ }
  ];

  for (const check of forbiddenPatterns) {
    if (check.regex.test(bundle)) {
      failures.push(`Forbidden reference detected in main.js: ${check.name}`);
    }
  }

  if (failures.length > 0) {
    throw new Error("Bundle validation failed:\n- " + failures.join("\n- "));
  }
}

buildBundle();
