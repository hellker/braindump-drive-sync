# BrainDump Drive Sync

End-to-end encrypted, silent Google Drive sync for Obsidian vaults across desktop, iOS, and iPadOS — plus a matching headless CLI sharing the exact same encryption, Drive API, and conflict-safe sync engine.

Zero external dependencies. Pure JavaScript using Web Crypto (`globalThis.crypto.subtle`).

## Features

- **End-to-end encryption (AES-256-GCM)**: Every file blob and the remote manifest are encrypted locally before leaving your device using a key derived from your passphrase via PBKDF2-SHA256 (`310,000` iterations, random 32-byte salt, random 12-byte IV per envelope, domain-separated AAD tags).
- **OAuth 2.0 Device Flow (`drive.file` scope)**: Sign in on desktop, mobile, or a headless machine with a short user code and verification link. The app only requests `https://www.googleapis.com/auth/drive.file`, limiting access to files it creates.
- **Opaque encrypted blobs**: Note titles, folder structure, and file contents are never exposed in Google Drive filenames. Only opaque `<uuid>.enc` blobs, `manifest.enc`, and `vault-meta.json` are stored remotely.
- **Three-way conflict-safe sync**: Compares local state, last synced baseline, and remote manifest before mutating anything. Concurrent two-sided edits never overwrite each other — local edits are preserved in `<stem> (conflict YYYY-MM-DD-HHMMSS <deviceId>)<ext>` and synced alongside the remote version.
- **Edit-wins deletion safety**: An edit on one device always beats a delete on another. Remote deletes only move unchanged local files to `.trash/`. Remote blobs are trashed (never hard-deleted) and only after the updated manifest commits cleanly.
- **Revision-guarded commits**: Re-verifies `manifest.enc` before committing changes and retries the merge loop if another device raced to update it.
- **Large binary support**: Chunked Base64 helpers and 4 MB resumable Google Drive uploads handle multi-megabyte attachments (such as `.m4a` voice memos) cleanly without overflowing call stacks.
- **Cross-platform plugin + headless CLI**: Runs inside Obsidian (desktop, iOS, iPadOS) with zero Node imports, and via the bundled CLI on Linux/macOS/Windows with Node.js 24+.

## Remote Drive Layout

```text
<rootFolderName>/                 # default: BrainDump-Encrypted
  <vaultName>/                    # default: BrainDump
    vault-meta.json               # plaintext KDF parameters + encrypted BDS1:CHECK sentinel
    manifest.enc                  # AES-256-GCM encrypted JSON manifest (AAD: BDS1:MANIFEST)
    blobs/
      <uuid>.enc                  # AES-256-GCM encrypted file bytes (AAD: BDS1:BLOB)
```

## Security Model

### Envelope format (`BDS1`)

| Field | Length | Description |
| --- | --- | --- |
| Magic | 4 bytes | ASCII `"BDS1"` |
| IV | 12 bytes | Cryptographically random per-envelope nonce |
| Ciphertext + Tag | variable | AES-256-GCM output including 16-byte authentication tag |

### Associated data (AAD)

- `BDS1:CHECK` — vault metadata sentinel (`{"v":1,"ok":"braindump-drive-sync"}`)
- `BDS1:MANIFEST` — encrypted path-to-blob manifest
- `BDS1:BLOB` — encrypted file blobs

### What is visible to Google Drive vs encrypted

- **Encrypted**: all note contents, attachments, relative paths, file sizes/hashes inside the manifest, and per-device sync metadata.
- **Visible**: the root folder name, remote vault folder name, opaque `<uuid>.enc` filenames, approximate ciphertext sizes, and timestamps.

> Note: For silent background sync, your passphrase and OAuth tokens are stored in Obsidian's local plugin `data.json` (or `0600` config files for the CLI). Protect device accounts and local backups accordingly. Sync starts **disabled** by default until you explicitly configure and enable it on each device.

## Google Cloud OAuth Setup

1. Create a Google Cloud project and enable the **Google Drive API**.
2. Configure the OAuth consent screen (including Branding home page, privacy policy, and authorized domain if required to enable publishing), publish the app to **In production** (prevents 7-day Testing-mode refresh token expiry), and add the scope `https://www.googleapis.com/auth/drive.file`.
3. Create an OAuth 2.0 Client ID of type **TVs and Limited Input devices**.
4. Copy the Client ID (and Client Secret, if your client issues one) into the plugin settings or CLI `auth` prompt.

## Obsidian Installation

### Via BRAT

1. Install and enable the **BRAT** community plugin in Obsidian.
2. Add this repository as a beta plugin.
3. Enable **BrainDump Drive Sync** in Community Plugins.

### Manual release install

Copy `main.js`, `manifest.json`, and `styles.css` from a release into:

```text
<your-vault>/.obsidian/plugins/braindump-drive-sync/
```

Reload Obsidian and enable **BrainDump Drive Sync**.

### Obsidian URI trigger

Trigger a silent sync externally via:

```text
obsidian://braindump-sync
```

## iOS & iPadOS Notes

- Create a local vault with *Store in iCloud* turned **OFF** so encrypted Google Drive is the sole sync transport.
- Keep a tiny hidden `.keep` file inside empty subfolders (e.g., `00 Inbox/.keep`) so Google Drive creates those directories and Obsidian mobile's existing-folder picker displays them.
- When creating Markdown notes via Apple Shortcuts **Save File**, insert a **Set Name** action with *Don't Include File Extension* turned **ON** (and leave *Subpath* blank) so iOS writes `.md` instead of `.md.txt`.
- If using iCloud-synced Shortcuts across both iPhone and iPad with local vaults, duplicate shortcuts per device or branch on **Get Device Details** (*Device Model*) so one device's `On My iPad` / `On My iPhone` folder bookmark does not overwrite the other.

## Headless CLI

Requires Node.js 24+ (zero npm installs needed).

```sh
# Interactive OAuth Device Flow setup (writes 0600 config)
node src/cli.js auth

# Preview sync without making remote or local changes
node src/cli.js sync --dry-run

# Run sync (exits 0 silently if unconfigured when --quiet-unconfigured is set)
node src/cli.js sync --quiet-unconfigured

# Show non-secret status
node src/cli.js status --json
```

Default paths:

- Config: `~/.config/braindump-drive-sync/config.json` (`0600`)
- State: `~/.local/state/braindump-sync/state.json` (`0600`)
- Lock: `~/.local/state/braindump-sync/sync.lock` (`0600`)
- Vault: configured `vaultPath` or `~/Documents/BrainDump`

Override with `--config`, `--state`, `--lock`, and `--vault`.

## Development, Build & Tests

Build the single-file Obsidian bundle (`main.js`) and run the built-in `node:test` suite:

```sh
node scripts/build.mjs
node --test tests/*.test.mjs
```

`scripts/build.mjs` runs a strict static check on `main.js` and fails if any `require(...)` other than `require("obsidian")` or any Node built-in reference appears in the plugin bundle.

## License

MIT — see [LICENSE](LICENSE).
