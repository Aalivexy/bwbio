# bwbio

A lightweight, native handler for the Bitwarden browser extension's biometric authentication.

TL;DR
bwbio is a tiny native helper that lets the Bitwarden browser extension trigger biometric unlocks via Windows Hello without requiring the Electron desktop app. Use on Windows 10/11; verify you understand the security notes before importing secrets.

Status: Ready for use. It works on Windows 10/11; there are still a few small rough edges and manual steps. No independent security audit has been performed — use at your own risk.

## Why

The official Bitwarden browser integration relies on the Electron desktop app. On Windows this often leads to Windows Hello prompts appearing behind other windows, and it requires keeping another Electron app running in the background. bwbio is a tiny native executable written in Rust that:

- Focuses the Windows Hello dialog reliably to the foreground in my tests.
- Uses < 1 MB RAM while idle.
- Avoids Electron entirely.

## How it works

bwbio implements a Native Messaging host that speaks to the Bitwarden browser extension. It performs biometric-gated key release backed by Windows Hello:

- The Bitwarden `userKey` is encrypted with a symmetric key that is derived from a Windows Hello signature.
- The Windows Hello signature is deterministic for a fixed challenge and a given Hello credential, so the same successful authentication always re-derives the same decryption key.
- The decryption key never leaves memory and is only available immediately after the user verifies through Windows Hello. Without the Hello signature, the stored key material cannot be decrypted.
- The host name is `com.8bit.bitwarden` and messages are exchanged over stdio per the Native Messaging protocol.

Security note: I am not a security professional. There has been no formal audit. All cryptography and key handling are best-effort and may contain mistakes. Please review before trusting with sensitive data.

## Features

- Native Messaging host for Bitwarden (Chrome/Edge/Brave/Arc variants supported via allowed origins).
- Biometric authentication via Windows Hello, auto-bringing the prompt to the foreground.
- Key management CLI to import/export/delete per-user Bitwarden keys, backed by Windows Hello.

## Supported platform

- Windows 10/11. Linux/macOS are not supported.

## IMPORTANT: permissions

Do NOT run bwbio as Administrator. Run bwbio as the same user that runs your browser. The program writes registry entries under HKCU (Current User) and must be run without elevated privileges; running under an Administrator account or elevated context can prevent correct Windows Hello unlocking and will not register the host for other users.

## Quickstart

1. Place `bwbio.exe` in `%LOCALAPPDATA%\\bwbio`.
2. Create a `chrome.json` manifest as described in [Manual install & registry](#manual-install--registry).
3. Register the manifest under HKCU for your browser.
4. Double-click `bwbio.exe` (or run it without arguments) to open the web-based manager, then use **Import from Bitwarden Web Vault** to store a key.

## Importing keys

The recommended way is to use the embedded web vault importer:

```cmd
bwbio.exe webview-import
```

This opens a WebView2 window on the Bitwarden web vault. Log in (to the official vault or a self-hosted instance), then click **Extract & Import**. bwbio injects the extraction JavaScript directly into the page, retrieves the `userId` and `userKey`, and imports them through Windows Hello without exposing the values to the clipboard.

You can pass a custom vault URL as an argument or set `BW_VAULT_URL`:

```cmd
bwbio.exe webview-import https://vault.my-company.com
set BW_VAULT_URL=https://vault.my-company.com
bwbio.exe webview-import
```

### Manual fallback

If you prefer, you can still extract the values manually from a logged-in Bitwarden web vault and use `bwbio.exe import`. Open the Web Vault, open Developer Tools → Console (F12), paste the snippet below and run it; the console will print `userId`, then `userKey` (base64).

```javascript
let userId = await this.bitwardenContainerService.keyService.stateService.getActiveUserIdFromStorage();
let masterKey = await new Promise(async r => (await this.bitwardenContainerService.keyService.masterPasswordService.masterKey$(userId)).subscribe(v => r(v)));
let userKey = await this.bitwardenContainerService.keyService.masterPasswordService.decryptUserKeyWithMasterKey(masterKey, userId);
console.log(userId);
console.log(userKey.keyB64);
```

### Clipboard & security

These values are sensitive secrets. Only run the console snippet on a trusted machine and browser. After copying, clear or manage your clipboard (Win+V) and avoid leaving these values in shared logs or screenshots. The webview importer avoids the clipboard entirely.

## Manual install & registry

If you prefer a manual installation or need to place the manifest yourself, follow these fallback steps.

1) Copy the executable to your chosen install directory, for example:

```cmd
mkdir "%LOCALAPPDATA%\\bwbio"
copy bwbio.exe "%LOCALAPPDATA%\\bwbio\\bwbio.exe"
```

2) Create a `chrome.json` manifest in the install directory and update the `path` to the absolute path of your `bwbio.exe`:

```json
{
  "name": "com.8bit.bitwarden",
  "description": "Bitwarden desktop <-> browser bridge",
  "path": "C:\\full\\path\\to\\bwbio.exe",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://nngceckbapebfimnlniiiahkandclblb/",
    "chrome-extension://hccnnhgbibccigepcmlgppchkpfdophk/",
    "chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh/",
    "chrome-extension://ccnckbpmaceehanjmeomladnmlffdjgn/"
  ]
}
```

3) Register the manifest by creating the following registry value(s) under HKCU for each browser you want to support:

- `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\com.8bit.bitwarden = <full path to chrome.json>`
- `HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.8bit.bitwarden = <full path to chrome.json>`

Note: registry writes should be under HKCU (Current User). Do NOT attempt to write under HKLM or run registry tools elevated for the purpose of installing this host.

## Build

Prerequisites:
- Rust toolchain (latest stable)

Build release binary:

```cmd
cargo build --release
```

The executable will be at `target\\release\\bwbio.exe`.

## Uninstall

Manual uninstall:

- Delete `%LOCALAPPDATA%\\bwbio` (or your chosen install dir).
- Remove the manifest file and delete the registry values under HKCU described in Manual install.
- Optionally delete the Windows Hello credential via `bwbio.exe hello-delete`.

## Troubleshooting

- If the console snippet fails or `this.bitwardenContainerService` is undefined, ensure you are on the Web Vault page. The snippet is a best-effort hint and may vary between versions.
- If import or export fails, verify that you ran bwbio without elevation and that Windows Hello is available and configured for your user.

## Caveats and security notes

- The encryption key is derived from a Windows Hello signature. The same fixed challenge is signed on every operation, so anyone who can obtain the signature (by passing the Windows Hello prompt) can derive the key.
- The Windows Hello prompt confirms user presence; it does not authorize a specific browser extension or operation beyond the Native Messaging origin check.
- No code audit; cryptography may be flawed. Treat as experimental.
- Native Messaging manifest and registry registration are per-user (HKCU). This program cannot register the host for all users.

## Usage

Running `bwbio.exe` without arguments opens a web-based manager where you can import, export, list and delete keys.

CLI commands are still available:

```text
bwbio.exe list                    # list stored Bitwarden user keys
bwbio.exe webview-import [url]    # import via embedded Bitwarden web vault (Windows Hello required)
bwbio.exe import                  # import a base64 user key manually (interactive, Windows Hello required)
bwbio.exe export <userId>         # export (Windows Hello required)
bwbio.exe delete <userId>         # delete a stored key
bwbio.exe check <userId>          # check whether a stored key exists
bwbio.exe hello-delete            # delete the Windows Hello credential
```

Environment variables:
- HELLO_KEY_NAME: override the Windows Hello credential name (default: bwbio)
- BW_KEY_DIR: override where encrypted user keys are stored
- BW_VAULT_URL: default vault URL for `webview-import` (default: https://vault.bitwarden.com)

## Credits

- https://github.com/quexten/bw-bio-handler
- https://github.com/quexten/goldwarden
- https://github.com/bitwarden/clients

## License

GPL-3.0-or-later. See LICENSE.
