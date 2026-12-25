# Code Sarathi — VS Code & Google Cloud Shell Editor Extension

Real-time static security checks as you type (`scan-sast`) plus full server-side DLP, static analyzers, AI-assisted code review (`submit`), syntax-verified Quick Fixes, and Auto-PR plan preview directly inside **VS Code** and **Google Cloud Shell Editor** (Open VSX compatible).

## Privacy & Security Notice

- Source code and diffs are transmitted over **HTTPS** to your configured `codeSarathi.serverUrl` where **server-side** DLP redaction runs prior to AI evaluation (plain `http://` is permitted strictly for `localhost` / `127.0.0.1`).
- API / IAP bearer tokens are stored exclusively in VS Code **`SecretStorage`**, never in plaintext `settings.json`.
- Quick Fixes are marked preferred **only** when AST/JSON syntax verification passed; heuristic fixes are explicitly labeled unverified.

## Build & Install (VS Code / Cloud Shell)

```bash
cd extensions/vscode-code-sarathi
npm install
npm run compile
npm test

# Package VSIX for VS Code or Cloud Shell Editor ("Install from VSIX...")
npx @vscode/vsce package
```

### Google Cloud Shell Editor
1. Open Cloud Shell Editor → **Extensions** → `...` → **Install from VSIX...**
2. Select `code-sarathi-1.0.0.vsix`.
3. Run `Code Sarathi: Set API / IAP Bearer Token` from the Command Palette (`Ctrl/Cmd + Shift + P`).
4. Set `codeSarathi.serverUrl` to your IAP-protected HTTPS endpoint.
