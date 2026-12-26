# codeClap Visual Studio Extension (VS 2022 / 2026)

Scaffold for integrating codeClap reviews into the Visual Studio Error List window.

- Sends redacted code snapshots to `POST /api/v1/review/submit` strictly over **HTTPS** (`https://` required outside `127.0.0.1`).
- Never persists raw bearer tokens in repo files (reads from Windows Credential Manager / user environment).
