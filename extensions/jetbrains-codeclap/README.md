# codeClap JetBrains Plugin (IntelliJ / PyCharm / WebStorm / GoLand)

Scaffold for real-time codeClap feedback inside JetBrains IDEs using `LocalInspectionTool`.

- Calls `POST /api/v1/review/submit` strictly over **HTTPS** (`https://` enforced; `http://` allowed only for `127.0.0.1` local dev).
- Build locally with Gradle + JDK 17 (`./gradlew buildPlugin`).
- Configure server URL and bearer token in **Settings → Tools → codeClap** (stored in IntelliJ PasswordSafe).
