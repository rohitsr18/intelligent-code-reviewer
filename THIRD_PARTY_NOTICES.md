# Third-Party Notices

Code Sarathi is licensed under the [MIT License](LICENSE). This project uses open-source runtime dependencies declared in [requirements.txt](requirements.txt) (and their transitive packages).

> **Note:** Exact resolved versions and transitive licenses vary by install environment and time. For authoritative compliance artifacts, generate a CycloneDX or SPDX Software Bill of Materials (SBOM) in CI against the deployed container image (for example, `cyclonedx-py` or `syft`/`trivy sbom`).

## Direct Runtime Dependencies (`requirements.txt`)

| Package | License (per package metadata) |
| :--- | :--- |
| `fastapi` | MIT |
| `uvicorn` (`uvicorn[standard]`) | BSD-3-Clause |
| `pydantic` | MIT |
| `pydantic-settings` | MIT |
| `httpx` | BSD-3-Clause |
| `cryptography` | Apache-2.0 OR BSD-3-Clause |
| `google-auth` | Apache-2.0 |
| `google-genai` | Apache-2.0 |
| `google-cloud-aiplatform` | Apache-2.0 |
| `google-cloud-bigquery` | Apache-2.0 |
| `google-cloud-firestore` | Apache-2.0 |
| `python-multipart` | Apache-2.0 |

## Notable Transitive Runtime Dependencies (snapshot from local venv)

| Package | Version | License (per package metadata) |
| :--- | :--- | :--- |
| `starlette` | `0.49.3` | BSD-3-Clause |
| `anyio` | `4.12.1` | MIT |
| `httpcore` | `1.0.9` | BSD-3-Clause |
| `h11` | `0.16.0` | MIT |
| `idna` | `3.20` | BSD-3-Clause |
| `certifi` | `2026.7.22` | **MPL-2.0** (file-level copyleft; unmodified distribution) |
| `charset-normalizer` | `3.5.2` | MIT |
| `urllib3` | `2.6.3` | MIT |
| `requests` | `2.32.5` | Apache-2.0 |
| `cffi` | `2.0.0` | MIT |
| `pycparser` | `2.23` | BSD-3-Clause |
| `grpcio` / `googleapis-common-protos` / `google-api-core` | see lock/SBOM | Apache-2.0 |
| `protobuf` | `6.33.6` | BSD-3-Clause |
| `tenacity` | `9.1.2` | Apache-2.0 |
| `python-dotenv` | `1.2.1` | BSD-3-Clause |
| `websockets` | `15.0.1` | BSD-3-Clause |
| `typing_extensions` | `4.16.0` | PSF-2.0 |
| `packaging` | `26.3` | Apache-2.0 OR BSD-2-Clause |

*Notice: `certifi` is licensed under MPL-2.0. Keep `certifi` unmodified (or provide source links if modified) when redistributing container images.*
