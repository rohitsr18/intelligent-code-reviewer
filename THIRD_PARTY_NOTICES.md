# Third-Party Notices

Code Sarathi is licensed under the [MIT License](LICENSE). This project uses open-source runtime dependencies declared in [requirements.txt](requirements.txt) (and their transitive packages).

> **Note:** Exact resolved versions and transitive licenses vary by install environment and time. No checked-in lockfile or SBOM artifact is currently distributed in this repository; for authoritative compliance records, generate a CycloneDX or SPDX Software Bill of Materials (SBOM) in CI against the deployed container image (for example, `cyclonedx-py` or `syft`/`trivy sbom`).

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
| `google-cloud-bigquery` | Apache-2.0 |
| `google-cloud-firestore` | Apache-2.0 |
| `python-multipart` | Apache-2.0 |

## Notable Transitive Runtime Dependencies (snapshot from local `.venv`)

| Package | Version | License (per package metadata) |
| :--- | :--- | :--- |
| `annotated-doc` | `0.0.5` | MIT |
| `annotated-types` | `0.7.0` | MIT |
| `anyio` | `4.12.1` | MIT |
| `certifi` | `2026.7.22` | **MPL-2.0** (source: https://github.com/certifi/python-certifi) |
| `cffi` | `2.0.0` | MIT |
| `charset-normalizer` | `3.5.2` | MIT |
| `click` | `8.1.8` | BSD-3-Clause |
| `docstring_parser` | `0.18.0` | MIT |
| `exceptiongroup` | `1.3.1` | MIT |
| `google-api-core` | `2.30.3` | Apache-2.0 |
| `google-cloud-core` | `2.5.1` | Apache-2.0 |
| `google-crc32c` | `1.8.0` | Apache-2.0 |
| `google-resumable-media` | `2.8.2` | Apache-2.0 |
| `googleapis-common-protos` | `1.75.0` | Apache-2.0 |
| `grpc-google-iam-v1` | `0.14.4` | Apache-2.0 |
| `grpcio` | `1.80.0` | Apache-2.0 |
| `grpcio-status` | `1.80.0` | Apache-2.0 |
| `h11` | `0.16.0` | MIT |
| `httpcore` | `1.0.9` | BSD-3-Clause |
| `idna` | `3.20` | BSD-3-Clause |
| `packaging` | `26.3` | Apache-2.0 OR BSD-2-Clause |
| `proto-plus` | `1.27.2` | Apache-2.0 |
| `protobuf` | `6.33.6` | BSD-3-Clause |
| `pyasn1` | `0.6.4` | BSD-2-Clause |
| `pyasn1_modules` | `0.4.2` | BSD-2-Clause |
| `pycparser` | `2.23` | BSD-3-Clause |
| `pydantic_core` | `2.46.5` | MIT |
| `python-dateutil` | `2.9.0.post0` | Apache-2.0 OR BSD-3-Clause |
| `python-dotenv` | `1.2.1` | BSD-3-Clause |
| `requests` | `2.32.5` | Apache-2.0 |
| `rsa` | `4.9.1` | Apache-2.0 |
| `six` | `1.17.0` | MIT |
| `starlette` | `0.49.3` | BSD-3-Clause |
| `tenacity` | `9.1.2` | Apache-2.0 |
| `typing-inspection` | `0.4.2` | MIT |
| `typing_extensions` | `4.16.0` | PSF-2.0 |
| `urllib3` | `2.6.3` | MIT |
| `websockets` | `15.0.1` | BSD-3-Clause |

## Additional `uvicorn[standard]` Extras (Python 3.11 Linux Container)

The production Docker image (`python:3.11-slim`) installs `uvicorn[standard]` extras that are not always present in local macOS Python 3.9 snapshots:

| Package | Typical License | Notes |
| :--- | :--- | :--- |
| `httptools` | MIT | Fast HTTP parser |
| `PyYAML` | MIT | YAML config parser |
| `uvloop` | Apache-2.0 OR MIT | Linux/macOS libuv event loop |
| `watchfiles` | MIT | File reload helper (dev) |

*Note: `exceptiongroup` in the local Python 3.9 `.venv` snapshot above is not installed on Python 3.11+ (built into standard library).*

*Notice: `certifi` is licensed under **MPL-2.0** (file-level copyleft). Keep `certifi` unmodified when redistributing container images, or make modified source code available at the upstream link above.*

*(Local development environments upgraded from earlier revisions may also contain unused packages such as `google-cloud-aiplatform`, `python-jose`, or `ecdsa`; recreate the virtual environment from `requirements.txt` and `requirements-dev.txt` for a clean install.)*
