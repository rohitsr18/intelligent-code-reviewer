# Self-Hosted VPC, BYOK & Predictable Flat Pricing

> *Note: Tier definitions below are technical deployment capabilities exposed by `GET /api/v1/review/plan-info`. Commercial pricing terms and SLAs are governed solely by signed customer agreements.*

## Why Zero Per-Review Metering?
Regulated enterprises and active development teams avoid tools that penalize frequent commits, PR re-reviews, or large files. Code Sarathi enforces **zero per-file and zero per-re-review fee counters**:
- **`community_byok`:** Free pre-push Gatekeeper + zero-cost Tier-1 deterministic analyzers (`SAST`, `MCP`, `AI Slop`, `Blast-Radius`, `Packet Compression`) + Bring-Your-Own-Key (`Gemini`, `OpenAI`, `Anthropic`).
- **`team_flat`:** Flat team billing with unlimited PR re-reviews, Auto-Resolve + Quiet Mode, Evidence Gate, and persistent Team Memory.
- **`enterprise_vpc`:** Full VPC/self-hosted deployment behind your corporate IAP or API Gateway, regional data residency, 9-service fault-isolated mesh, and optional air-gapped Tier-1 mode.

## Quickstart (Self-Hosted VPC Docker Bundle)

```bash
cp deploy/self-hosted/.env.selfhosted.example .env.selfhosted
# Edit .env.selfhosted with your IAP_AUDIENCE, ANALYTICS_PSEUDONYM_KEY, and ADMIN_EMAILS
docker compose --env-file .env.selfhosted -f deploy/self-hosted/docker-compose.selfhosted.yml up -d
```

- Container binds strictly to `127.0.0.1:8080` so TLS termination and identity enforcement stay behind your corporate IAP/API gateway.
- Runs as non-root UID `10001` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and strict CPU/memory caps.
- Set `tier1_only: true` in API/bot calls for air-gapped deterministic reviews with zero external LLM traffic.
