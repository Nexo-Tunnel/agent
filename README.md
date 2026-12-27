# nexo-agent

Minimal outbound tunnel agent for [Nexo](../README.md). Runs next to your
service (usually in Docker), connects to the Nexo edge over pinned TLS 1.3 and
forwards incoming tunnel streams (TCP or UDP) to the configured internal target.

- Two required settings: `TUNNEL_TOKEN` (created in the dashboard) and
  `NEXO_ALLOWED_TARGETS`.
- Outbound-only: no ports need to be published.
- The edge sends the target configured in the control plane, and the agent only
  dials it if it is listed in `NEXO_ALLOWED_TARGETS`: comma separated
  `host:port`, `host:*` for every port, or `*` to allow anything. This keeps a
  compromised edge out of the rest of your network.
- Shares the wire protocol with the other services via the `nexo-proto` crate
  (`github.com/Nexo-Tunnel/protocol`).

## Container image

Published to GHCR as `ghcr.io/nexo-tunnel/agent` (linux/amd64 and linux/arm64).
Replace `OWNER` with the lowercase repository owner.

```yaml
services:
  mosquitto:
    image: eclipse-mosquitto:2
    restart: unless-stopped
    volumes:
      - ./mosquitto.conf:/mosquitto/config/mosquitto.conf:ro

  nexo-agent:
    image: ghcr.io/nexo-tunnel/agent:latest
    restart: unless-stopped
    environment:
      TUNNEL_TOKEN: "${TUNNEL_TOKEN:?define TUNNEL_TOKEN in .env}"
      NEXO_ALLOWED_TARGETS: "mosquitto:1883"
```

Optional hardening (see `docker-compose.example.yml`): `read_only: true`,
`cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
docker build -t nexo-agent:latest .
```
