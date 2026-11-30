# Open gateway recipe (Docker)

`deploy/gateway/` runs an IB Gateway (paper) next to the ClearFills firewall, and publishes both on
localhost only.

```bash
cp deploy/gateway/.env.example deploy/gateway/.env      # your IBKR *paper* login; .env is git-ignored
docker compose -f deploy/gateway/docker-compose.yml up -d
docker compose -f deploy/gateway/docker-compose.yml run --rm gateway-check   # read-only API handshake
clearfills-desk check-config desk.yaml                     # broker: 127.0.0.1:4002 (paper)
```

| Service | Published on | What it is |
| :--- | :--- | :--- |
| `ib-gateway` | `127.0.0.1:4002` (API), `127.0.0.1:5900` (VNC) | [`gnzsnz/ib-gateway`](https://github.com/gnzsnz/ib-gateway-docker), pinned by digest, `TRADING_MODE=paper`, `READ_ONLY_API=yes` by default |
| `clearfills` | `127.0.0.1:8080` | `clearfills serve` (the firewall HTTP API), built from this checkout, runs as a non-root user |
| `gateway-check` | n/a (profile `check`) | `python -m clearfills_desk.gateway_health`: a read-only handshake that masks account ids and fails when a non-paper account appears on a paper gateway |

## Safety defaults
- **Paper by default.** Live means you set `CLEARFILLS_GATEWAY_TRADING_MODE=live` in `.env` yourself, and then the desk's two-key guard
  still applies: `ibkr.allow_live: true`, `CLEARFILLS_ALLOW_LIVE=1`, a live port and a live account.
- **API is read-only by default.** Set `CLEARFILLS_GATEWAY_READ_ONLY_API=no` in `.env` only when a desk is ready
  to place paper orders. The names are namespaced so a `TRADING_MODE` or `READ_ONLY_API` exported in your shell
  doesn't change the gateway.
- **Loopback only.** Nothing binds to a public interface. For remote access, put your own private network in
  front of it. This recipe doesn't include one.
- **No secrets in the repo.** Credentials live only in `deploy/gateway/.env`, which is git-ignored.
  `.env.example` contains placeholders.
- **Pinned image.** To upgrade the gateway, check the new digest and change it deliberately.

## Managed hosting (hosted feature, not part of the open core)
A managed, always-on gateway (cloud hosting, login watchdog, private networking, monitoring) is a
**ClearFills Cloud** feature. It is not in this repository, and this recipe does not depend on it. The open
recipe above stays fully self-hosted. See clearfills.com for the hosted offering.
