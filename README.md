# Sub Proxy Dashboard

A small Rust + SQLite web app for entering individual proxy share URIs and serving a stable subscription URL. Enabling, disabling, or deleting a node changes the next subscription response immediately.

## Supported input URIs

- `socks5://[user:password@]host:port#name`
- `http://` and `https://`
- `ss://method:password@host:port` and common base64 user-info form
- `vmess://` base64 JSON
- `vless://` and `trojan://` links with TCP, WS, or gRPC transport parameters

## Run with Docker Compose

1. Copy `.env.example` to `.env` and set a strong `ADMIN_PASSWORD` and random `SUB_TOKEN` (at least 32 random characters).
2. Run `docker compose up -d --build`.
3. Open `http://SERVER:8080/`. Sign in on the login page with `ADMIN_USER` and `ADMIN_PASSWORD` from `.env`.
4. Click Add Node to open the dialog. Choose Full Link to paste a share URI, or Fields to enter protocol, server, port, and credentials. The field form supports SOCKS5, HTTP(S), Shadowsocks, VMess, VLESS (TLS/Reality), and Trojan, including TCP, WebSocket, and gRPC settings where applicable.
5. For multiple share URIs, paste one per line in Batch Import.

The database is `./data/nodes.db`. Back it up with the container stopped or use SQLite's online backup tooling.

To use the published Linux amd64 image instead of building locally, configure `.env` as above, then run:

```sh
docker compose pull
docker compose up -d --no-build
```

The image is `ghcr.io/hanwencc/sub-proxy-dashboard:latest`. If the package is private, sign in to GHCR with an account that has package read access before pulling.

## Subscription formats

- `https://HOST/sub/TOKEN?format=clash` — Clash / Mihomo YAML.
- `https://HOST/sub/TOKEN?format=singbox` — sing-box JSON.
- `https://HOST/sub/TOKEN?format=base64` — Base64 encoded newline-separated share URIs (v2rayN style).
- `https://HOST/sub/TOKEN?format=raw` — newline-separated share URIs for inspection.

For Shadowrocket, use the **Shadowrocket / 小火箭** row in the dashboard: click **扫码**, then scan with Shadowrocket's scanner on the home screen. The QR code contains `sub://` followed by the Base64-encoded subscription URL, so it imports a subscription rather than a single node. You can also copy the address and add it manually as a Subscribe entry. QR codes are generated locally by the server without external QR services and require an administrator session. Open the dashboard using a domain or LAN address reachable from your phone, not `localhost` or `127.0.0.1`. Treat the QR code as a password, just like the subscription URL.

Put the service behind a TLS reverse proxy before exposing it publicly and set `COOKIE_SECURE=true` in `.env`. The login uses an HttpOnly, SameSite=Strict session cookie with a 12-hour expiry. Sign-out revokes the session; container restarts also invalidate all sessions. Login attempts are limited to 10 per 15 minutes per direct peer IP (behind a reverse proxy this may be the shared proxy IP). Subscription tokens grant access to proxy credentials; protect them as passwords.

## Notes

The first version outputs Clash and sing-box formats for SOCKS5, HTTP(S), Shadowsocks, VMess, VLESS, and Trojan. Protocol-specific options outside common URI fields may need extension; the original links are preserved in Base64 output.
