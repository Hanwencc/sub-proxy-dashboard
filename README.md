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
3. Open `http://SERVER:8080/`. The browser asks for the Basic Auth credentials from `.env`.
4. Click Add Node to open the dialog. Choose Full Link to paste a share URI, or Fields to enter protocol, server, port, and credentials. The field form supports SOCKS5, HTTP(S), Shadowsocks, VMess, VLESS (TLS/Reality), and Trojan, including TCP, WebSocket, and gRPC settings where applicable.
5. For multiple share URIs, paste one per line in Batch Import.

The database is `./data/nodes.db`. Back it up with the container stopped or use SQLite's online backup tooling.

## Subscription formats

- `https://HOST/sub/TOKEN?format=clash` — Clash / Mihomo YAML.
- `https://HOST/sub/TOKEN?format=singbox` — sing-box JSON.
- `https://HOST/sub/TOKEN?format=base64` — Base64 encoded newline-separated share URIs (v2rayN style).
- `https://HOST/sub/TOKEN?format=raw` — newline-separated share URIs for inspection.

Put the service behind a TLS reverse proxy before exposing it publicly. Subscription tokens grant access to proxy credentials; protect them as passwords. The default development credentials must be replaced.

## Notes

The first version outputs Clash and sing-box formats for SOCKS5, HTTP(S), Shadowsocks, VMess, VLESS, and Trojan. Protocol-specific options outside common URI fields may need extension; the original links are preserved in Base64 output.
