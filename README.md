# TunHub DPI Doctor

Compare DNS, TLS, download and QUIC probe results with your TunHub node types in an authenticated local loopback UI for Linux x64.

[Русская версия](README.ru.md) · [Deploy Page](https://cybercat2033.github.io/tunhub-dpi-doctor/) · [Releases](https://github.com/CyberCat2033/tunhub-dpi-doctor/releases)

## Features

- Runs on-demand DNS, TLS, HTTP download, and QUIC/UDP probes and compares observations against your active TunHub node types and base template summary (`dns`, `fake-ip`, `sniffer`, `tun`, DoH/DoT).
- Opens an authenticated `127.0.0.1` loopback web UI (embedded Go `embed.FS` assets, zero runtime CDN dependencies).
- Strict TunHub desktop session v1 isolation (`base_template.read`, `proxy_descriptors.names_only`, `ui.local_loopback`); never reads node secrets or modifies TunHub configuration.
- Keeps up to 20 reports locally under `~/.cache/tunhub-dpi-doctor/reports` in standalone mode, or inside the temporary session home when launched from TunHub. Mock runs do not save reports.
- Run tests only on networks and endpoints you are authorized to check. Review the active VPN route before interpreting ISP measurements.

## Install in TunHub (Recommended)

Paste the immutable v2 bundle URL into TunHub's plugin installer:

```text
https://github.com/CyberCat2033/tunhub-dpi-doctor/releases/download/v1.1.0/bundle.json
```

Verify the publisher signature against:

- **Key ID:** `cybercat-studio-v1`
- **Algorithm:** Ed25519
- **SHA-256 fingerprint:** `84bed439039a56788b08f022ef0fbfe8986df01c37ba0a8591776f74477cbaef`

Deploy page: <https://cybercat2033.github.io/tunhub-dpi-doctor/>

## Local Build & Install

```sh
./scripts/install.sh
```

`scripts/install.sh` builds a static Linux x64 binary into `~/.local/bin/tunhub-dpi-doctor`, registers an absolute-path local manifest under `~/.local/share/tunhub/plugins/tunhub-dpi-doctor/`, installs a desktop launcher, and registers a 30-day `user-hygiene-gc` rule when available. Use one installation method per plugin ID.

## Standalone Usage

```sh
# Open in a Chromium-family app window when available
tunhub-dpi-doctor --app

# Offline simulated probes (no network traffic, no saved reports)
go run ./cmd/tunhub-dpi-doctor --mock-probes --no-open
```

## Development & Release Signing

```sh
go test -race ./...
go vet ./...
node --check internal/ui/assets/app.js
```

Pushing a `v*` tag runs `.github/workflows/release.yml`, which builds a static Linux x64 binary, packages `tunhub-dpi-doctor.tar.gz`, `bundle.json`, and `SHA256SUMS` via `scripts/package-release.py`, publishes a GitHub Release, and deploys `pages/` to GitHub Pages.

- Set the repository secret `TUNHUB_PLUGIN_SIGNING_KEY` to a PKCS#8 Ed25519 private key PEM to produce signed releases (without it, CI falls back to `--unsigned` with a warning).
- Optionally set the repository variable `TUNHUB_PLUGIN_KEY_ID` (defaults to `cybercat-studio-v1`).
