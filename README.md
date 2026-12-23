# konsole-relay

Zero-dependency Python CLI and HTTP daemon (`v2.1.0`) relaying KDE Konsole sessions and screen text over D-Bus on `127.0.0.1:8797`.

## What It Does

- **KDE Konsole D-Bus Relay**: Communicates over the user D-Bus session bus (`qdbus`/`qdbus6`) with `org.kde.konsole.Session` methods (`title`, `processId`, `foregroundProcessId`, `getAllDisplayedText`, `getDisplayedText`, `sendText`) without `shell=True`.
- **Target Validation**: Restricts D-Bus targets to `^org\.kde\.konsole-\d+$` and integer `sid >= 1` inside `resolve()`, `read_text()`, and `send()` to block cross-service calls and CLI flag injection.
- **Fail-Closed Bearer Auth**: `load_token()` enforces `0700` permissions on `~/.config/konsole-relay`, `0600` on `~/.config/konsole-relay/token`, and a minimum 32-character non-whitespace secret checked with `hmac.compare_digest` (`RuntimeError` on boot / `503` on request if invalid).
- **Loopback HTTP & DoS Defenses**: Accepts `Host` headers matching `127.0.0.1:<port>`, `localhost:<port>`, or `[::1]:<port>` (`400` otherwise), rejects any `Origin` or non-`none` `Sec-Fetch-Site` (`403`), enforces `0 <= Content-Length <= 65536` (`400`/`413`), applies a `10s` socket timeout, rate-limits `401` responses per IP (`10` failures / `60s` -> `429` + `Retry-After`), and serializes `send()` calls with per-session `threading.Lock`.
- **Response Security Headers**: Emits `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Cache-Control: no-store`, and `Server: konsole-relay`.

## Tech Stack & Structure

- **Runtime**: Python 3 standard library (zero external dependencies)
- **Transport**: KDE D-Bus (`qdbus` / `qdbus6`), HTTP loopback server (`127.0.0.1:8797`)

| Path | Purpose |
| --- | --- |
| `konsole_relay.py` | Core D-Bus relay, auth, rate-limiting, and HTTP server module |
| `konsole-relay` | Executable CLI entrypoint |
| `konsole-relay.service` | Systemd service unit definition |
| `tests/test_relay.py` | Unit tests for relay validation, auth, and HTTP guards |
| `LICENSE` | Repository license |

## Quickstart

```bash
git clone https://github.com/NullAITech/konsole-relay.git
cd konsole-relay

# Provision a local 0600 bearer token (>= 32 non-whitespace chars)
mkdir -p ~/.config/konsole-relay && chmod 700 ~/.config/konsole-relay
python3 -c "import secrets; print(secrets.token_urlsafe(32))" > ~/.config/konsole-relay/token
chmod 600 ~/.config/konsole-relay/token

# Run the unit test suite
python3 -m unittest discover -s tests

# Start the relay or inspect CLI options
python3 konsole_relay.py --help
```

To manage the daemon with systemd, install `konsole-relay.service` as a user service and ensure a KDE Konsole session is active on the user D-Bus session bus.

---

Engineered by Neal Frazier Tech ([@1nc0gn30](https://github.com/1nc0gn30)) • [NullAI Platform](https://nullai.tech)
