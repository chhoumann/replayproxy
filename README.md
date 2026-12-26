<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.png">
    <img src="docs/assets/hero-light.png" width="100%" alt="replayproxy: record real HTTP traffic once, replay it offline. A 200 OK from the real API is recorded onto one tape reel and the same 200 OK plays back from disk.">
  </picture>
</p>

**replayproxy is an HTTP proxy that saves real API responses to a local file and serves them back when the same request arrives.** Run your tests once with the network on, then as often as you like with it off.

## Install

Download a Linux or macOS binary (x86_64 or arm64) from the [releases page](https://github.com/chhoumann/replayproxy/releases), or build it with Rust 1.95 or newer:

```sh
cargo install --git \
https://github.com/chhoumann/replayproxy
```

## Quickstart

Save this as `replayproxy.toml`:

```toml
[proxy]
listen = "127.0.0.1:8080"
admin_port = 8081
mode = "record"

[storage]
path = "./.replayproxy/sessions"
active_session = "default"

[[routes]]
path_prefix = "/"
upstream = "https://api.github.com"
```

Start the proxy and leave it running:

```sh
replayproxy serve
```

In a second terminal, record a response and replay it:

```sh
# From api.github.com, saved to disk
curl localhost:8080/zen

replayproxy mode set replay

# Same response, no call to GitHub
curl localhost:8080/zen

# Never recorded: 502 Bad Gateway
curl -i localhost:8080/not-recorded
```

To use it in a test suite, point your client's base URL at `http://localhost:8080`.

> [!WARNING]
> Recordings are saved exactly as they happened, API keys and cookies included, until you [write a redaction rule](#redaction). Do that before you share or commit one.

## Why

- **Flaky tests.** Rate limits, outages and slow responses from the real API cannot fail a replayed run.
- **Slow or paid calls.** Pay for an LLM completion once, then replay it on every run.
- **Fixtures that drift.** Recordings are real responses, with their status, headers and body.
- **Surprise requests.** A request you never recorded fails with a `502` instead of going out to the network.

VCR-style libraries hook one language's HTTP client from inside your test code, and `mitmproxy` is a general interception tool that you script. replayproxy does one job from a single binary: any language can use it by changing a URL, your test code needs no hooks, and each recorded session is one local SQLite file.

## How it works

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.png">
    <img src="docs/assets/architecture-light.png" width="100%" alt="Record, network on: 1, replayproxy forwards the request from your app or tests to the real API. 2, it returns the real response. 3, it redacts the fields you listed and saves a copy to the session file, recordings.db. Replay, network off: 1, replayproxy matches the same request. 2, it reads the newest recording from the session file. 3, it returns it, or a 502 if there is none. The real API is not called.">
  </picture>
</p>

There are three modes:

- **`record`** always calls the real API and saves every response.
- **`replay`** answers from disk. A request with no recording gets a `502`, or goes to the real API if the route sets `cache_miss = "forward"`.
- **`passthrough-cache`** answers from disk when it can, and otherwise calls the real API and saves the response. This is the default. `hybrid` is an alias.

`replayproxy mode set` overrides every route until the proxy restarts. Add `--persist` to save it to the config. With no override, a route's own `mode` wins over `proxy.mode`.

## See it run

A real session, with a made-up key:

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/specimen-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/specimen-light.png">
    <img src="docs/assets/specimen-light.png" width="100%" alt="Terminal session in four steps. 1, record with a redaction rule for the api_key query parameter: curl returns an order, and replayproxy recording list shows the saved URL with api_key=REDACTED. 2, stop the real API and run replayproxy mode set replay. 3, the same curl returns HTTP/1.1 200 OK and the same order from disk. 4, a request that was never recorded returns HTTP/1.1 502 Bad Gateway.">
  </picture>
</p>

## Redaction

List what to remove, and replayproxy replaces it before the recording is written. Anything you do not list is saved as is:

```toml
# Applies to every route
[defaults.redact]
headers = ["authorization", "cookie"]
query_params = ["api_key"]
body_json = ["$.customer.email"]
```

- `[routes.redact]` adds rules for one route.
- Rules cover requests and responses. A redacted response field stays redacted when replayed.
- Matching uses the original values, so a route can match on a header that it redacts.
- With `body_json` rules, a body that redaction cannot read is not recorded, and a warning is logged. That includes compressed bodies, invalid or cut-off JSON, and newline-delimited JSON. replayproxy asks the API for uncompressed responses to avoid this.
- `body_json` rules cover JSON bodies only. Other bodies, such as HTML pages, forms and event streams, are saved as they are, and so are WebSocket messages.
- The config from `replayproxy init` starts with rules for the `Authorization`, `X-Api-Key` and `Cookie` headers. The Quickstart config has none.
- The replacement text is `[REDACTED]` unless you set `placeholder`.

## Matching

Two requests match when their method, path, query and body are equal. Query order does not matter, and headers are ignored. If several recordings match, the newest is served.

Change that per route:

```toml
[routes.match]
# Or "exact" (the default), or "subset"
query = "ignore"
# Only these headers count
headers = ["x-tenant"]
# Only these JSON fields count
body_json = ["$.model", "$.messages"]
```

- `headers_ignore` is the inverse of `headers`: every header counts except those listed.
- `subset` accepts extra query parameters beyond the recorded ones.
- Forward-proxy routes also match on scheme, host and port.

## Use recordings in CI

Set up [redaction rules](#redaction) first, then export a session to files and commit them:

```sh
replayproxy session export default \
  --out fixtures/default
```

In CI, set `mode = "replay"` in the config and load the files before the tests:

```sh
replayproxy session create default
replayproxy session import default \
  --in fixtures/default
replayproxy serve &
```

Exports are JSON, or YAML with `--format yaml`. See the [export format](docs/session-export-format.md).

Two things to know before you commit an export:

- Export masks headers and body fields with common secret names, such as `authorization`, `cookie`, `password` and `access_token`, even without a rule. It does not touch URLs or personal data, so you still need your own rules. A masked response field replays as `[REDACTED]`.
- Bodies and header values are written as byte arrays, so `grep` and secret scanners will not spot a key in them.

## Commands

```sh
# Write a commented starter config
replayproxy init

# Start the proxy
replayproxy serve

# Read or change the mode while it runs
replayproxy mode show
replayproxy mode set replay

# Inspect recordings
replayproxy recording list
replayproxy recording search "GET /zen"
replayproxy recording delete 42

# Manage sessions
replayproxy session list
replayproxy session create checkout
replayproxy session switch checkout
replayproxy session delete checkout

# Apply retention limits now
replayproxy session prune --all

# Copy a bundled config
replayproxy preset list
replayproxy preset import openai
```

`recording list` and `recording search` return all matches by default. Use `--limit` and `--offset` to request a page. The admin recordings endpoint accepts the same parameters as `limit` and `offset` and returns `"limit": null` when omitted.

Add `--help` to any command for its flags. Commands read `./replayproxy.toml`, then `~/.replayproxy/config.toml`. To use another file, pass `--config` right after the command group, as in `replayproxy mode --config dev.toml show`.

## Configuration

Working examples: [minimal](examples/replayproxy.minimal.toml), [LLM with redaction and Lua](examples/replayproxy.llm-redacted.toml), [WebSocket](examples/replayproxy.websocket.toml), [gRPC](examples/replayproxy.grpc.toml).

<details>
<summary><b>Route options</b></summary>

<br>

Everything except the path is optional. Values shown are the defaults unless noted.

```toml
[[routes]]
name = "orders"
# Exactly one of path_prefix, path_exact
# or path_regex
path_prefix = "/v1"
# Leave out for a forward-proxy route
upstream = "https://api.example.com"
# Falls back to proxy.mode when left out
mode = "record"
# On a replay miss: "error" or "forward"
cache_miss = "error"
# Requests over proxy.max_body_bytes:
# "error" answers 413, "bypass-cache"
# streams them through unrecorded
body_oversize = "error"

[routes.streaming]
# true replays chunks with their
# recorded delays
preserve_timing = false

# Off unless set. Queues calls in record
# mode, answers 429 in replay mode
[routes.rate_limit]
requests_per_second = 10
```

</details>

<details>
<summary><b>Storage and retention</b></summary>

<br>

Each session is one SQLite database at `<path>/<session>/recordings.db`. Retention is off unless you set a limit:

```toml
[storage]
path = "./.replayproxy/sessions"
# Keep only the newest N per session
max_recordings = 500
# Or max_age_hours, but not both
max_age_days = 30
# Optional background pruning interval in milliseconds
retention_prune_interval_ms = 3600000
```

Limits apply on every write and import. To prune idle sessions, set `retention_prune_interval_ms` while running `serve` or run `replayproxy session prune --all`. SQLite writers wait for competing locks to clear. A recorded response ends only once it is saved, so a process that holds a write lock on the session database also delays the end of responses.

Bodies have no size cap by default. Set `proxy.max_body_bytes` to bound request buffering and response capture, especially when handling untrusted traffic. The `serve --max-body-bytes` flag overrides the config across reloads. Zero disables the cap. By default, oversized requests return 413. Larger responses still reach the client in full and are not saved, unless the route has an `on_response` hook.

</details>

<details>
<summary><b>Forward proxy and HTTPS interception</b></summary>

<br>

Leave `upstream` out of a route to use replayproxy through `HTTP_PROXY` and `HTTPS_PROXY`. To record HTTPS traffic it has to decrypt it with a local CA:

```sh
# Writes cert.pem and key.pem
# to ~/.replayproxy/ca
replayproxy ca generate

# Trusts it system-wide, or prints
# the manual command
replayproxy ca install
```

```toml
[proxy]
listen = "127.0.0.1:8080"
mode = "passthrough-cache"

[proxy.tls]
enabled = true
ca_cert = "~/.replayproxy/ca/cert.pem"
ca_key = "~/.replayproxy/ca/key.pem"

[storage]
path = "./.replayproxy/sessions"

[[routes]]
path_prefix = "/"
```

```sh
export HTTP_PROXY=http://127.0.0.1:8080
export HTTPS_PROXY=http://127.0.0.1:8080
curl https://example.com/
```

Without `[proxy.tls]`, HTTPS connections are tunneled untouched and not recorded.

</details>

<details>
<summary><b>WebSocket</b></summary>

<br>

Add this to a route. With `bidirectional`, the default, the client must send the recorded frames in the same order or the socket closes with a policy error:

```toml
[routes.websocket]
# Do not check client frames in replay
recording_mode = "server-only"
```

Try it with the [example config](examples/replayproxy.websocket.toml) and a WebSocket server on `127.0.0.1:9001`:

```sh
websocat ws://127.0.0.1:8080/ws/echo
```

</details>

<details>
<summary><b>gRPC</b></summary>

<br>

Matching on protobuf fields needs a build with `--features grpc`. Without it, the whole request body has to match.

```toml
[routes.grpc]
# Relative to the config file
proto_files = [
  "./protos/inference.proto",
]
# A changing trace_id no longer misses
match_fields = [
  "model_name",
  "input_text",
]
```

The [example config](examples/replayproxy.grpc.toml) expects a gRPC server on `127.0.0.1:50051`:

```sh
cargo run --features grpc -- serve \
--config examples/replayproxy.grpc.toml
```

</details>

<details>
<summary><b>Lua hooks</b></summary>

<br>

`on_request`, `on_response`, `on_record` and `on_replay` can rewrite traffic. They need a build with `--features scripting`. See the [request](examples/scripts/llm_on_request.lua) and [response](examples/scripts/llm_on_response.lua) examples.

```toml
[routes.transform]
on_request = "scripts/llm_on_request.lua"
# Optional per-hook execution and Lua heap budgets
timeout_ms = 250
memory_limit_bytes = 33554432
# Default "reject". "skip" streams large
# bodies past the hooks, unrecorded, when
# body_oversize = "bypass-cache"
oversize_behavior = "skip"
```

Each hook runs in a fresh sandbox. Omit a budget or set it to zero to leave that resource unrestricted. Without a timeout a runaway hook can block shutdown, and without a heap budget a script can exhaust memory. If `on_record` fails, the recording is skipped.

</details>

<details>
<summary><b>Admin API and metrics</b></summary>

<br>

Set `proxy.admin_port` to enable it. It binds to loopback unless you set `admin_bind`. With `admin_api_token` set, every endpoint needs an `x-replayproxy-admin-token` header, which the CLI sends for you. A new token takes effect after a restart.

```http
GET    /_admin/status
GET    /_admin/mode
POST   /_admin/mode
POST   /_admin/config/reload
GET    /_admin/sessions
POST   /_admin/sessions
DELETE /_admin/sessions/:name
POST   /_admin/sessions/:name/activate
POST   /_admin/sessions/:name/export
POST   /_admin/sessions/:name/import
POST   /_admin/sessions/:name/prune
GET    /_admin/sessions/:name/recordings
GET    /_admin/sessions/:name/recordings/:id
DELETE /_admin/sessions/:name/recordings/:id
GET    /metrics
```

`/metrics` serves Prometheus metrics when `[metrics]` has `enabled = true`. Recording counts are read from SQLite on each scrape and status request. Config file changes reload automatically.

</details>

## Troubleshooting

**I get a `502` in replay mode.** The response body names the route, session and match key. Check three things: the active session is the one you recorded into (`replayproxy session list`), the request is in it (`replayproxy recording list`), and the match rules leave out values that change on every run.

**The response arrives but is not recorded.** Look for a warning in the proxy log. Bodies over `max_body_bytes`, compressed bodies on routes with `body_json` rules, and responses that could not be saved still reach the client. If the client disconnects midway, the upstream request is cancelled within half a second and nothing is recorded. Closing the connection at the last event of a stream is fine if the API ends the stream within that time. That does not work for responses without `Content-Length` or chunked encoding, because a closed connection can also mean that the API crashed. When you stop the proxy, it takes no new requests, and running responses get the same half second to end.

**`mode` or `session switch` cannot connect.** Set `proxy.admin_port`, or pass `--admin-addr`.

**Config reload returns `409`.** The proxy was started without a config file to reload from.

## More

- [Export format](docs/session-export-format.md)
- [Performance harness](docs/performance.md)
- [Live API validation](docs/live-api-validation.md)
- [Release policy](RELEASE_POLICY.md)
- [Specification](SPEC.md)
