<p align="center">
  <picture>
    <source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/assets/hero-mobile-dark.png">
    <source media="(max-width: 640px)" srcset="docs/assets/hero-mobile-light.png">
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.png">
    <img src="docs/assets/hero-light.png" width="100%" alt="replayproxy: record real HTTP traffic once, replay it without the network. A 200 OK from api.example.com is recorded onto a tape and the identical 200 OK is played back from disk.">
  </picture>
</p>

**replayproxy is an HTTP proxy that saves upstream responses to a local SQLite file and serves them back when the same request arrives.** Point your tests at it once with the network on, then run them with the network off.

```bash
replayproxy serve            # proxy on :8080, recording
curl localhost:8080/zen      # answered by api.github.com, saved to disk
replayproxy mode set replay  # run the curl again: answered from disk
```

The config file is 12 lines: see [Quickstart](#quickstart).

## Why

- **Flaky network tests.** In replay mode the upstream's rate limits, outages and latency cannot fail your build.
- **Slow or costly calls.** Pay for an LLM completion or a slow report once, then replay it on every run.
- **Drifting fixtures.** Recordings come from the real API, headers and trailers included. Nobody writes the JSON by hand.
- **Unexpected requests.** A request that was never recorded returns `502 Gateway Not Recorded`, not a quiet live call.

It works with any language, because the only thing you change is a base URL or `HTTP_PROXY`. HTTP, streaming responses, WebSocket and gRPC are supported.

## How it works

<p>
<picture>
  <source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/assets/architecture-mobile-dark.png">
  <source media="(max-width: 640px)" srcset="docs/assets/architecture-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.png">
  <img src="docs/assets/architecture-light.png" width="100%" alt="Record: a request passes through replayproxy to the upstream API, its match key is hashed, and the response is redacted and written to the session's recordings.db. Replay: the same request is hashed by the same rules, the newest match is read from recordings.db, and the upstream is not contacted. No match returns 502 Gateway Not Recorded.">
</picture>
</p>

| Mode | Request matches a recording | No match |
| --- | --- | --- |
| `record` | Calls the upstream and saves a new recording | Calls the upstream and saves a recording |
| `replay` | Answers from disk | `502`, or calls the upstream if `cache_miss = "forward"` |
| `passthrough-cache` (default, alias `hybrid`) | Answers from disk | Calls the upstream and saves a recording |

The mode for a request is the first of these that is set: the runtime override from `mode set`, then `routes[].mode`, then `proxy.mode`, then `passthrough-cache`.

## See it run

One request recorded, the upstream killed, then the same request again. The output is from a real run.

<p>
<picture>
  <source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/assets/specimen-mobile-dark.png">
  <source media="(max-width: 640px)" srcset="docs/assets/specimen-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/specimen-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/specimen-light.png">
  <img src="docs/assets/specimen-light.png" width="100%" alt="Terminal session. In record mode, curl gets a 200 OK and replayproxy recording list shows the api_key query parameter stored as REDACTED. After replayproxy mode set replay and with the upstream process killed, the same curl returns the same bytes including the same Date header, and a request that was never recorded returns Gateway Not Recorded.">
</picture>
</p>

## Install

Prebuilt Linux and macOS binaries (x86_64 and arm64) are on the [releases page](https://github.com/chhoumann/replayproxy/releases), with a `SHA256SUMS` file. To build from source you need Rust 1.95 or newer:

```bash
cargo install --git https://github.com/chhoumann/replayproxy
```

Two features are off by default and need a source build: `--features grpc` for matching on protobuf fields, and `--features scripting` for Lua hooks.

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

Record a response, then replay it:

```bash
replayproxy serve                 # leave this running
curl localhost:8080/zen           # in a second terminal
replayproxy recording list        # the saved request, with its id and status
replayproxy mode set replay
curl localhost:8080/zen           # same response, no upstream call
curl localhost:8080/not-recorded  # 502 Gateway Not Recorded
```

`replayproxy init` writes a commented starter config and creates the storage directories.

### Use recordings in CI

Export a session to files and commit them:

```bash
replayproxy session export default --out fixtures/default
```

In CI, set `mode = "replay"` in the config and load the files before starting the proxy:

```bash
replayproxy session create default
replayproxy session import default --in fixtures/default
replayproxy serve &
```

Export writes JSON by default, or YAML with `--format yaml`. Bodies and header values are stored as byte arrays. See the [export format](docs/session-export-format.md).

## Matching

By default two requests match when their method, path, query and body are equal. Query parameter order does not matter, and headers are ignored. If several recordings match, the newest one is served.

Change what counts per route:

```toml
[routes.match]
query = "ignore"                          # "exact" (default), "subset" or "ignore"
headers = ["x-tenant"]                    # only these headers count
body_json = ["$.model", "$.messages"]     # only these JSON fields count
```

- `headers_ignore` is the inverse of `headers`: every header counts except those listed.
- `subset` accepts a request that carries extra query parameters beyond the recorded ones.
- Forward-proxy routes also match on `scheme://host:port`, so the same path on two hosts is recorded separately.

## Redaction

Nothing is redacted until you list it. Listed values are replaced with `[REDACTED]` before a recording is written:

```toml
[defaults.redact]                         # every route; [routes.redact] adds to it
headers = ["authorization", "cookie"]
query_params = ["api_key"]
body_json = ["$.customer.email"]
```

- Rules cover the request and the response. A redacted response field is also redacted when replayed.
- Matching uses the original values, so a route can match on a header it redacts.
- With `body_json` rules, compressed bodies are not recorded, because redaction cannot read them. replayproxy asks the upstream for an uncompressed response to avoid this.
- `placeholder` changes the replacement text.

## Commands

| Command | What it does |
| --- | --- |
| `serve` | Start the proxy. `--active-session <name>` and `--log-level <level>` override the config |
| `init` | Write a starter config. `--sample-route`, `--home`, `--root <dir>`, `--dry-run`, `--force` |
| `mode show`, `mode set <mode>` | Read or change the mode of a running proxy. `--persist` also saves it to the config |
| `session list`, `create`, `delete`, `switch` | Manage sessions. The active session cannot be deleted |
| `session export`, `import` | Move a session to and from JSON or YAML files. Import needs an existing session |
| `session prune <name>` | Apply the retention limits now. `--all` covers every session |
| `recording list`, `search`, `delete <id>` | Inspect recordings, for example `recording search "POST /v1/chat body:gpt"` |
| `ca generate`, `install`, `export` | Manage the local CA used for HTTPS interception |
| `preset list`, `import <name>` | Copy a bundled config (`openai`, `anthropic`) to `~/.replayproxy/presets/` |

`session`, `recording` and `mode` take `--config <path>` before the subcommand: `replayproxy mode --config ./other.toml show`. Without it, replayproxy reads `./replayproxy.toml`, then `~/.replayproxy/config.toml`. `mode` and `session switch` talk to the admin port, which `--admin-addr` overrides.

## Configuration

Working examples: [minimal](examples/replayproxy.minimal.toml), [LLM with redaction and Lua](examples/replayproxy.llm-redacted.toml), [WebSocket](examples/replayproxy.websocket.toml), [gRPC](examples/replayproxy.grpc.toml).

<details>
<summary><b>Route options</b></summary>

Each `[[routes]]` entry needs exactly one of `path_prefix`, `path_exact` or `path_regex`.

| Key | Default | Meaning |
| --- | --- | --- |
| `upstream` | none | Scheme and host to forward to. Leave it out for a forward-proxy route |
| `mode` | `proxy.mode` | `record`, `replay` or `passthrough-cache` |
| `cache_miss` | `"error"` | In replay mode, `"error"` returns `502` and `"forward"` calls the upstream |
| `body_oversize` | `"error"` | `"error"` answers `413` to requests over `max_body_bytes`. `"bypass-cache"` streams them through unrecorded |
| `streaming.preserve_timing` | `false` | Replay response chunks with their recorded delays |
| `websocket.recording_mode` | `"bidirectional"` | `"server-only"` skips checking client frames during replay |
| `grpc.proto_files`, `grpc.match_fields` | none | Match on protobuf fields. Needs `--features grpc` |
| `rate_limit.requests_per_second` | none | Queue upstream calls in record mode, answer `429` in replay mode |
| `transform.on_request`, `on_response`, `on_record`, `on_replay` | none | Lua hooks. Need `--features scripting` |

</details>

<details>
<summary><b>Storage and retention</b></summary>

Each session is one SQLite database at `<storage.path>/<session>/recordings.db`.

| Key in `[storage]` | Meaning |
| --- | --- |
| `max_recordings` | Keep only the newest N recordings per session |
| `max_age_days` or `max_age_hours` | Drop older recordings. Set one, not both |
| `retention_prune_interval_ms` | How often `serve` prunes in the background. Default is one hour |

Limits apply on every write and import. Background pruning runs only while `serve` is running.

`proxy.max_body_bytes` (default 1 MiB) caps what is recorded. Larger requests are rejected with `413` unless the route sets `body_oversize = "bypass-cache"`. Larger responses still reach the client in full and are not saved, unless the route has an `on_response` hook.

</details>

<details>
<summary><b>Forward proxy and HTTPS interception</b></summary>

Leave `upstream` out of a route to use replayproxy through `HTTP_PROXY` and `HTTPS_PROXY`. To record HTTPS traffic it has to decrypt it with a local CA:

```bash
replayproxy ca generate      # writes ~/.replayproxy/ca/cert.pem and key.pem
replayproxy ca install       # adds it to the system trust store, or prints the manual command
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

```bash
export HTTP_PROXY=http://127.0.0.1:8080 HTTPS_PROXY=http://127.0.0.1:8080
curl https://example.com/
```

Without `[proxy.tls]`, HTTPS connections are tunneled untouched and not recorded.

</details>

<details>
<summary><b>WebSocket</b></summary>

With a WebSocket server on `127.0.0.1:9001`:

```bash
replayproxy serve --config ./examples/replayproxy.websocket.toml
websocat ws://127.0.0.1:8080/ws/echo
replayproxy mode --config ./examples/replayproxy.websocket.toml set replay
websocat ws://127.0.0.1:8080/ws/echo
```

In `bidirectional` mode the client must send the recorded frames in the same order, or the socket closes with a policy error. Use `server-only` when client payloads vary between runs.

</details>

<details>
<summary><b>gRPC</b></summary>

`grpc.match_fields` picks the protobuf fields that count, so a changing trace id does not cause a miss. The example config matches on `model_name` and `input_text`. With a gRPC server on `127.0.0.1:50051`:

```bash
cargo run --features grpc -- serve --config ./examples/replayproxy.grpc.toml

grpcurl -plaintext -import-path ./examples/protos -proto inference.proto \
  -d '{"model_name":"model-a","input_text":"hello world","trace_id":"trace-a"}' \
  127.0.0.1:8080 inference.InferenceService/Predict
```

Proto paths are resolved relative to the config file. Without the `grpc` feature, the whole request body has to match.

</details>

<details>
<summary><b>Lua hooks</b></summary>

[`on_request`](examples/scripts/llm_on_request.lua) and [`on_response`](examples/scripts/llm_on_response.lua) examples are wired up in the LLM config:

```bash
cargo run --features scripting -- serve --config ./examples/replayproxy.llm-redacted.toml
```

A route with hooks rejects oversized bodies by default, even with `body_oversize = "bypass-cache"`. Set `oversize_behavior = "skip"` under `[routes.transform]` to stream them past the hooks unrecorded. If `on_record` fails, the recording is skipped.

</details>

<details>
<summary><b>Admin API and metrics</b></summary>

Set `proxy.admin_port` to enable it. It binds to loopback unless you set `admin_bind`. With `admin_api_token` set, every endpoint needs an `x-replayproxy-admin-token` header, which the CLI sends for you.

| Endpoint | Purpose |
| --- | --- |
| `GET /_admin/status` | Uptime, active session and counters |
| `GET`, `POST /_admin/mode` | Read or set the runtime mode |
| `POST /_admin/config/reload` | Reload the config. File changes also reload it automatically |
| `GET`, `POST /_admin/sessions` | List or create sessions |
| `DELETE /_admin/sessions/:name` | Delete a session |
| `POST /_admin/sessions/:name/activate` | Switch session. Also `/export`, `/import` and `/prune` |
| `GET /_admin/sessions/:name/recordings` | List recordings |
| `GET`, `DELETE /_admin/sessions/:name/recordings/:id` | Read or delete one recording |
| `GET /metrics` | Prometheus metrics, when `[metrics] enabled = true` |

A new `admin_api_token` takes effect after a restart, not on reload.

</details>

## Troubleshooting

**`502 Gateway Not Recorded`.** The body names the route, session and match key. Check that the active session is the one you recorded into (`replayproxy session list`), that the request is in it (`replayproxy recording search "GET /path"`), and that the route's match rules leave out values that change on every run.

**A response arrives but is not recorded.** Run `replayproxy recording list` after recording. Known cause: some HTTP/2 upstreams that send a `Content-Length` header are proxied correctly but not saved when the client uses HTTP/1.1. Bodies over `max_body_bytes` are also skipped.

**`mode` or `session switch` cannot connect.** Set `proxy.admin_port`, or pass `--admin-addr`.

**Config reload returns `409`.** The proxy was started without a config file path to reload from.

## More

[Export format](docs/session-export-format.md), [performance harness](docs/performance.md), [live API validation](docs/live-api-validation.md), [release policy](RELEASE_POLICY.md), [specification](SPEC.md)
